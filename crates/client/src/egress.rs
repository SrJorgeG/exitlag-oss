//! Salida por la conexión normal, sin pasar por el túnel.
//!
//! Tanto el tráfico cifrado hacia el relay como el passthrough usan sockets atados
//! a la interfaz física: en Windows con `IP_UNICAST_IF` más `bind` a su IP y en
//! Linux con `SO_BINDTODEVICE`. Atado así, un socket ignora las rutas que apuntan
//! al adaptador del túnel, y no puede haber bucles aunque el destino esté dentro
//! de los prefijos del juego.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};

use anyhow::Context;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// Interfaz por la que salen los sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    /// IP local de la interfaz.
    pub ip: Ipv4Addr,
    /// Índice (Windows) de la interfaz.
    pub index: u32,
    /// Nombre (Linux) de la interfaz; vacío si no se ata a ninguna.
    pub name: String,
}

impl Egress {
    /// Sin atar a ninguna interfaz: decide el sistema. Para tests por loopback.
    pub fn unbound() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            index: 0,
            name: String::new(),
        }
    }

    /// Interfaz que el sistema usa ahora mismo para llegar a `dst`.
    pub fn detect(dst: Ipv4Addr) -> anyhow::Result<Self> {
        let e = platform::detect(dst)
            .with_context(|| format!("no hay ruta de red hacia {dst}; ¿hay conexión?"))?;
        anyhow::ensure!(
            e.ip != crate::tun::TUNNEL_IP,
            "la ruta hacia {dst} pasa por el propio túnel; revisa los cidrs de games.toml"
        );
        Ok(e)
    }

    fn socket(&self, ty: Type, protocol: Protocol) -> io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, ty, Some(protocol))?;
        platform::bind_to_interface(&s, self)?;
        Ok(s)
    }

    fn bind(&self, s: &Socket) -> io::Result<()> {
        s.bind(&SocketAddr::from((self.ip, 0)).into())
    }

    /// Socket UDP en un puerto libre.
    ///
    /// No se intenta conservar el puerto de la aplicación: Windows permite atar
    /// `ip:puerto` aunque otro programa tenga `0.0.0.0:puerto`, y entonces entrega al
    /// socket más específico (el nuestro) las respuestas que esperaba el otro.
    pub fn udp(&self) -> io::Result<UdpSocket> {
        let s = self.socket(Type::DGRAM, Protocol::UDP)?;
        self.bind(&s)?;
        // Ráfagas de estado del servidor sin pérdidas locales. Si el sistema limita
        // el tamaño no es un error.
        let _ = s.set_recv_buffer_size(1 << 20);
        s.set_nonblocking(true)?;
        UdpSocket::from_std(s.into())
    }

    /// Conexión TCP saliente.
    pub async fn tcp_connect(&self, dst: SocketAddrV4) -> io::Result<TcpStream> {
        let s = self.socket(Type::STREAM, Protocol::TCP)?;
        self.bind(&s)?;
        s.set_tcp_nodelay(true)?;
        s.set_keepalive(true)?;
        s.set_nonblocking(true)?;
        TcpSocket::from_std_stream(s.into())
            .connect(dst.into())
            .await
    }

    /// Socket ICMP en bruto y bloqueante. Requiere administrador.
    pub fn raw_icmp(&self) -> io::Result<Socket> {
        let s = self.socket(Type::RAW, Protocol::ICMPV4)?;
        self.bind(&s)?;
        Ok(s)
    }
}

/// Salida compartida: cambia si el equipo cambia de red (Wi-Fi ↔ cable).
#[derive(Debug, Clone)]
pub struct SharedEgress(Arc<RwLock<Egress>>);

impl SharedEgress {
    /// Con una salida inicial.
    pub fn new(e: Egress) -> Self {
        Self(Arc::new(RwLock::new(e)))
    }

    /// Salida actual.
    pub fn get(&self) -> Egress {
        self.0.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Vuelve a preguntar al sistema por la ruta hacia el relay. Sin efecto si la
    /// salida no está atada a una interfaz o si ahora mismo no hay red.
    pub fn refresh(&self, relay: Ipv4Addr) {
        let old = self.get();
        if old == Egress::unbound() {
            return;
        }
        match Egress::detect(relay) {
            Ok(new) if new != old => {
                tracing::warn!(antes = %old.ip, ahora = %new.ip, "ha cambiado la conexión de red");
                *self.0.write().unwrap_or_else(|p| p.into_inner()) = new;
            }
            Ok(_) => {}
            Err(e) => tracing::debug!("sin ruta hacia el relay: {e:#}"),
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    pub fn detect(dst: Ipv4Addr) -> anyhow::Result<Egress> {
        let out = std::process::Command::new("ip")
            .args(["-o", "-4", "route", "get", &dst.to_string()])
            .output()
            .context("no se pudo ejecutar 'ip route get'")?;
        anyhow::ensure!(
            out.status.success(),
            "ip route get: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        parse_route_get(&String::from_utf8_lossy(&out.stdout))
            .context("respuesta inesperada de 'ip route get'")
    }

    pub fn parse_route_get(text: &str) -> Option<Egress> {
        let after = |key: &str| {
            let mut words = text.split_whitespace();
            words.find(|w| *w == key)?;
            words.next()
        };
        Some(Egress {
            ip: after("src")?.parse().ok()?,
            index: 0,
            name: after("dev")?.to_string(),
        })
    }

    pub fn bind_to_interface(s: &Socket, e: &Egress) -> io::Result<()> {
        if e.name.is_empty() {
            return Ok(());
        }
        s.bind_device(Some(e.name.as_bytes()))
    }
}

#[cfg(windows)]
mod platform {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKADDR_INET,
    };

    use super::*;
    use crate::netcfg::windows::{from_sockaddr, to_sockaddr};

    pub fn detect(dst: Ipv4Addr) -> anyhow::Result<Egress> {
        let target = to_sockaddr(dst);
        let mut route = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        // SAFETY: punteros a variables locales válidas; LUID nulo e índice 0
        // significan "cualquier interfaz".
        let rc = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &target,
                0,
                &mut route,
                &mut source,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32).into());
        }
        Ok(Egress {
            ip: from_sockaddr(&source),
            index: route.InterfaceIndex,
            name: String::new(),
        })
    }

    pub fn bind_to_interface(s: &Socket, e: &Egress) -> io::Result<()> {
        if e.index == 0 {
            return Ok(());
        }
        // Para IPv4 el índice va en orden de red.
        let value = e.index.to_be_bytes();
        // SAFETY: socket válido y opción de 4 bytes.
        let rc = unsafe {
            setsockopt(
                s.as_raw_socket() as _,
                IPPROTO_IP,
                IP_UNICAST_IF,
                value.as_ptr(),
                value.len() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub fn detect(_dst: Ipv4Addr) -> anyhow::Result<Egress> {
        anyhow::bail!("plataforma no soportada")
    }

    pub fn bind_to_interface(_s: &Socket, _e: &Egress) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_route_get() {
        let e = platform::parse_route_get(
            "51.170.63.198 via 192.168.1.1 dev enp3s0 src 192.168.1.20 uid 0 \\    cache",
        )
        .unwrap();
        assert_eq!(
            (e.name.as_str(), e.ip),
            ("enp3s0", Ipv4Addr::new(192, 168, 1, 20))
        );
        assert!(platform::parse_route_get("unreachable").is_none());
    }

    #[tokio::test]
    async fn sockets_never_take_a_port_already_in_use() {
        let e = Egress {
            ip: Ipv4Addr::LOCALHOST,
            ..Egress::unbound()
        };
        let app = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let ours = e.udp().unwrap().local_addr().unwrap();
        assert_eq!(ours.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(ours.port(), app.local_addr().unwrap().port());
    }
}
