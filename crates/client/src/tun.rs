//! Abstracción de la interfaz de túnel (TUN en Linux, Wintun en Windows).
//!
//! Según la sección 3 de `docs/02-diseno-tecnico-mvp.md`, el cliente captura el
//! tráfico del juego solo con una interfaz TUN: `/dev/net/tun` en Linux y el
//! adaptador Wintun firmado en Windows, sin WinDivert ni hooks.
//!
//! Este módulo define [`TunnelDevice`] y [`open_tunnel`]. La implementación de
//! Linux crea la interfaz con `TUNSETIFF` (`IFF_TUN | IFF_NO_PI`); la de Windows
//! es de momento un punto de extensión que devuelve [`TunError::Unsupported`].
//! Nada de esto se ejecuta en `cargo test`, así que los tests no necesitan root.

use std::io;

/// MTU por defecto del túnel.
pub const DEFAULT_TUNNEL_MTU: u16 = 1380;

/// Parámetros para abrir la interfaz.
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    /// Nombre de la interfaz (`exitlag0` en Linux, `ExitLagOSS` en Windows).
    pub name: String,
    /// MTU de la interfaz.
    pub mtu: u16,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            name: if cfg!(windows) {
                "ExitLagOSS"
            } else {
                "exitlag0"
            }
            .to_string(),
            mtu: DEFAULT_TUNNEL_MTU,
        }
    }
}

/// Errores al abrir o usar la interfaz de túnel.
#[derive(Debug)]
pub enum TunError {
    /// Faltan privilegios (root o administrador).
    PermissionDenied,
    /// La plataforma o el backend todavía no está implementado.
    Unsupported(&'static str),
    /// Error de E/S del sistema.
    Io(io::Error),
}

impl std::fmt::Display for TunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied => {
                f.write_str("permiso denegado: abrir la interfaz TUN requiere root o administrador")
            }
            Self::Unsupported(why) => write!(f, "interfaz de túnel no disponible: {why}"),
            Self::Io(e) => write!(f, "error de E/S en la interfaz de túnel: {e}"),
        }
    }
}

impl std::error::Error for TunError {}

impl From<io::Error> for TunError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::PermissionDenied {
            Self::PermissionDenied
        } else {
            Self::Io(e)
        }
    }
}

/// Interfaz de túnel que entrega y acepta paquetes IP completos (sin cabecera PI).
pub trait TunnelDevice: Send {
    /// Nombre real de la interfaz.
    fn name(&self) -> &str;
    /// MTU configurada.
    fn mtu(&self) -> u16;
    /// Lee un paquete IP. Devuelve el número de bytes escritos en `buf`.
    fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError>;
    /// Escribe un paquete IP en la interfaz.
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError>;
}

/// Abre la interfaz de túnel de la plataforma actual.
pub fn open_tunnel(config: &TunnelConfig) -> Result<Box<dyn TunnelDevice>, TunError> {
    #[cfg(target_os = "linux")]
    {
        linux::LinuxTun::open(config).map(|t| Box::new(t) as Box<dyn TunnelDevice>)
    }
    #[cfg(windows)]
    {
        windows::open(config)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = config;
        Err(TunError::Unsupported("plataforma no soportada"))
    }
}

/// Nombre del backend de túnel de esta plataforma (para mensajes y `check-config`).
pub fn backend_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux-tun"
    } else if cfg!(windows) {
        "windows-wintun"
    } else {
        "ninguno"
    }
}

/// Dispositivo en memoria para tests y para el modo de prueba sin privilegios.
#[derive(Debug, Default)]
pub struct MemoryDevice {
    name: String,
    mtu: u16,
    /// Paquetes pendientes de leer (como si vinieran del sistema).
    pub inbound: std::collections::VecDeque<Vec<u8>>,
    /// Paquetes escritos por el cliente.
    pub outbound: Vec<Vec<u8>>,
}

impl MemoryDevice {
    /// Crea un dispositivo en memoria.
    pub fn new(mtu: u16) -> Self {
        Self {
            name: "mem0".to_string(),
            mtu,
            ..Self::default()
        }
    }
}

impl TunnelDevice for MemoryDevice {
    fn name(&self) -> &str {
        &self.name
    }
    fn mtu(&self) -> u16 {
        self.mtu
    }
    fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
        let Some(pkt) = self.inbound.pop_front() else {
            return Err(TunError::Io(io::Error::from(io::ErrorKind::WouldBlock)));
        };
        if pkt.len() > buf.len() {
            return Err(TunError::Io(io::Error::from(io::ErrorKind::InvalidInput)));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
        self.outbound.push(packet.to_vec());
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! TUN de Linux mediante `/dev/net/tun`.

    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    use super::{TunError, TunnelConfig, TunnelDevice};

    /// Interfaz TUN de Linux sin cabecera PI (`IFF_NO_PI`).
    #[derive(Debug)]
    pub struct LinuxTun {
        file: File,
        name: String,
        mtu: u16,
    }

    impl LinuxTun {
        /// Crea la interfaz. Requiere `CAP_NET_ADMIN` (normalmente root).
        pub fn open(config: &TunnelConfig) -> Result<Self, TunError> {
            if config.name.is_empty() || config.name.len() >= libc::IFNAMSIZ {
                return Err(TunError::Io(std::io::Error::from(
                    std::io::ErrorKind::InvalidInput,
                )));
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")?;

            // struct ifreq: nombre (IFNAMSIZ) + flags (short) + relleno.
            let mut ifr = [0u8; libc::IFNAMSIZ + 24];
            ifr[..config.name.len()].copy_from_slice(config.name.as_bytes());
            let flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
            ifr[libc::IFNAMSIZ..libc::IFNAMSIZ + 2].copy_from_slice(&flags.to_ne_bytes());

            // SAFETY: `ifr` es un buffer del tamaño de `struct ifreq` y el fd es válido.
            let rc = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    libc::TUNSETIFF as _,
                    ifr.as_mut_ptr() as *mut libc::c_void,
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let end = ifr[..libc::IFNAMSIZ]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(libc::IFNAMSIZ);
            let name = String::from_utf8_lossy(&ifr[..end]).into_owned();
            Ok(Self {
                file,
                name,
                mtu: config.mtu,
            })
        }
    }

    impl TunnelDevice for LinuxTun {
        fn name(&self) -> &str {
            &self.name
        }
        fn mtu(&self) -> u16 {
            self.mtu
        }
        fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, TunError> {
            Ok((&self.file).read(buf)?)
        }
        fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            (&self.file).write_all(packet)?;
            Ok(())
        }
    }
}

#[cfg(windows)]
pub mod windows {
    //! Wintun en Windows (pendiente de enlazar `wintun.dll`).

    use super::{TunError, TunnelConfig, TunnelDevice};

    /// Abre el adaptador Wintun `ExitLagOSS`.
    ///
    /// Todavía no está implementado: se enlazará la DLL firmada de Wintun en el
    /// resto de la Fase 1. Se mantiene la firma para que el cliente compile en
    /// Windows.
    pub fn open(_config: &TunnelConfig) -> Result<Box<dyn TunnelDevice>, TunError> {
        Err(TunError::Unsupported(
            "el adaptador Wintun se implementará en el resto de la Fase 1",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_device_round_trip() {
        let mut dev = MemoryDevice::new(DEFAULT_TUNNEL_MTU);
        dev.inbound.push_back(vec![0x45, 0, 0, 20]);
        let mut buf = [0u8; 64];
        let n = dev.read_packet(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x45, 0, 0, 20]);
        assert!(dev.read_packet(&mut buf).is_err());
        dev.write_packet(&[0x45, 1]).unwrap();
        assert_eq!(dev.outbound, vec![vec![0x45, 1]]);
        assert_eq!(dev.mtu(), 1380);
    }

    #[test]
    fn default_config_matches_platform() {
        let cfg = TunnelConfig::default();
        assert_eq!(cfg.mtu, 1380);
        assert!(!cfg.name.is_empty());
        assert!(!backend_name().is_empty());
    }
}
