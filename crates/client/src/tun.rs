//! Interfaz de túnel: TUN en Linux, Wintun en Windows y una en memoria para tests.
//!
//! Según la sección 3 de `docs/02-diseno-tecnico-mvp.md`, el cliente captura el
//! tráfico del juego solo con una interfaz TUN, sin WinDivert ni hooks.
//!
//! Un [`TunnelDevice`] abierto se divide en lector y escritor independientes: el
//! lector bloquea en su propio hilo y el escritor se usa desde las tareas de red.

use std::io;
use std::net::Ipv4Addr;
use std::sync::{mpsc, Arc, Mutex};

/// MTU por defecto del túnel.
pub const DEFAULT_TUNNEL_MTU: u16 = 1380;
/// IP del cliente dentro del túnel.
pub const TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
/// Longitud de prefijo de la red del túnel.
pub const TUNNEL_PREFIX: u8 = 24;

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
    /// La plataforma no está soportada o falta el controlador.
    Unsupported(String),
    /// La interfaz se ha cerrado a petición nuestra.
    Closed,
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
            Self::Closed => f.write_str("interfaz de túnel cerrada"),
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

/// Mitad de lectura. Entrega paquetes IP completos, sin cabecera PI.
pub trait PacketReader: Send {
    /// Espera el siguiente paquete. Devuelve [`TunError::Closed`] tras
    /// [`TunnelCloser::close`].
    fn read_packet(&mut self) -> Result<Vec<u8>, TunError>;
}

/// Mitad de escritura. No bloquea de forma apreciable.
pub trait PacketWriter: Send {
    /// Entrega un paquete IP al sistema.
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError>;
}

/// Desbloquea al lector desde otro hilo para poder parar.
pub trait TunnelCloser: Send + Sync {
    /// Hace que `read_packet` termine con [`TunError::Closed`].
    fn close(&self);
}

/// Las tres partes de una interfaz abierta.
pub struct TunnelHalves {
    /// Lectura.
    pub reader: Box<dyn PacketReader>,
    /// Escritura.
    pub writer: Box<dyn PacketWriter>,
    /// Parada.
    pub closer: Arc<dyn TunnelCloser>,
}

/// Interfaz de túnel abierta.
pub trait TunnelDevice: Send {
    /// Nombre real de la interfaz.
    fn name(&self) -> &str;
    /// MTU configurada.
    fn mtu(&self) -> u16;
    /// Separa lectura y escritura.
    fn split(self: Box<Self>) -> TunnelHalves;
}

/// Nombre del backend de túnel de esta plataforma.
pub fn backend_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux-tun"
    } else if cfg!(windows) {
        "windows-wintun"
    } else {
        "ninguno"
    }
}

/// Interfaz en memoria para tests, con canales en lugar de sistema operativo.
pub struct MemoryDevice {
    mtu: u16,
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    tx: mpsc::Sender<Option<Vec<u8>>>,
    out: mpsc::Sender<Vec<u8>>,
}

/// Lado "sistema operativo" de un [`MemoryDevice`].
pub struct MemoryHost {
    tx: mpsc::Sender<Option<Vec<u8>>>,
    /// Paquetes que el cliente ha inyectado en la interfaz.
    pub injected: mpsc::Receiver<Vec<u8>>,
}

impl MemoryHost {
    /// Simula un paquete que el sistema enruta hacia la interfaz.
    pub fn send(&self, packet: Vec<u8>) {
        let _ = self.tx.send(Some(packet));
    }
}

impl MemoryDevice {
    /// Crea la interfaz y su lado del sistema.
    pub fn new(mtu: u16) -> (Self, MemoryHost) {
        let (tx, rx) = mpsc::channel();
        let (out, injected) = mpsc::channel();
        let host = MemoryHost {
            tx: tx.clone(),
            injected,
        };
        (Self { mtu, rx, tx, out }, host)
    }
}

struct MemoryReader(mpsc::Receiver<Option<Vec<u8>>>);
struct MemoryWriter(mpsc::Sender<Vec<u8>>);
struct MemoryCloser(Mutex<mpsc::Sender<Option<Vec<u8>>>>);

impl PacketReader for MemoryReader {
    fn read_packet(&mut self) -> Result<Vec<u8>, TunError> {
        self.0.recv().ok().flatten().ok_or(TunError::Closed)
    }
}

impl PacketWriter for MemoryWriter {
    fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
        self.0.send(packet.to_vec()).map_err(|_| TunError::Closed)
    }
}

impl TunnelCloser for MemoryCloser {
    fn close(&self) {
        if let Ok(tx) = self.0.lock() {
            let _ = tx.send(None);
        }
    }
}

impl TunnelDevice for MemoryDevice {
    fn name(&self) -> &str {
        "mem0"
    }
    fn mtu(&self) -> u16 {
        self.mtu
    }
    fn split(self: Box<Self>) -> TunnelHalves {
        TunnelHalves {
            reader: Box::new(MemoryReader(self.rx)),
            writer: Box::new(MemoryWriter(self.out)),
            closer: Arc::new(MemoryCloser(Mutex::new(self.tx))),
        }
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    //! TUN de Linux mediante `/dev/net/tun`.

    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::*;

    /// Cada cuánto comprueba el lector si le han pedido parar.
    const POLL_MS: i32 = 200;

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
                return Err(TunError::Io(io::ErrorKind::InvalidInput.into()));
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
                return Err(match io::Error::last_os_error() {
                    // Sin CAP_NET_ADMIN, TUNSETIFF devuelve EPERM.
                    e if e.raw_os_error() == Some(libc::EPERM) => TunError::PermissionDenied,
                    e => TunError::Io(e),
                });
            }
            let end = ifr[..libc::IFNAMSIZ]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(libc::IFNAMSIZ);
            Ok(Self {
                file,
                name: String::from_utf8_lossy(&ifr[..end]).into_owned(),
                mtu: config.mtu,
            })
        }
    }

    struct Reader {
        file: Arc<File>,
        stop: Arc<AtomicBool>,
        buf: Vec<u8>,
    }
    struct Writer(Arc<File>);
    struct Closer(Arc<AtomicBool>);

    impl PacketReader for Reader {
        fn read_packet(&mut self) -> Result<Vec<u8>, TunError> {
            loop {
                if self.stop.load(Ordering::Relaxed) {
                    return Err(TunError::Closed);
                }
                let mut fd = libc::pollfd {
                    fd: self.file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: un único `pollfd` válido durante la llamada.
                let rc = unsafe { libc::poll(&mut fd, 1, POLL_MS) };
                if rc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e.into());
                }
                if rc > 0 {
                    let n = (&*self.file).read(&mut self.buf)?;
                    return Ok(self.buf[..n].to_vec());
                }
            }
        }
    }

    impl PacketWriter for Writer {
        fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            Ok((&*self.0).write_all(packet)?)
        }
    }

    impl TunnelCloser for Closer {
        fn close(&self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    impl TunnelDevice for LinuxTun {
        fn name(&self) -> &str {
            &self.name
        }
        fn mtu(&self) -> u16 {
            self.mtu
        }
        fn split(self: Box<Self>) -> TunnelHalves {
            let file = Arc::new(self.file);
            let stop = Arc::new(AtomicBool::new(false));
            TunnelHalves {
                reader: Box::new(Reader {
                    file: file.clone(),
                    stop: stop.clone(),
                    buf: vec![0; 65_535],
                }),
                writer: Box::new(Writer(file)),
                closer: Arc::new(Closer(stop)),
            }
        }
    }
}

#[cfg(windows)]
pub mod windows {
    //! Adaptador Wintun. `wintun.dll` se carga de la carpeta del ejecutable.

    use std::sync::Arc;

    use super::*;

    /// GUID fijo: así Windows reconoce siempre la misma red y no acumula perfiles.
    const ADAPTER_GUID: u128 = 0x7e1a_90c5_3b52_4f0e_9d61_e817_1a60_5500;
    /// Anillo de 4 MiB: de sobra para el tráfico de un juego y el passthrough.
    const RING_CAPACITY: u32 = 0x40_0000;

    /// Adaptador Wintun con su sesión. Al soltar la última referencia, Wintun
    /// elimina el adaptador y Windows borra con él su IP y sus rutas.
    pub struct WintunDevice {
        session: Arc<wintun::Session>,
        name: String,
        mtu: u16,
        /// LUID, para configurar IP y rutas.
        pub luid: u64,
    }

    fn other(what: &str, e: wintun::Error) -> TunError {
        TunError::Io(io::Error::other(format!("{what}: {e}")))
    }

    impl WintunDevice {
        /// Crea el adaptador y arranca la sesión. Requiere administrador.
        pub fn open(config: &TunnelConfig) -> Result<Self, TunError> {
            let dll = std::env::current_exe()?.with_file_name("wintun.dll");
            if !dll.is_file() {
                return Err(TunError::Unsupported(format!(
                    "falta {}. Descarga Wintun de https://www.wintun.net y copia \
                     bin\\amd64\\wintun.dll junto a exitlag-client.exe",
                    dll.display()
                )));
            }
            // SAFETY: se carga por ruta absoluta la DLL oficial de Wintun que el
            // usuario ha puesto junto al ejecutable.
            let lib = unsafe { wintun::load_from_path(&dll) }.map_err(|e| {
                TunError::Unsupported(format!(
                    "no se pudo cargar {}: {e}. Comprueba que es la versión amd64",
                    dll.display()
                ))
            })?;
            // Si quedó un adaptador nuestro de un cierre brusco, abrirlo y soltarlo
            // no lo borra, pero crear otro con el mismo nombre y GUID lo sustituye.
            let adapter =
                wintun::Adapter::create(&lib, &config.name, "ExitLagOSS", Some(ADAPTER_GUID))
                    .map_err(|e| other("no se pudo crear el adaptador Wintun", e))?;
            // SAFETY: `NET_LUID_LH` es una unión de 64 bits; `Value` siempre es válido.
            let luid = unsafe { adapter.get_luid().Value };
            let session = adapter
                .start_session(RING_CAPACITY)
                .map_err(|e| other("no se pudo iniciar la sesión Wintun", e))?;
            Ok(Self {
                session: Arc::new(session),
                name: config.name.clone(),
                mtu: config.mtu,
                luid,
            })
        }
    }

    struct Reader(Arc<wintun::Session>);
    struct Writer(Arc<wintun::Session>);
    struct Closer(Arc<wintun::Session>);

    impl PacketReader for Reader {
        fn read_packet(&mut self) -> Result<Vec<u8>, TunError> {
            match self.0.receive_blocking() {
                Ok(p) => Ok(p.bytes().to_vec()),
                Err(wintun::Error::ShuttingDown) => Err(TunError::Closed),
                Err(e) => Err(other("lectura de Wintun", e)),
            }
        }
    }

    impl PacketWriter for Writer {
        fn write_packet(&mut self, packet: &[u8]) -> Result<(), TunError> {
            let len = u16::try_from(packet.len())
                .map_err(|_| TunError::Io(io::ErrorKind::InvalidInput.into()))?;
            let mut p = self
                .0
                .allocate_send_packet(len)
                .map_err(|e| other("escritura en Wintun", e))?;
            p.bytes_mut().copy_from_slice(packet);
            self.0.send_packet(p);
            Ok(())
        }
    }

    impl TunnelCloser for Closer {
        fn close(&self) {
            let _ = self.0.shutdown();
        }
    }

    impl TunnelDevice for WintunDevice {
        fn name(&self) -> &str {
            &self.name
        }
        fn mtu(&self) -> u16 {
            self.mtu
        }
        fn split(self: Box<Self>) -> TunnelHalves {
            TunnelHalves {
                reader: Box::new(Reader(self.session.clone())),
                writer: Box::new(Writer(self.session.clone())),
                closer: Arc::new(Closer(self.session)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_device_halves_work_from_different_threads() {
        let (dev, host) = MemoryDevice::new(DEFAULT_TUNNEL_MTU);
        assert_eq!(dev.mtu(), 1380);
        let mut halves = Box::new(dev).split();
        host.send(vec![0x45, 1]);
        let reader = std::thread::spawn(move || {
            let first = halves.reader.read_packet().unwrap();
            (first, halves.reader.read_packet())
        });
        halves.writer.write_packet(&[0x45, 2]).unwrap();
        assert_eq!(host.injected.recv().unwrap(), vec![0x45, 2]);
        halves.closer.close();
        let (first, second) = reader.join().unwrap();
        assert_eq!(first, vec![0x45, 1]);
        assert!(matches!(second, Err(TunError::Closed)));
    }

    #[test]
    fn default_config_matches_platform() {
        let cfg = TunnelConfig::default();
        assert_eq!(cfg.mtu, 1380);
        assert!(!cfg.name.is_empty());
        assert!(!backend_name().is_empty());
    }
}
