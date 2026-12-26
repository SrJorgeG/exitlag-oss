//! Cliente de ExitLag OSS.
//!
//! - [`up`]: sesión de juego completa (interfaz, rutas, bucle de datos y limpieza).
//! - [`engine`]: bucle de datos; [`session`]: sesión v0.1 con el relay.
//! - [`packet`]: clasificación de lo capturado; [`passthrough`]: salida por la
//!   conexión normal de lo que no es del juego; [`egress`]: sockets atados a ella.
//! - [`tun`]: interfaz TUN o Wintun; [`netcfg`]: IP, MTU y rutas; [`cidr`]: prefijos.
//! - [`probe`] y [`bench`]: medidas hacia el relay y comparación directo/relay;
//!   [`bench_json`]: exportación de esa comparación.
//! - [`config`]: `games.toml`; [`discover`]: destinos UDP de una captura de texto.

pub mod bench;
pub mod bench_json;
pub mod cidr;
pub mod config;
pub mod discover;
pub mod egress;
pub mod engine;
pub mod netcfg;
pub mod packet;
pub mod passthrough;
pub mod probe;
pub mod session;
pub mod tun;
pub mod up;

/// Microsegundos de un reloj monotónico del proceso.
pub fn monotonic_us() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}
