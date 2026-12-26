//! Cliente de ExitLag OSS.
//!
//! Módulos:
//!
//! - [`config`]: carga y validación de `configs/games.toml`.
//! - [`probe`]: sondas `PROBE` cifradas hacia el relay y cálculo de RTT, jitter
//!   RFC 3550 y pérdida.
//! - [`tun`]: abstracción [`tun::TunnelDevice`] preparada para Linux (`/dev/net/tun`)
//!   y Windows (Wintun). Abrir el dispositivo real requiere privilegios, pero
//!   compilar y ejecutar los tests no.
//!
//! El bucle de datos de una ruta (leer del TUN, cifrar `DATA`, enviar al relay y
//! escribir la bajada en el TUN) se completa en el resto de la Fase 1.

pub mod config;
pub mod probe;
pub mod tun;

/// Microsegundos de un reloj monotónico del proceso.
pub fn monotonic_us() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}
