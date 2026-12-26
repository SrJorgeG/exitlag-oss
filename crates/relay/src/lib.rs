//! Relay de egreso de ExitLag OSS.
//!
//! Binario `exitlag-relay`: escucha en UDP 51821, autentica con las PSK
//! configuradas, responde sondas y reenvía el tráfico DATA hacia los destinos
//! permitidos con un socket NAT estable por flujo interior (sesión, origen y destino).

pub mod allowlist;
pub mod server;

/// Paquete IPv4/UDP interior (compartido con el cliente en `exitlag-proto`).
pub use exitlag_proto::ippkt;
pub use server::{Relay, RelayConfig, RelayStats};

/// Lee una PSK hexadecimal de un fichero (se ignoran espacios y saltos de línea).
pub fn read_psk_file(path: &std::path::Path) -> anyhow::Result<exitlag_proto::Psk> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("no se pudo leer la PSK de {}: {e}", path.display()))?;
    exitlag_proto::Psk::from_hex(&text).map_err(Into::into)
}
