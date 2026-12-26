//! Protocolo de transporte UDP propio de ExitLag OSS, versión 0.1.
//!
//! Implementa la sección 2 de `docs/02-diseno-tecnico-mvp.md`:
//!
//! - `frame`: cabecera fija de 22 bytes en big-endian, tipos de paquete y payloads de control.
//! - `crypto`: ChaCha20-Poly1305 (RFC 8439) con PSK de 32 bytes, nonce determinista y cabecera como AAD.
//! - `dedup`: ventana deslizante de 128 bits en O(1) con política *first-packet-wins*.
//! - `stats`: RTT, jitter RFC 3550 y pérdida de las sondas.
//!
//! El crate no hace E/S, así que todo se prueba con tests unitarios.
//!
//! Formato de un datagrama: cabecera de 22 bytes en claro pero autenticada,
//! payload cifrado y etiqueta Poly1305 de 16 bytes.

pub mod crypto;
pub mod dedup;
pub mod frame;
pub mod stats;

pub use crypto::{CryptoError, Psk, SealedPacket, PSK_LEN, TAG_LEN};
pub use dedup::{DedupeResult, DedupeWindow, DEDUPE_WINDOW_BITS};
pub use frame::{
    Direction, Flags, FrameError, Header, PacketType, Probe, ProbeAck, HEADER_LEN, MAX_HOP,
    PROTOCOL_VERSION, TUNNEL_MTU,
};

/// Longitud total de la sobrecarga del túnel: cabecera + tag (38 bytes).
pub const TUNNEL_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Tamaño máximo de un datagrama del túnel en el cable: MTU del túnel.
pub const MAX_DATAGRAM_LEN: usize = TUNNEL_MTU;

/// Tamaño máximo del payload en claro de un paquete DATA (paquete IP interior).
pub const MAX_DATA_PAYLOAD: usize = TUNNEL_MTU - TUNNEL_OVERHEAD;
