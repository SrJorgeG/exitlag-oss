//! Framing binario del protocolo v0.1 (cabecera de 22 bytes, big-endian).
//!
//! | Offset | Bytes | Campo        |
//! | ---:   | ---:  | ---          |
//! | 0      | 1     | ver_flags    |
//! | 1      | 1     | type         |
//! | 2      | 4     | session_id   |
//! | 6      | 4     | seq_num      |
//! | 10     | 1     | path_id      |
//! | 11     | 1     | hop          |
//! | 12     | 8     | timestamp_us |
//! | 20     | 2     | payload_len  |

use std::fmt;

/// Longitud de la cabecera en bytes.
pub const HEADER_LEN: usize = 22;
/// Versión del protocolo (bits 7-4 de `ver_flags`).
pub const PROTOCOL_VERSION: u8 = 1;
/// Máximo de saltos de relay; si `hop` lo supera, el paquete se descarta.
pub const MAX_HOP: u8 = 3;
/// MTU del túnel en bytes.
pub const TUNNEL_MTU: usize = 1380;

/// Bit 0 de flags: copia redundante.
pub const FLAG_DUP: u8 = 0b0001;
/// Bit 1 de flags: el paquete va hacia otro relay.
pub const FLAG_CHAIN: u8 = 0b0000_0010;
/// Bit 2 de flags: sentido relay → cliente.
pub const FLAG_DOWN: u8 = 0b0000_0100;
/// Bit 3 de flags: reservado, debe ser 0.
pub const FLAG_RESERVED: u8 = 0b0000_1000;

/// Tipo de paquete (byte 1 de la cabecera).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Paquete IP completo del juego, en ambos sentidos.
    Data = 0x01,
    /// Sonda de ruta; también sirve de latido.
    Probe = 0x02,
    /// Eco de una sonda.
    ProbeAck = 0x03,
    /// Mantiene abierta la NAT del router.
    Keepalive = 0x04,
}

impl PacketType {
    /// Convierte el byte del cable. `CLOSE` (0x05) y `PATH_CTRL` (0x06) están
    /// reservados para fases posteriores y se rechazan en v0.1.
    pub fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            0x01 => Ok(Self::Data),
            0x02 => Ok(Self::Probe),
            0x03 => Ok(Self::ProbeAck),
            0x04 => Ok(Self::Keepalive),
            other => Err(FrameError::UnknownType(other)),
        }
    }

    /// Valor en el cable.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Sentido del paquete. Entra en el nonce para que los contadores de secuencia
/// independientes de cada lado nunca produzcan el mismo nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Cliente → relay (0).
    ClientToRelay = 0,
    /// Relay → cliente (1).
    RelayToClient = 1,
}

/// Flags de la cabecera (bits 3-0 de `ver_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Flags {
    /// Copia redundante (bit 0).
    pub dup: bool,
    /// Va hacia otro relay (bit 1).
    pub chain: bool,
    /// Sentido relay → cliente (bit 2).
    pub down: bool,
}

impl Flags {
    /// Flags de un paquete de subida normal.
    pub const fn uplink() -> Self {
        Self {
            dup: false,
            chain: false,
            down: false,
        }
    }

    /// Flags de un paquete de bajada normal.
    pub const fn downlink() -> Self {
        Self {
            dup: false,
            chain: false,
            down: true,
        }
    }

    /// Sentido que indican los flags.
    pub fn direction(self) -> Direction {
        if self.down {
            Direction::RelayToClient
        } else {
            Direction::ClientToRelay
        }
    }

    /// Codifica los 4 bits de flags.
    pub fn bits(self) -> u8 {
        ((self.dup as u8) * FLAG_DUP)
            | ((self.chain as u8) * FLAG_CHAIN)
            | ((self.down as u8) * FLAG_DOWN)
    }

    fn from_bits(bits: u8) -> Result<Self, FrameError> {
        if bits & FLAG_RESERVED != 0 {
            return Err(FrameError::ReservedFlagSet);
        }
        Ok(Self {
            dup: bits & FLAG_DUP != 0,
            chain: bits & FLAG_CHAIN != 0,
            down: bits & FLAG_DOWN != 0,
        })
    }
}

/// Cabecera de 22 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// Flags.
    pub flags: Flags,
    /// Tipo de paquete.
    pub packet_type: PacketType,
    /// Identificador aleatorio de sesión generado por el cliente.
    pub session_id: u32,
    /// Número de secuencia por sesión y sentido.
    pub seq_num: u32,
    /// Ruta por la que viaja el datagrama (0 directa, 1 encadenada).
    pub path_id: u8,
    /// Saltos de relay.
    pub hop: u8,
    /// Reloj monotónico local del emisor, en microsegundos.
    pub timestamp_us: u64,
    /// Longitud del payload en claro.
    pub payload_len: u16,
}

impl Header {
    /// Crea una cabecera con `hop = 0`.
    pub fn new(
        packet_type: PacketType,
        flags: Flags,
        session_id: u32,
        seq_num: u32,
        path_id: u8,
        timestamp_us: u64,
    ) -> Self {
        Self {
            flags,
            packet_type,
            session_id,
            seq_num,
            path_id,
            hop: 0,
            timestamp_us,
            payload_len: 0,
        }
    }

    /// Serializa la cabecera en 22 bytes.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        self.encode_into(&mut out);
        out
    }

    /// Serializa la cabecera al principio de `out`.
    ///
    /// # Panics
    /// Si `out` tiene menos de 22 bytes.
    pub fn encode_into(&self, out: &mut [u8]) {
        assert!(out.len() >= HEADER_LEN, "buffer menor que la cabecera");
        out[0] = (PROTOCOL_VERSION << 4) | self.flags.bits();
        out[1] = self.packet_type.as_u8();
        out[2..6].copy_from_slice(&self.session_id.to_be_bytes());
        out[6..10].copy_from_slice(&self.seq_num.to_be_bytes());
        out[10] = self.path_id;
        out[11] = self.hop;
        out[12..20].copy_from_slice(&self.timestamp_us.to_be_bytes());
        out[20..22].copy_from_slice(&self.payload_len.to_be_bytes());
    }

    /// Lee la cabecera del principio de `buf` sin copiar el resto del datagrama.
    ///
    /// Valida versión, bit reservado, tipo y límite de saltos. No valida la
    /// longitud del payload: eso lo hace `crypto::open` tras autenticar.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < HEADER_LEN {
            return Err(FrameError::TooShort { len: buf.len() });
        }
        let version = buf[0] >> 4;
        if version != PROTOCOL_VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let flags = Flags::from_bits(buf[0] & 0x0f)?;
        let packet_type = PacketType::from_u8(buf[1])?;
        let hop = buf[11];
        if hop > MAX_HOP {
            return Err(FrameError::HopLimitExceeded(hop));
        }
        Ok(Self {
            flags,
            packet_type,
            session_id: u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]),
            seq_num: u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]),
            path_id: buf[10],
            hop,
            timestamp_us: u64::from_be_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
            payload_len: u16::from_be_bytes([buf[20], buf[21]]),
        })
    }

    /// Lee solo `session_id` de un datagrama, sin validar nada más. Sirve al
    /// relay para localizar la sesión antes de descifrar.
    pub fn peek_session_id(buf: &[u8]) -> Option<u32> {
        if buf.len() < HEADER_LEN {
            return None;
        }
        Some(u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]))
    }
}

/// Payload de PROBE (8 bytes): `probe_id` (4) + `seq_echo_max` (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// Identificador de la sonda.
    pub probe_id: u32,
    /// Mayor `seq_num` de datos recibido por el emisor.
    pub seq_echo_max: u32,
}

/// Longitud del payload de PROBE.
pub const PROBE_LEN: usize = 8;
/// Longitud del payload de PROBE_ACK.
pub const PROBE_ACK_LEN: usize = 28;

impl Probe {
    /// Serializa el payload.
    pub fn encode(&self) -> [u8; PROBE_LEN] {
        let mut out = [0u8; PROBE_LEN];
        out[0..4].copy_from_slice(&self.probe_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq_echo_max.to_be_bytes());
        out
    }

    /// Deserializa el payload.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() != PROBE_LEN {
            return Err(FrameError::InvalidPayloadLength {
                packet_type: PacketType::Probe,
                len: buf.len(),
            });
        }
        Ok(Self {
            probe_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            seq_echo_max: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

/// Payload de PROBE_ACK (28 bytes): `probe_id` (4) + `t1_echo` (8) + `t_recv` (8) + `t_send` (8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeAck {
    /// `probe_id` de la sonda original.
    pub probe_id: u32,
    /// `timestamp_us` de la cabecera de la sonda original.
    pub t1_echo: u64,
    /// Reloj del que responde al recibir la sonda.
    pub t_recv: u64,
    /// Reloj del que responde al enviar el eco.
    pub t_send: u64,
}

impl ProbeAck {
    /// Serializa el payload.
    pub fn encode(&self) -> [u8; PROBE_ACK_LEN] {
        let mut out = [0u8; PROBE_ACK_LEN];
        out[0..4].copy_from_slice(&self.probe_id.to_be_bytes());
        out[4..12].copy_from_slice(&self.t1_echo.to_be_bytes());
        out[12..20].copy_from_slice(&self.t_recv.to_be_bytes());
        out[20..28].copy_from_slice(&self.t_send.to_be_bytes());
        out
    }

    /// Deserializa el payload.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() != PROBE_ACK_LEN {
            return Err(FrameError::InvalidPayloadLength {
                packet_type: PacketType::ProbeAck,
                len: buf.len(),
            });
        }
        let u64_at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[i..i + 8]);
            u64::from_be_bytes(b)
        };
        Ok(Self {
            probe_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            t1_echo: u64_at(4),
            t_recv: u64_at(12),
            t_send: u64_at(20),
        })
    }
}

/// Comprueba que la longitud del payload en claro encaja con el tipo de paquete.
pub fn validate_payload(packet_type: PacketType, payload: &[u8]) -> Result<(), FrameError> {
    let ok = match packet_type {
        PacketType::Data => true,
        PacketType::Probe => payload.len() == PROBE_LEN,
        PacketType::ProbeAck => payload.len() == PROBE_ACK_LEN,
        PacketType::Keepalive => payload.is_empty(),
    };
    if ok {
        Ok(())
    } else {
        Err(FrameError::InvalidPayloadLength {
            packet_type,
            len: payload.len(),
        })
    }
}

/// Errores de framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// El datagrama es más corto que la cabecera.
    TooShort { len: usize },
    /// Versión distinta de 1.
    UnsupportedVersion(u8),
    /// El bit reservado de flags está a 1.
    ReservedFlagSet,
    /// Tipo desconocido o reservado.
    UnknownType(u8),
    /// `hop` mayor que el máximo.
    HopLimitExceeded(u8),
    /// `payload_len` no coincide con el tamaño real.
    LengthMismatch { declared: u16, actual: usize },
    /// Payload con longitud incompatible con el tipo.
    InvalidPayloadLength { packet_type: PacketType, len: usize },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(f, "datagrama demasiado corto ({len} bytes)"),
            Self::UnsupportedVersion(v) => write!(f, "versión no soportada: {v}"),
            Self::ReservedFlagSet => write!(f, "bit de flag reservado a 1"),
            Self::UnknownType(t) => write!(f, "tipo de paquete desconocido: {t:#04x}"),
            Self::HopLimitExceeded(h) => write!(f, "límite de saltos superado: hop={h}"),
            Self::LengthMismatch { declared, actual } => {
                write!(f, "payload_len={declared} pero hay {actual} bytes")
            }
            Self::InvalidPayloadLength { packet_type, len } => {
                write!(f, "payload de {len} bytes inválido para {packet_type:?}")
            }
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(packet_type: PacketType) -> Header {
        Header {
            flags: Flags {
                dup: true,
                chain: false,
                down: true,
            },
            packet_type,
            session_id: 0x0102_0304,
            seq_num: 0xa0b0_c0d0,
            path_id: 1,
            hop: 2,
            timestamp_us: 0x0102_0304_0506_0708,
            payload_len: 0x002a,
        }
    }

    #[test]
    fn header_is_22_bytes_big_endian() {
        let h = sample(PacketType::ProbeAck);
        let b = h.encode();
        assert_eq!(b.len(), 22);
        assert_eq!(
            b,
            [
                0x15, // versión 1, DUP + DOWN
                0x03, // PROBE_ACK
                0x01, 0x02, 0x03, 0x04, // session_id
                0xa0, 0xb0, 0xc0, 0xd0, // seq_num
                0x01, // path_id
                0x02, // hop
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // timestamp_us
                0x00, 0x2a, // payload_len
            ]
        );
    }

    #[test]
    fn header_round_trip_all_types() {
        for t in [
            PacketType::Data,
            PacketType::Probe,
            PacketType::ProbeAck,
            PacketType::Keepalive,
        ] {
            let h = sample(t);
            assert_eq!(Header::decode(&h.encode()).unwrap(), h);
        }
    }

    #[test]
    fn rejects_short_unknown_version_reserved_type_and_hops() {
        let h = sample(PacketType::Data);
        assert_eq!(
            Header::decode(&h.encode()[..21]),
            Err(FrameError::TooShort { len: 21 })
        );

        let mut b = h.encode();
        b[0] = (2 << 4) | (b[0] & 0x0f);
        assert_eq!(Header::decode(&b), Err(FrameError::UnsupportedVersion(2)));

        let mut b = h.encode();
        b[0] |= FLAG_RESERVED;
        assert_eq!(Header::decode(&b), Err(FrameError::ReservedFlagSet));

        for t in [0x00, 0x05, 0x06, 0xff] {
            let mut b = h.encode();
            b[1] = t;
            assert_eq!(Header::decode(&b), Err(FrameError::UnknownType(t)));
        }

        let mut b = h.encode();
        b[11] = 4;
        assert_eq!(Header::decode(&b), Err(FrameError::HopLimitExceeded(4)));
    }

    #[test]
    fn peek_session_id() {
        let h = sample(PacketType::Data);
        assert_eq!(Header::peek_session_id(&h.encode()), Some(0x0102_0304));
        assert_eq!(Header::peek_session_id(&[0; 5]), None);
    }

    #[test]
    fn probe_payloads_round_trip() {
        let p = Probe {
            probe_id: 77,
            seq_echo_max: 123_456,
        };
        assert_eq!(Probe::decode(&p.encode()).unwrap(), p);
        assert!(Probe::decode(&[0; 7]).is_err());

        let a = ProbeAck {
            probe_id: 77,
            t1_echo: 1,
            t_recv: 2,
            t_send: 3,
        };
        assert_eq!(ProbeAck::decode(&a.encode()).unwrap(), a);
        assert!(ProbeAck::decode(&[0; 29]).is_err());
    }

    #[test]
    fn direction_follows_down_flag() {
        assert_eq!(Flags::uplink().direction(), Direction::ClientToRelay);
        assert_eq!(Flags::downlink().direction(), Direction::RelayToClient);
    }
}
