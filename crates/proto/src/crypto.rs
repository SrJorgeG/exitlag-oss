//! Cifrado y autenticación con ChaCha20-Poly1305 (RFC 8439).
//!
//! - Clave: PSK de 32 bytes por usuario.
//! - Datos asociados (AAD): los 22 bytes de cabecera, así que nadie puede cambiar
//!   `session_id`, `seq_num`, `path_id`, `hop` ni los flags sin invalidar el tag.
//! - Nonce de 12 bytes: `session_id` (4) + `seq_num` (4) + `path_id` (1) + sentido (1)
//!   + `type` (1) + 0 (1). Las copias de un mismo paquete salen por `path_id`
//!   distintos, y cada sentido lleva su propio contador, así que no se repite
//!   nonce con la misma clave mientras no se repita el `session_id`.

use std::fmt;

use bytes::BytesMut;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};

use crate::frame::{validate_payload, FrameError, Header, HEADER_LEN};

/// Longitud de la PSK en bytes.
pub const PSK_LEN: usize = 32;
/// Longitud de la etiqueta Poly1305 en bytes.
pub const TAG_LEN: usize = 16;
/// Longitud del nonce en bytes.
pub const NONCE_LEN: usize = 12;

/// Clave precompartida de 32 bytes.
#[derive(Clone)]
pub struct Psk([u8; PSK_LEN]);

impl Psk {
    /// Crea la PSK a partir de 32 bytes.
    pub fn from_bytes(bytes: [u8; PSK_LEN]) -> Self {
        Self(bytes)
    }

    /// Lee una PSK en hexadecimal (64 caracteres, espacios alrededor ignorados).
    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let raw = hex::decode(s.trim()).map_err(|_| CryptoError::InvalidPsk)?;
        let arr: [u8; PSK_LEN] = raw.try_into().map_err(|_| CryptoError::InvalidPsk)?;
        Ok(Self(arr))
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(&self.0))
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nunca volcar la clave en logs.
        f.write_str("Psk(<oculta>)")
    }
}

/// Deriva el nonce de 12 bytes de una cabecera según la spec.
pub fn derive_nonce(header: &Header) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[0..4].copy_from_slice(&header.session_id.to_be_bytes());
    n[4..8].copy_from_slice(&header.seq_num.to_be_bytes());
    n[8] = header.path_id;
    n[9] = header.flags.direction() as u8;
    n[10] = header.packet_type.as_u8();
    n[11] = 0;
    n
}

/// Paquete abierto: cabecera autenticada y payload descifrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPacket {
    /// Cabecera.
    pub header: Header,
    /// Payload en claro.
    pub payload: Vec<u8>,
}

/// Vista sin copias de un paquete abierto dentro del buffer recibido.
#[derive(Debug, PartialEq, Eq)]
pub struct SealedPacket<'a> {
    /// Cabecera.
    pub header: Header,
    /// Payload en claro, dentro del buffer de entrada.
    pub payload: &'a [u8],
}

/// Construye un datagrama completo (cabecera + payload cifrado + tag).
///
/// `header.payload_len` se sobrescribe con la longitud real de `payload`.
pub fn seal(psk: &Psk, header: &Header, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = BytesMut::with_capacity(HEADER_LEN + payload.len() + TAG_LEN);
    seal_into(psk, header, payload, &mut out)?;
    Ok(out.to_vec())
}

/// Igual que `seal`, pero añade el datagrama al final de `out` y devuelve
/// cuántos bytes ha escrito. Permite reutilizar buffers.
pub fn seal_into(
    psk: &Psk,
    header: &Header,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<usize, CryptoError> {
    validate_payload(header.packet_type, payload)?;
    let payload_len = u16::try_from(payload.len()).map_err(|_| CryptoError::PayloadTooLarge)?;
    let mut header = *header;
    header.payload_len = payload_len;
    let header_bytes = header.encode();

    let start = out.len();
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(payload);
    let body = &mut out[start + HEADER_LEN..];
    let tag = psk
        .cipher()
        .encrypt_in_place_detached(
            Nonce::from_slice(&derive_nonce(&header)),
            &header_bytes,
            body,
        )
        .map_err(|_| CryptoError::Encrypt)?;
    out.extend_from_slice(&tag);
    Ok(out.len() - start)
}

/// Autentica y descifra un datagrama recibido, devolviendo el payload en un `Vec` nuevo.
pub fn open(psk: &Psk, datagram: &[u8]) -> Result<OpenedPacket, CryptoError> {
    let mut buf = datagram.to_vec();
    let (header, range) = open_in_place(psk, &mut buf)?;
    Ok(OpenedPacket {
        header,
        payload: buf[range].to_vec(),
    })
}

/// Autentica y descifra `buf` en el sitio. Devuelve la cabecera y el rango de
/// `buf` que contiene el payload en claro (sin copias).
pub fn open_in_place(
    psk: &Psk,
    buf: &mut [u8],
) -> Result<(Header, std::ops::Range<usize>), CryptoError> {
    if buf.len() < HEADER_LEN + TAG_LEN {
        return Err(CryptoError::Frame(FrameError::TooShort { len: buf.len() }));
    }
    let header = Header::decode(&buf[..HEADER_LEN])?;
    let ct_len = buf.len() - HEADER_LEN - TAG_LEN;
    if usize::from(header.payload_len) != ct_len {
        return Err(CryptoError::Frame(FrameError::LengthMismatch {
            declared: header.payload_len,
            actual: ct_len,
        }));
    }
    let header_bytes = header.encode();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&buf[HEADER_LEN + ct_len..]);
    psk.cipher()
        .decrypt_in_place_detached(
            Nonce::from_slice(&derive_nonce(&header)),
            &header_bytes,
            &mut buf[HEADER_LEN..HEADER_LEN + ct_len],
            Tag::from_slice(&tag),
        )
        .map_err(|_| CryptoError::Authentication)?;
    let payload = &buf[HEADER_LEN..HEADER_LEN + ct_len];
    validate_payload(header.packet_type, payload).map_err(CryptoError::Frame)?;
    Ok((header, HEADER_LEN..HEADER_LEN + ct_len))
}

/// Variante de conveniencia que devuelve una vista prestada. Descifra sobre una copia
/// del datagrama; para evitar esa copia usa `open_in_place` sobre el buffer de recepción.
pub fn open_owned(psk: &Psk, datagram: &[u8]) -> Result<OpenedPacket, CryptoError> {
    open(psk, datagram)
}

/// Errores de cifrado y autenticación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// La cabecera o las longitudes no son válidas.
    Frame(FrameError),
    /// El tag no verifica: paquete manipulado o clave incorrecta.
    Authentication,
    /// Fallo interno al cifrar.
    Encrypt,
    /// Payload demasiado grande para `payload_len`.
    PayloadTooLarge,
    /// La PSK no es hexadecimal de 32 bytes.
    InvalidPsk,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "trama inválida: {e}"),
            Self::Authentication => write!(
                f,
                "fallo de autenticación (tag inválido o clave incorrecta)"
            ),
            Self::Encrypt => write!(f, "error al cifrar"),
            Self::PayloadTooLarge => write!(f, "payload demasiado grande"),
            Self::InvalidPsk => write!(f, "PSK inválida: se esperan 64 caracteres hexadecimales"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<FrameError> for CryptoError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Flags, PacketType, Probe, ProbeAck};

    fn psk(b: u8) -> Psk {
        Psk::from_bytes([b; 32])
    }

    fn header(t: PacketType, flags: Flags, seq: u32) -> Header {
        Header::new(t, flags, 0xdead_beef, seq, 0, 1_234_567)
    }

    fn payloads() -> Vec<(PacketType, Vec<u8>)> {
        vec![
            (PacketType::Data, b"\x45\x00paquete ip simulado".to_vec()),
            (PacketType::Data, Vec::new()),
            (
                PacketType::Probe,
                Probe {
                    probe_id: 9,
                    seq_echo_max: 42,
                }
                .encode()
                .to_vec(),
            ),
            (
                PacketType::ProbeAck,
                ProbeAck {
                    probe_id: 9,
                    t1_echo: 5,
                    t_recv: 6,
                    t_send: 7,
                }
                .encode()
                .to_vec(),
            ),
            (PacketType::Keepalive, Vec::new()),
        ]
    }

    #[test]
    fn round_trip_all_packet_types_both_directions() {
        for flags in [Flags::uplink(), Flags::downlink()] {
            for (i, (t, payload)) in payloads().into_iter().enumerate() {
                let h = header(t, flags, i as u32);
                let dg = seal(&psk(1), &h, &payload).unwrap();
                assert_eq!(dg.len(), HEADER_LEN + payload.len() + TAG_LEN);
                // La cabecera va en claro.
                let clear = Header::decode(&dg).unwrap();
                assert_eq!(clear.packet_type, t);
                assert_eq!(usize::from(clear.payload_len), payload.len());
                if !payload.is_empty() && t == PacketType::Data {
                    assert_ne!(&dg[HEADER_LEN..HEADER_LEN + payload.len()], &payload[..]);
                }
                let opened = open(&psk(1), &dg).unwrap();
                assert_eq!(opened.header, clear);
                assert_eq!(opened.payload, payload);
            }
        }
    }

    #[test]
    fn open_in_place_returns_payload_range() {
        let payload = b"hola";
        let dg = seal(
            &psk(2),
            &header(PacketType::Data, Flags::uplink(), 1),
            payload,
        )
        .unwrap();
        let mut buf = dg.clone();
        let (h, range) = open_in_place(&psk(2), &mut buf).unwrap();
        assert_eq!(h.packet_type, PacketType::Data);
        assert_eq!(&buf[range], payload);
    }

    #[test]
    fn rejects_tampered_header_payload_or_tag() {
        let payload = b"datos del juego";
        let dg = seal(
            &psk(3),
            &header(PacketType::Data, Flags::uplink(), 5),
            payload,
        )
        .unwrap();
        // session_id
        let mut t = dg.clone();
        t[3] ^= 0x01;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
        // seq_num
        let mut t = dg.clone();
        t[9] ^= 0x01;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
        // path_id
        let mut t = dg.clone();
        t[10] ^= 0x01;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
        // timestamp
        let mut t = dg.clone();
        t[15] ^= 0x80;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
        // payload
        let mut t = dg.clone();
        t[HEADER_LEN + 2] ^= 0x01;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
        // tag
        let mut t = dg.clone();
        let last = t.len() - 1;
        t[last] ^= 0x01;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
    }

    #[test]
    fn rejects_wrong_key() {
        let dg = seal(
            &psk(3),
            &header(PacketType::Keepalive, Flags::uplink(), 1),
            &[],
        )
        .unwrap();
        assert_eq!(open(&psk(4), &dg), Err(CryptoError::Authentication));
    }

    #[test]
    fn rejects_truncation_and_length_mismatch() {
        let dg = seal(
            &psk(3),
            &header(PacketType::Data, Flags::uplink(), 1),
            b"abcdef",
        )
        .unwrap();
        assert!(matches!(
            open(&psk(3), &dg[..HEADER_LEN + TAG_LEN - 1]),
            Err(CryptoError::Frame(FrameError::TooShort { .. }))
        ));
        let mut short = dg.clone();
        short.remove(HEADER_LEN);
        assert!(matches!(
            open(&psk(3), &short),
            Err(CryptoError::Frame(FrameError::LengthMismatch { .. }))
        ));
        let mut long = dg.clone();
        long.push(0);
        assert!(matches!(
            open(&psk(3), &long),
            Err(CryptoError::Frame(FrameError::LengthMismatch { .. }))
        ));
    }

    #[test]
    fn rejects_payload_inconsistent_with_type() {
        let h = header(PacketType::Probe, Flags::uplink(), 1);
        assert!(matches!(
            seal(&psk(1), &h, b"corto"),
            Err(CryptoError::Frame(FrameError::InvalidPayloadLength { .. }))
        ));
        let h = header(PacketType::Keepalive, Flags::uplink(), 1);
        assert!(seal(&psk(1), &h, b"x").is_err());
    }

    #[test]
    fn nonce_layout_and_uniqueness() {
        let mut h = header(PacketType::Probe, Flags::uplink(), 0x0a0b_0c0d);
        h.session_id = 0x0102_0304;
        h.path_id = 1;
        assert_eq!(
            derive_nonce(&h),
            [0x01, 0x02, 0x03, 0x04, 0x0a, 0x0b, 0x0c, 0x0d, 0x01, 0x00, 0x02, 0x00]
        );
        let base = derive_nonce(&h);
        let mut d = h;
        d.flags.down = true;
        assert_ne!(derive_nonce(&d), base);
        let mut p = h;
        p.path_id = 0;
        assert_ne!(derive_nonce(&p), base);
        let mut t = h;
        t.packet_type = PacketType::Data;
        assert_ne!(derive_nonce(&t), base);
        let mut s = h;
        s.seq_num += 1;
        assert_ne!(derive_nonce(&s), base);
    }

    #[test]
    fn direction_is_authenticated() {
        // Cambiar DOWN cambia el nonce y el AAD: no se puede reflejar un paquete.
        let dg = seal(
            &psk(3),
            &header(PacketType::Data, Flags::uplink(), 1),
            b"abc",
        )
        .unwrap();
        let mut t = dg.clone();
        t[0] |= crate::frame::FLAG_DOWN;
        assert_eq!(open(&psk(3), &t), Err(CryptoError::Authentication));
    }

    #[test]
    fn psk_hex_parsing_and_debug() {
        let k = Psk::from_hex(&"ab".repeat(32)).unwrap();
        assert_eq!(k.0, [0xab; 32]);
        assert!(Psk::from_hex("abcd").is_err());
        assert!(Psk::from_hex(&"zz".repeat(32)).is_err());
        assert_eq!(format!("{k:?}"), "Psk(<oculta>)");
    }

    /// Vector de prueba de la RFC 8439, sección 2.8.2.
    #[test]
    fn rfc8439_aead_test_vector() {
        let key: Vec<u8> = (0x80u8..=0x9f).collect();
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag = hex::decode("1ae10b594f09e26a7e902ecbd0600691").unwrap();

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let mut buf = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buf)
            .unwrap();
        assert_eq!(buf, expected_ct);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());

        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &aad,
                &mut buf,
                Tag::from_slice(&expected_tag),
            )
            .unwrap();
        assert_eq!(buf, plaintext);
    }
}
