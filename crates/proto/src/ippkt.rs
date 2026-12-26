//! Lectura y construcción mínima de paquetes IPv4/UDP interiores.
//!
//! El payload de DATA es el paquete IP completo leído del TUN. El relay de
//! egreso extrae el destino y el contenido UDP, lo envía por el socket NAT y,
//! al recibir la respuesta, reconstruye un paquete IPv4/UDP hacia el cliente
//! con las direcciones invertidas.

use std::net::Ipv4Addr;

/// Longitud mínima de la cabecera IPv4.
pub const IPV4_HEADER_LEN: usize = 20;
/// Longitud de la cabecera UDP.
pub const UDP_HEADER_LEN: usize = 8;
/// Protocolo UDP.
pub const PROTO_UDP: u8 = 17;

/// Paquete IPv4/UDP interior ya interpretado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerUdp {
    /// IP de origen.
    pub src: Ipv4Addr,
    /// IP de destino.
    pub dst: Ipv4Addr,
    /// Puerto de origen.
    pub src_port: u16,
    /// Puerto de destino.
    pub dst_port: u16,
    /// Contenido UDP.
    pub payload: Vec<u8>,
}

/// Motivo por el que un paquete interior no se puede reenviar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InnerError {
    /// Demasiado corto.
    TooShort,
    /// No es IPv4.
    NotIpv4,
    /// No es UDP.
    NotUdp,
    /// Fragmento IP: no se soporta en v0.1.
    Fragmented,
    /// Longitudes incoherentes.
    BadLength,
}

/// Checksum de Internet (RFC 1071). Sobre datos que ya lo incluyen da 0.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum de un segmento TCP o UDP con su pseudo-cabecera IPv4. Con el campo a
/// cero da el valor que hay que escribir; con el campo relleno da 0 si es correcto.
pub fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(protocol);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

/// Interpreta un paquete IPv4/UDP.
pub fn parse_ipv4_udp(pkt: &[u8]) -> Result<InnerUdp, InnerError> {
    if pkt.len() < IPV4_HEADER_LEN {
        return Err(InnerError::TooShort);
    }
    if pkt[0] >> 4 != 4 {
        return Err(InnerError::NotIpv4);
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < IPV4_HEADER_LEN || pkt.len() < ihl + UDP_HEADER_LEN {
        return Err(InnerError::TooShort);
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl + UDP_HEADER_LEN || total_len > pkt.len() {
        return Err(InnerError::BadLength);
    }
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if frag & 0x3fff != 0 {
        return Err(InnerError::Fragmented);
    }
    if pkt[9] != PROTO_UDP {
        return Err(InnerError::NotUdp);
    }
    let udp = &pkt[ihl..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < UDP_HEADER_LEN || udp_len > udp.len() {
        return Err(InnerError::BadLength);
    }
    Ok(InnerUdp {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        src_port: u16::from_be_bytes([udp[0], udp[1]]),
        dst_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload: udp[UDP_HEADER_LEN..udp_len].to_vec(),
    })
}

/// Construye un paquete IPv4/UDP con checksums correctos.
pub fn build_ipv4_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    identification: u16,
) -> Vec<u8> {
    let udp_len = UDP_HEADER_LEN + payload.len();
    let total_len = IPV4_HEADER_LEN + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&identification.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_ck = checksum(&pkt[..IPV4_HEADER_LEN]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    let u = IPV4_HEADER_LEN;
    pkt[u..u + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[u + 2..u + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[u + 8..].copy_from_slice(payload);

    let mut ck = transport_checksum(src, dst, PROTO_UDP, &pkt[u..]);
    if ck == 0 {
        ck = 0xffff;
    }
    pkt[u + 6..u + 8].copy_from_slice(&ck.to_be_bytes());
    pkt
}

/// Comprueba el checksum de la cabecera IPv4.
pub fn ipv4_header_checksum_ok(pkt: &[u8]) -> bool {
    if pkt.len() < IPV4_HEADER_LEN {
        return false;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    pkt.len() >= ihl && checksum(&pkt[..ihl]) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_round_trip() {
        let pkt = build_ipv4_udp(
            "10.77.0.2".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            40000,
            27015,
            b"tick",
            7,
        );
        assert!(ipv4_header_checksum_ok(&pkt));
        let p = parse_ipv4_udp(&pkt).unwrap();
        assert_eq!(p.src_port, 40000);
        assert_eq!(p.dst_port, 27015);
        assert_eq!(p.payload, b"tick");
        assert_eq!(p.dst, Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn rejects_non_udp_and_fragments() {
        let mut pkt = build_ipv4_udp(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 2, b"x", 1);
        pkt[9] = 6;
        assert_eq!(parse_ipv4_udp(&pkt), Err(InnerError::NotUdp));
        pkt[9] = 17;
        pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(parse_ipv4_udp(&pkt), Err(InnerError::Fragmented));
        assert_eq!(parse_ipv4_udp(&[0x45; 10]), Err(InnerError::TooShort));
        assert_eq!(parse_ipv4_udp(&[0x60; 40]), Err(InnerError::NotIpv4));
    }
}
