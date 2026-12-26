//! Clasificación de los paquetes que llegan al adaptador del túnel.
//!
//! Las rutas capturan por prefijo, no por puerto ni protocolo, así que aquí se
//! decide qué va por el relay (UDP del juego) y qué sale por la conexión normal.
//! También se reensamblan fragmentos IPv4, porque solo el primero lleva puertos.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use exitlag_proto::ippkt::{
    build_ipv4_udp, checksum, transport_checksum, IPV4_HEADER_LEN, PROTO_UDP, UDP_HEADER_LEN,
};
use exitlag_proto::MAX_TUNNEL_MTU;

use crate::cidr::Cidr;
use crate::config::GameRules;
use crate::tun::{TUNNEL_IP, TUNNEL_PREFIX};

/// Protocolo ICMP.
pub const PROTO_ICMP: u8 = 1;
/// Protocolo TCP.
pub const PROTO_TCP: u8 = 6;

/// Campos de una cabecera IPv4 cuyas longitudes ya se han comprobado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4 {
    /// Longitud de la cabecera, con opciones.
    pub header_len: usize,
    /// Longitud total declarada.
    pub total_len: usize,
    /// Identificador de fragmentación.
    pub id: u16,
    /// Quedan más fragmentos detrás.
    pub more_fragments: bool,
    /// Posición del fragmento en bytes.
    pub fragment_offset: usize,
    /// Protocolo de transporte.
    pub protocol: u8,
    /// Origen.
    pub src: Ipv4Addr,
    /// Destino.
    pub dst: Ipv4Addr,
}

impl Ipv4 {
    /// Lee y valida la cabecera. `None` si no es IPv4 o las longitudes no cuadran.
    pub fn parse(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < IPV4_HEADER_LEN || pkt[0] >> 4 != 4 {
            return None;
        }
        let u16_at = |i: usize| u16::from_be_bytes([pkt[i], pkt[i + 1]]);
        let header_len = usize::from(pkt[0] & 0x0f) * 4;
        let total_len = usize::from(u16_at(2));
        if header_len < IPV4_HEADER_LEN || total_len < header_len || total_len > pkt.len() {
            return None;
        }
        let frag = u16_at(6);
        Some(Self {
            header_len,
            total_len,
            id: u16_at(4),
            more_fragments: frag & 0x2000 != 0,
            fragment_offset: usize::from(frag & 0x1fff) * 8,
            protocol: pkt[9],
            src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        })
    }

    /// `true` si el paquete es un fragmento.
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }
}

/// Datagrama UDP que no va por el relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Origen local.
    pub src: (Ipv4Addr, u16),
    /// Destino.
    pub dst: (Ipv4Addr, u16),
    /// Contenido.
    pub payload: Vec<u8>,
}

/// Qué hacer con un paquete capturado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// UDP del juego: paquete IPv4 listo para el payload de DATA.
    Game {
        /// Paquete normalizado, con los checksums correctos.
        packet: Vec<u8>,
        /// Destino, para las estadísticas.
        dst: (Ipv4Addr, u16),
        /// El checksum que traía no era válido y se ha recalculado.
        repaired: bool,
    },
    /// UDP ajeno al juego (o demasiado grande para el relay).
    PassUdp(UdpDatagram),
    /// Segmento TCP: paquete IPv4 completo.
    PassTcp(Vec<u8>),
    /// ICMP: paquete IPv4 completo.
    PassIcmp(Vec<u8>),
    /// Protocolo que no se puede sacar por la conexión normal.
    Unsupported(u8),
    /// Ruido de la propia interfaz: IPv6, multicast, broadcast o la red del túnel.
    LocalNoise,
    /// Cabeceras incoherentes.
    Invalid,
}

/// Clasifica un paquete IPv4 completo (ya reensamblado).
pub fn classify(pkt: &[u8], rules: &GameRules) -> Verdict {
    if pkt.first().is_some_and(|b| b >> 4 == 6) {
        return Verdict::LocalNoise;
    }
    let Some(ip) = Ipv4::parse(pkt) else {
        return Verdict::Invalid;
    };
    if ip.dst.is_multicast()
        || ip.dst.is_broadcast()
        || ip.dst.is_unspecified()
        || Cidr::new(TUNNEL_IP, TUNNEL_PREFIX).contains(ip.dst)
    {
        return Verdict::LocalNoise;
    }
    if ip.is_fragment() {
        return Verdict::Invalid; // los fragmentos pasan antes por el Reassembler
    }
    let pkt = &pkt[..ip.total_len];
    let segment = &pkt[ip.header_len..];
    match ip.protocol {
        PROTO_UDP => {
            if segment.len() < UDP_HEADER_LEN {
                return Verdict::Invalid;
            }
            let u16_at = |i: usize| u16::from_be_bytes([segment[i], segment[i + 1]]);
            let (sport, dport, len) = (u16_at(0), u16_at(2), usize::from(u16_at(4)));
            if len < UDP_HEADER_LEN || len > segment.len() {
                return Verdict::Invalid;
            }
            let payload = &segment[UDP_HEADER_LEN..len];
            let relayable = ip.src == TUNNEL_IP
                && rules.matches(ip.dst, dport)
                && IPV4_HEADER_LEN + len <= MAX_TUNNEL_MTU;
            if !relayable {
                return Verdict::PassUdp(UdpDatagram {
                    src: (ip.src, sport),
                    dst: (ip.dst, dport),
                    payload: payload.to_vec(),
                });
            }
            // El paquete viene del sistema local, no de la red: un checksum malo
            // significa cálculo delegado en la tarjeta (offload), no corrupción. Se
            // cuenta y se recalcula en vez de tirar el paquete del juego.
            let ip_ok = checksum(&pkt[..ip.header_len]) == 0;
            let udp_ok = u16_at(6) == 0
                || transport_checksum(ip.src, ip.dst, PROTO_UDP, &segment[..len]) == 0;
            Verdict::Game {
                packet: build_ipv4_udp(ip.src, ip.dst, sport, dport, payload, ip.id),
                dst: (ip.dst, dport),
                repaired: !(ip_ok && udp_ok),
            }
        }
        PROTO_TCP => Verdict::PassTcp(pkt.to_vec()),
        PROTO_ICMP => Verdict::PassIcmp(pkt.to_vec()),
        other => Verdict::Unsupported(other),
    }
}

/// Construye un paquete IPv4 con el contenido dado y el checksum de cabecera correcto.
pub fn build_ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, body: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; IPV4_HEADER_LEN];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((IPV4_HEADER_LEN + body.len()) as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = protocol;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    fix_header_checksum(&mut pkt, IPV4_HEADER_LEN);
    pkt.extend_from_slice(body);
    pkt
}

fn fix_header_checksum(pkt: &mut [u8], header_len: usize) {
    pkt[10..12].fill(0);
    let ck = checksum(&pkt[..header_len]);
    pkt[10..12].copy_from_slice(&ck.to_be_bytes());
}

/// Parte un paquete en fragmentos que quepan en `mtu`, con el identificador `id`.
/// Si ya cabe, lo devuelve igual.
pub fn fragment(pkt: Vec<u8>, mtu: usize, id: u16) -> Vec<Vec<u8>> {
    let Some(ip) = Ipv4::parse(&pkt) else {
        return vec![pkt];
    };
    if ip.total_len <= mtu {
        return vec![pkt];
    }
    let step = (mtu - ip.header_len) / 8 * 8;
    let body = &pkt[ip.header_len..ip.total_len];
    let count = body.len().div_ceil(step);
    body.chunks(step)
        .enumerate()
        .map(|(i, chunk)| {
            let mut out = pkt[..ip.header_len].to_vec();
            out[2..4].copy_from_slice(&((ip.header_len + chunk.len()) as u16).to_be_bytes());
            out[4..6].copy_from_slice(&id.to_be_bytes());
            let more = if i + 1 < count { 0x2000 } else { 0 };
            let field = more | (i * step / 8) as u16;
            out[6..8].copy_from_slice(&field.to_be_bytes());
            fix_header_checksum(&mut out, ip.header_len);
            out.extend_from_slice(chunk);
            out
        })
        .collect()
}

type FragmentKey = (Ipv4Addr, Ipv4Addr, u8, u16);

struct Partial {
    started: Instant,
    /// Cabecera del fragmento de posición 0.
    header: Option<Vec<u8>>,
    /// Longitud total del contenido, conocida al llegar el último fragmento.
    total: Option<usize>,
    pieces: Vec<(usize, Vec<u8>)>,
}

/// Reensamblador de fragmentos IPv4 con tope de memoria y de tiempo.
#[derive(Default)]
pub struct Reassembler {
    partial: HashMap<FragmentKey, Partial>,
}

impl Reassembler {
    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_PARTIAL: usize = 64;
    const MAX_BODY: usize = 65_535 - IPV4_HEADER_LEN;

    /// Procesa un paquete. Devuelve el paquete tal cual si no es un fragmento, el
    /// datagrama completo si este era el último trozo, o `None` si faltan trozos.
    pub fn push(&mut self, pkt: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        let ip = match Ipv4::parse(&pkt) {
            Some(ip) if ip.is_fragment() => ip,
            _ => return Some(pkt),
        };
        self.partial
            .retain(|_, p| now.duration_since(p.started) < Self::TIMEOUT);
        let key = (ip.src, ip.dst, ip.protocol, ip.id);
        let body = &pkt[ip.header_len..ip.total_len];
        let end = ip.fragment_offset + body.len();
        let misaligned = ip.more_fragments && body.len() % 8 != 0;
        if body.is_empty() || misaligned || end > Self::MAX_BODY {
            self.partial.remove(&key);
            return None;
        }
        if self.partial.len() >= Self::MAX_PARTIAL && !self.partial.contains_key(&key) {
            return None;
        }
        let p = self.partial.entry(key).or_insert_with(|| Partial {
            started: now,
            header: None,
            total: None,
            pieces: Vec::new(),
        });
        // Un trozo repetido se ignora; uno solapado invalida el datagrama (RFC 5722).
        let range = ip.fragment_offset..end;
        for (off, data) in &p.pieces {
            let other = *off..off + data.len();
            if other == range {
                return None;
            }
            if other.start < range.end && range.start < other.end {
                self.partial.remove(&key);
                return None;
            }
        }
        if ip.fragment_offset == 0 {
            p.header = Some(pkt[..ip.header_len].to_vec());
        }
        if !ip.more_fragments {
            p.total = Some(end);
        }
        p.pieces.push((ip.fragment_offset, body.to_vec()));
        let have: usize = p.pieces.iter().map(|(_, d)| d.len()).sum();
        if p.header.is_none() || p.total != Some(have) {
            return None;
        }
        let mut p = self.partial.remove(&key)?;
        p.pieces.sort_by_key(|(off, _)| *off);
        let mut out = p.header?;
        let header_len = out.len();
        for (_, data) in p.pieces {
            out.extend_from_slice(&data);
        }
        let total = u16::try_from(out.len()).ok()?;
        out[2..4].copy_from_slice(&total.to_be_bytes());
        out[6..8].fill(0);
        fix_header_checksum(&mut out, header_len);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortRange;
    use exitlag_proto::ippkt::{ipv4_header_checksum_ok, parse_ipv4_udp};

    const GAME: Ipv4Addr = Ipv4Addr::new(20, 101, 1, 2);

    fn rules() -> GameRules {
        GameRules {
            cidrs: vec![Cidr::parse("20.101.0.0/16").unwrap()],
            ports: vec![PortRange {
                start: 30_000,
                end: 31_000,
            }],
        }
    }

    fn udp(dst: Ipv4Addr, port: u16, body: &[u8]) -> Vec<u8> {
        build_ipv4_udp(TUNNEL_IP, dst, 50_123, port, body, 7)
    }

    #[test]
    fn game_udp_goes_to_the_relay_unchanged() {
        let pkt = udp(GAME, 30_100, b"tick");
        let Verdict::Game {
            packet,
            dst,
            repaired,
        } = classify(&pkt, &rules())
        else {
            panic!()
        };
        assert_eq!(packet, pkt);
        assert_eq!(dst, (GAME, 30_100));
        assert!(!repaired);
        // Bytes de relleno tras total_len: se ignoran.
        let mut padded = pkt.clone();
        padded.extend_from_slice(&[0xaa; 6]);
        assert!(
            matches!(classify(&padded, &rules()), Verdict::Game { packet, .. } if packet == pkt)
        );
    }

    #[test]
    fn bad_or_missing_checksums_are_repaired() {
        let good = udp(GAME, 30_100, b"tick");
        for (index, expect_repair) in [(10, true), (26, true)] {
            let mut pkt = good.clone();
            pkt[index] ^= 0x55;
            let Verdict::Game {
                packet, repaired, ..
            } = classify(&pkt, &rules())
            else {
                panic!()
            };
            assert_eq!(packet, good);
            assert_eq!(repaired, expect_repair);
        }
        // Checksum UDP 0 = "no calculado", permitido en IPv4.
        let mut pkt = good.clone();
        pkt[26..28].fill(0);
        assert!(
            matches!(classify(&pkt, &rules()), Verdict::Game { packet, repaired: false, .. } if packet == good)
        );
    }

    #[test]
    fn everything_else_is_passed_through_not_dropped() {
        let r = rules();
        // Puerto ajeno (DNS) y IP fuera del perfil.
        for (dst, port) in [(GAME, 53), (GAME, 443), (Ipv4Addr::new(9, 9, 9, 9), 30_100)] {
            let Verdict::PassUdp(d) = classify(&udp(dst, port, b"q"), &r) else {
                panic!("{dst}:{port}")
            };
            assert_eq!(d.src, (TUNNEL_IP, 50_123));
            assert_eq!(d.dst, (dst, port));
            assert_eq!(d.payload, b"q");
        }
        // Demasiado grande para un datagrama del relay.
        assert!(matches!(
            classify(&udp(GAME, 30_100, &[0; 1407]), &r),
            Verdict::PassUdp(_)
        ));
        assert!(matches!(
            classify(&udp(GAME, 30_100, &[0; 1406]), &r),
            Verdict::Game { .. }
        ));
        let with_proto = |p: u8| build_ipv4(TUNNEL_IP, GAME, p, &[0; 20]);
        assert!(matches!(
            classify(&with_proto(PROTO_TCP), &r),
            Verdict::PassTcp(_)
        ));
        assert!(matches!(
            classify(&with_proto(PROTO_ICMP), &r),
            Verdict::PassIcmp(_)
        ));
        assert_eq!(classify(&with_proto(47), &r), Verdict::Unsupported(47));
        // Con otra IP de origen el relay devolvería la respuesta a una IP ajena.
        let other = build_ipv4_udp(Ipv4Addr::new(192, 168, 1, 5), GAME, 1, 30_100, b"x", 0);
        assert!(matches!(classify(&other, &r), Verdict::PassUdp(_)));
    }

    #[test]
    fn noise_and_malformed_packets() {
        let r = rules();
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert_eq!(classify(&v6, &r), Verdict::LocalNoise);
        for dst in [[224, 0, 0, 251], [255, 255, 255, 255], [10, 99, 0, 255]] {
            assert_eq!(
                classify(&udp(dst.into(), 5353, b""), &r),
                Verdict::LocalNoise
            );
        }
        let good = udp(GAME, 30_100, b"tick");
        let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = good.clone();
            f(&mut p);
            classify(&p, &r)
        };
        assert_eq!(classify(&[], &r), Verdict::Invalid);
        assert_eq!(mutate(&|p| p.truncate(19)), Verdict::Invalid);
        assert_eq!(mutate(&|p| p[0] = 0x44), Verdict::Invalid, "IHL < 5");
        assert_eq!(
            mutate(&|p| p[0] = 0x4f),
            Verdict::Invalid,
            "IHL mayor que el paquete"
        );
        assert_eq!(mutate(&|p| p[3] += 1), Verdict::Invalid, "total_len de más");
        assert_eq!(
            mutate(&|p| p[25] = 200),
            Verdict::Invalid,
            "longitud UDP de más"
        );
        assert_eq!(mutate(&|p| p[25] = 7), Verdict::Invalid, "longitud UDP < 8");
    }

    /// Bytes al azar y paquetes válidos con cambios al azar: nada puede hacer panic,
    /// y lo que se clasifica como juego tiene que ser un paquete correcto.
    #[test]
    fn random_and_mutated_packets_never_panic() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(1);
        let rules = rules();
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        let mut seeds = fragment(udp(GAME, 30_100, &[1; 3000]), 1380, 3);
        seeds.push(udp(GAME, 30_100, b"tick"));
        seeds.push(build_ipv4(TUNNEL_IP, GAME, PROTO_TCP, &[0x50; 40]));
        for i in 0..200_000 {
            let mut pkt = if i % 4 == 0 {
                (0..rng.gen_range(0..80)).map(|_| rng.gen()).collect()
            } else {
                seeds[rng.gen_range(0..seeds.len())].clone()
            };
            for _ in 0..rng.gen_range(0..4) {
                if !pkt.is_empty() {
                    // Sobre todo en las cabeceras.
                    let at = rng.gen_range(0..pkt.len().min(48));
                    pkt[at] = rng.gen();
                }
            }
            if rng.gen_ratio(1, 8) {
                pkt.truncate(rng.gen_range(0..=pkt.len()));
            }
            let _ = parse_ipv4_udp(&pkt);
            let _ = fragment(pkt.clone(), 576, 1);
            if let Verdict::Game { packet, dst, .. } = classify(&pkt, &rules) {
                let u = parse_ipv4_udp(&packet).unwrap();
                assert!(ipv4_header_checksum_ok(&packet));
                assert!(rules.matches(dst.0, dst.1) && (u.dst, u.dst_port) == dst);
            }
            if let Some(whole) = reassembler.push(pkt, now) {
                let _ = classify(&whole, &rules);
            }
        }
    }

    #[test]
    fn ip_options_are_handled() {
        let plain = udp(GAME, 30_100, b"tick");
        let mut pkt = plain[..20].to_vec();
        pkt[0] = 0x46;
        pkt[3] += 4;
        pkt.extend_from_slice(&[1, 1, 1, 0]);
        fix_header_checksum(&mut pkt, 24);
        pkt.extend_from_slice(&plain[20..]);
        assert!(
            matches!(classify(&pkt, &rules()), Verdict::Game { packet, repaired: false, .. } if packet == plain)
        );
    }

    #[test]
    fn fragments_round_trip_in_any_order() {
        let body: Vec<u8> = (0..4000).map(|i| i as u8).collect();
        let pkt = udp(GAME, 53, &body);
        let frags = fragment(pkt.clone(), 1380, 99);
        assert_eq!(frags.len(), 3);
        for f in &frags {
            assert!(f.len() <= 1380 && ipv4_header_checksum_ok(f));
            assert_eq!(classify(f, &rules()), Verdict::Invalid);
        }
        for order in [[0, 1, 2], [2, 0, 1], [1, 2, 0]] {
            let mut r = Reassembler::default();
            let now = Instant::now();
            let mut done = None;
            for i in order {
                assert!(done.is_none());
                done = r.push(frags[i].clone(), now);
            }
            let whole = done.expect("completo");
            assert!(ipv4_header_checksum_ok(&whole));
            assert_eq!(parse_ipv4_udp(&whole).unwrap().payload, body);
            assert!(r.partial.is_empty());
        }
        // Un paquete normal pasa sin tocarse y uno que cabe no se parte.
        assert_eq!(
            Reassembler::default().push(pkt.clone(), Instant::now()),
            Some(pkt)
        );
        assert_eq!(fragment(udp(GAME, 1, b"x"), 1380, 0).len(), 1);
    }

    #[test]
    fn reassembly_rejects_overlaps_and_expires() {
        let frags = fragment(udp(GAME, 53, &[7; 3000]), 1380, 5);
        let now = Instant::now();
        let mut r = Reassembler::default();
        assert!(r.push(frags[0].clone(), now).is_none());
        assert!(r.push(frags[0].clone(), now).is_none(), "duplicado inocuo");
        assert_eq!(r.partial.len(), 1);
        let mut overlap = frags[1].clone();
        overlap[7] -= 1; // ocho bytes antes: pisa el primer fragmento
        assert!(r.push(overlap, now).is_none());
        assert!(r.partial.is_empty());

        assert!(r.push(frags[0].clone(), now).is_none());
        let later = now + Duration::from_secs(6);
        assert!(r.push(frags[1].clone(), later).is_none());
        assert!(
            r.push(frags[2].clone(), later).is_none(),
            "el primero caducó"
        );
        // Tope de datagramas a medias.
        for id in 0..200u16 {
            let mut f = frags[0].clone();
            f[4..6].copy_from_slice(&(1000 + id).to_be_bytes());
            r.push(f, later);
        }
        assert!(r.partial.len() <= Reassembler::MAX_PARTIAL);
    }
}
