//! Destinos UDP de una partida a partir de una captura en texto.
//!
//! El cliente no captura tráfico fuera del túnel: eso lo hace `pktmon`, incluido en
//! Windows (o `tcpdump` en Linux), y aquí solo se interpreta su salida. Sirve para
//! comprobar si los servidores reales caen dentro del perfil de `games.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::cidr::Cidr;
use crate::config::GameRules;

/// Destino remoto observado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// IP.
    pub ip: Ipv4Addr,
    /// Puerto UDP.
    pub port: u16,
    /// Paquetes en ambos sentidos. `pktmon` repite cada paquete en varias capas.
    pub packets: u64,
}

/// Decodifica un fichero de texto en UTF-8 o UTF-16 (PowerShell).
pub fn decode_text(bytes: &[u8]) -> String {
    let utf16 = |f: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| f([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, ..] => utf16(u16::from_le_bytes),
        [0xfe, 0xff, ..] => utf16(u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// `"20.1.2.3.30012"` → IP y puerto.
fn endpoint(s: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip, port) = s.trim_end_matches([':', ',']).rsplit_once('.')?;
    Some((ip.parse().ok()?, port.parse().ok()?))
}

fn is_local(ip: Ipv4Addr) -> bool {
    let cgnat = Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || cgnat.contains(ip)
}

/// Extrae los destinos remotos, de más a menos paquetes. Con `local_ports` solo
/// cuenta los flujos de esos puertos locales (los del proceso del juego).
pub fn parse_capture(text: &str, local_ports: Option<&BTreeSet<u16>>) -> Vec<Remote> {
    let mut found: BTreeMap<(Ipv4Addr, u16), u64> = BTreeMap::new();
    // "Flags [" identifica a TCP en el formato de tcpdump, que pktmon imita.
    for line in text.lines().filter(|l| !l.contains("Flags [")) {
        let words: Vec<&str> = line.split_whitespace().collect();
        for w in words.windows(3).filter(|w| w[1] == ">") {
            let (Some(a), Some(b)) = (endpoint(w[0]), endpoint(w[2])) else {
                continue;
            };
            let (local, remote) = match (is_local(a.0), is_local(b.0)) {
                (true, false) => (a, b),
                (false, true) => (b, a),
                _ => continue,
            };
            let wanted = local_ports.is_none_or(|p| p.contains(&local.1));
            if wanted && !remote.0.is_multicast() && !remote.0.is_broadcast() {
                *found.entry(remote).or_default() += 1;
            }
        }
    }
    let mut out: Vec<Remote> = found
        .into_iter()
        .map(|((ip, port), packets)| Remote { ip, port, packets })
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.packets));
    out
}

/// Informe legible, con los prefijos /24 que faltan en el perfil.
pub fn report(remotes: &[Remote], rules: &GameRules) -> String {
    use std::fmt::Write;
    if remotes.is_empty() {
        return "No se ha encontrado ningún flujo UDP con Internet en la captura.\n".into();
    }
    let mut s = format!("{:<22} {:>9}  en el perfil\n", "destino", "paquetes");
    let mut missing = BTreeSet::new();
    for r in remotes {
        let cidr = rules.cidrs.iter().any(|c| c.contains(r.ip));
        let verdict = match (cidr, rules.port_matches(r.port)) {
            (true, true) => "sí",
            (true, false) => "IP sí, puerto NO",
            (false, true) => "IP NO, puerto sí",
            (false, false) => "no",
        };
        if !cidr {
            missing.insert(Cidr::new(r.ip, 24));
        }
        let dst = format!("{}:{}", r.ip, r.port);
        let _ = writeln!(s, "{dst:<22} {:>9}  {verdict}", r.packets);
    }
    s.push_str(
        "\nEl servidor de la partida suele ser el destino con más paquetes. DNS (53), voz y\n\
         otros programas también aparecen: no los añadas al perfil.\n",
    );
    if !missing.is_empty() {
        s.push_str("Prefijos /24 que no están en el perfil:\n");
        for c in missing {
            let _ = writeln!(s, "  \"{c}\",");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortRange;

    const CAPTURE: &str = "\
17:20:31.10 PktGroupId 1, PktNumber 1, Appearance 1, Direction Tx , Type Ethernet , Component 9
\t00-11 > 22-33, ethertype IPv4 (0x0800), length 90: 192.168.1.20.50123 > 20.101.7.8.30042: UDP, length 48
\t22-33 > 00-11, ethertype IPv4 (0x0800), length 90: 20.101.7.8.30042 > 192.168.1.20.50123: UDP, length 48
12:00:00 IP 10.99.0.2.50124 > 40.1.2.3.30001: UDP, length 10
12:00:00 IP 192.168.1.20.6000 > 192.168.1.1.53: 1+ A? example.com. (29)
12:00:00 IP 192.168.1.20.6000 > 239.255.255.250.1900: UDP, length 100
12:00:00 IP 192.168.1.20.7000 > 20.101.7.8.443: Flags [S], seq 1
basura > más basura
";

    #[test]
    fn extracts_remote_endpoints() {
        let all = parse_capture(CAPTURE, None);
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!((all[0].port, all[0].packets), (30_042, 2));
        assert_eq!(all[1].ip, Ipv4Addr::new(40, 1, 2, 3));
        let only = parse_capture(CAPTURE, Some(&BTreeSet::from([50_124])));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].port, 30_001);
    }

    #[test]
    fn report_marks_what_is_missing() {
        let rules = GameRules {
            cidrs: vec![Cidr::parse("20.101.0.0/16").unwrap()],
            ports: vec![PortRange {
                start: 30_000,
                end: 31_000,
            }],
        };
        let r = report(&parse_capture(CAPTURE, None), &rules);
        assert!(
            r.contains("\"40.1.2.0/24\"") && !r.contains("\"20.101.7.0/24\""),
            "{r}"
        );
        assert!(report(&[], &rules).contains("ningún flujo"));
    }

    #[test]
    fn decodes_powershell_utf16() {
        let text = "a > ñ";
        let mut le = vec![0xff, 0xfe];
        le.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_text(&le), text);
        assert_eq!(decode_text(text.as_bytes()), text);
    }
}
