//! Destinos permitidos del relay de egreso.
//!
//! El relay solo reenvía a los prefijos y puertos de `configs/games.toml`,
//! para que no se pueda usar como proxy abierto. Sin fichero de juegos solo se
//! permite loopback (pruebas locales), salvo que se pase `--allow-any-destination`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use anyhow::{bail, Context};
use serde::Deserialize;

/// Prefijo IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr4 {
    network: u32,
    prefix: u8,
}

impl Cidr4 {
    /// Interpreta `"a.b.c.d/len"`.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (ip, len) = s
            .trim()
            .split_once('/')
            .with_context(|| format!("CIDR sin máscara: {s}"))?;
        let ip: Ipv4Addr = ip.parse().with_context(|| format!("IP inválida en {s}"))?;
        let prefix: u8 = len
            .parse()
            .with_context(|| format!("máscara inválida en {s}"))?;
        if prefix > 32 {
            bail!("máscara mayor que 32 en {s}");
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Ok(Self {
            network: u32::from(ip) & mask,
            prefix,
        })
    }

    /// `true` si la IP pertenece al prefijo.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        };
        u32::from(ip) & mask == self.network
    }
}

/// Rango de puertos inclusivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// Primer puerto.
    pub start: u16,
    /// Último puerto.
    pub end: u16,
}

impl PortRange {
    /// Interpreta `"3074"` o `"27015-27140"`.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (a, b) = match s.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (s, s),
        };
        let start: u16 = a.parse().with_context(|| format!("puerto inválido: {s}"))?;
        let end: u16 = b.parse().with_context(|| format!("puerto inválido: {s}"))?;
        if start > end {
            bail!("rango de puertos invertido: {s}");
        }
        Ok(Self { start, end })
    }

    /// `true` si el puerto está en el rango.
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

// El fichero se comparte con el cliente, así que se declaran también los campos
// que el relay no usa: con `deny_unknown_fields` cualquier otro es un error.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct GamesFile {
    defaults: Option<DefaultsEntry>,
    #[serde(default)]
    games: std::collections::BTreeMap<String, GameEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct DefaultsEntry {
    tunnel_mtu: Option<u16>,
    dup_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct GameEntry {
    name: Option<String>,
    note: Option<String>,
    #[serde(default)]
    udp_ports: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
    source: Option<String>,
    refresh: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GameRule {
    cidrs: Vec<Cidr4>,
    ports: Vec<PortRange>,
}

/// Política de destinos.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AllowList {
    /// Solo 127.0.0.0/8 (por defecto sin `games.toml`).
    LoopbackOnly,
    /// Cualquier destino (solo para pruebas).
    Any,
    /// Prefijos y puertos por juego.
    Games {
        rules: Vec<(String, GameRule)>,
        allow_loopback: bool,
    },
}

impl AllowList {
    /// Carga los perfiles de `games.toml`.
    pub fn from_games_file(path: &Path, allow_loopback: bool) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("no se pudo leer {}", path.display()))?;
        let file: GamesFile = toml::from_str(&text)
            .with_context(|| format!("TOML inválido en {}", path.display()))?;
        let mut rules = Vec::new();
        for (key, g) in file.games {
            // Un perfil sin puertos no puede significar "todos los puertos".
            if !g.cidrs.is_empty() && g.udp_ports.is_empty() {
                bail!("games.{key}: hay cidrs pero falta udp_ports");
            }
            let cidrs = g
                .cidrs
                .iter()
                .map(|c| Cidr4::parse(c))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let ports = g
                .udp_ports
                .iter()
                .map(|p| PortRange::parse(p))
                .collect::<anyhow::Result<Vec<_>>>()?;
            rules.push((key, GameRule { cidrs, ports }));
        }
        Ok(Self::Games {
            rules,
            allow_loopback,
        })
    }

    /// Decide si se permite enviar a `dst:port`.
    pub fn allows(&self, dst: IpAddr, port: u16) -> bool {
        let IpAddr::V4(v4) = dst else {
            return false;
        };
        match self {
            Self::Any => true,
            Self::LoopbackOnly => v4.is_loopback(),
            Self::Games {
                rules,
                allow_loopback,
            } => {
                if *allow_loopback && v4.is_loopback() {
                    return true;
                }
                rules.iter().any(|(_, r)| {
                    r.cidrs.iter().any(|c| c.contains(v4))
                        && r.ports.iter().any(|p| p.contains(port))
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_ports() {
        let c = Cidr4::parse("155.133.246.0/24").unwrap();
        assert!(c.contains("155.133.246.9".parse().unwrap()));
        assert!(!c.contains("155.133.247.9".parse().unwrap()));
        let all = Cidr4::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert!(Cidr4::parse("1.2.3.4/33").is_err());
        let p = PortRange::parse("27015-27140").unwrap();
        assert!(p.contains(27015) && p.contains(27140) && !p.contains(27141));
        assert!(PortRange::parse("3074").unwrap().contains(3074));
        assert!(PortRange::parse("10-5").is_err());
    }

    #[test]
    fn games_file_policy() {
        let dir = std::env::temp_dir().join(format!("exitlag-allow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("games.toml");
        std::fs::write(
            &path,
            "[games.cs2]\nudp_ports = [\"27015-27140\"]\ncidrs = [\"155.133.246.0/24\"]\n\n[games.valorant]\nudp_ports = [\"7000-8000\"]\ncidrs = []\n",
        )
        .unwrap();
        let a = AllowList::from_games_file(&path, false).unwrap();
        assert!(a.allows("155.133.246.10".parse().unwrap(), 27020));
        assert!(!a.allows("155.133.246.10".parse().unwrap(), 443));
        assert!(!a.allows("8.8.8.8".parse().unwrap(), 27020));
        assert!(!a.allows("127.0.0.1".parse().unwrap(), 27020));
        let a = AllowList::from_games_file(&path, true).unwrap();
        assert!(a.allows("127.0.0.1".parse().unwrap(), 1));
        std::fs::remove_dir_all(&dir).ok();

        assert!(AllowList::LoopbackOnly.allows("127.0.0.1".parse().unwrap(), 5));
        assert!(!AllowList::LoopbackOnly.allows("1.1.1.1".parse().unwrap(), 5));
    }

    #[test]
    fn repo_games_file_is_accepted() {
        // El perfil real, con todos los campos que usa el cliente.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/games.toml");
        let a = AllowList::from_games_file(&path, false).unwrap();
        assert!(a.allows("155.133.246.10".parse().unwrap(), 27020));
        // R6S: Azure West Europe y North Europe, puertos de PlayFab.
        for ip in ["20.101.57.9", "20.31.4.4", "52.169.1.1"] {
            assert!(a.allows(ip.parse().unwrap(), 30_000), "{ip}");
            assert!(a.allows(ip.parse().unwrap(), 31_000), "{ip}");
            assert!(!a.allows(ip.parse().unwrap(), 443), "{ip}");
        }
        // Destinos de `exitlag-client bench`, solo en su puerto.
        assert!(a.allows("20.101.57.9".parse().unwrap(), 123));
        assert!(a.allows("1.1.1.1".parse().unwrap(), 53));
        assert!(!a.allows("1.1.1.1".parse().unwrap(), 30_000));
    }

    #[test]
    fn games_file_rejects_typos_and_missing_ports() {
        let path =
            std::env::temp_dir().join(format!("exitlag-allow-typo-{}.toml", std::process::id()));
        for bad in [
            "[games.x]\nudp_port = [\"3074\"]\ncidrs = [\"10.0.0.0/8\"]\n",
            "[games.x]\nudp_ports = [\"3074\"]\ncidr = [\"10.0.0.0/8\"]\n",
            "[games.x]\ncidrs = [\"10.0.0.0/8\"]\n",
            "[games.x]\nudp_ports = []\ncidrs = [\"10.0.0.0/8\"]\n",
            "[game.x]\nudp_ports = [\"3074\"]\n",
            "[defaults]\nmtu = 1380\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(
                AllowList::from_games_file(&path, false).is_err(),
                "debería fallar: {bad}"
            );
        }
        std::fs::remove_file(&path).ok();
    }
}
