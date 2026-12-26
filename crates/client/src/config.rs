//! Carga y validación de `configs/games.toml`.
//!
//! El formato es el de la sección 3 de `docs/02-diseno-tecnico-mvp.md`:
//! una tabla `[defaults]` y una tabla `[games.<id>]` por juego con
//! `udp_ports` (puertos o rangos `"a-b"`) y `cidrs` (`"a.b.c.d/len"`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{bail, Context};
use exitlag_proto::MAX_TUNNEL_MTU;
use serde::Deserialize;

/// Fichero `games.toml` ya validado.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GamesConfig {
    /// Valores por defecto del túnel.
    #[serde(default)]
    pub defaults: Defaults,
    /// Perfiles por identificador de juego (`cs2`, `valorant`, `r6s`...).
    #[serde(default)]
    pub games: BTreeMap<String, GameProfile>,
}

/// Tabla `[defaults]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    /// MTU del túnel.
    #[serde(default = "default_mtu")]
    pub tunnel_mtu: u16,
    /// Modo de duplicación: `off`, `selective` o `always`.
    #[serde(default = "default_dup_mode")]
    pub dup_mode: String,
}

fn default_mtu() -> u16 {
    1380
}

fn default_dup_mode() -> String {
    "selective".to_string()
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            tunnel_mtu: default_mtu(),
            dup_mode: default_dup_mode(),
        }
    }
}

/// Perfil de un juego.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameProfile {
    /// Nombre legible.
    #[serde(default)]
    pub name: Option<String>,
    /// Nota libre.
    #[serde(default)]
    pub note: Option<String>,
    /// Puertos UDP de destino: `"3074"` o `"27015-27140"`.
    #[serde(default)]
    pub udp_ports: Vec<String>,
    /// Prefijos IPv4 de destino.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Origen de los prefijos (`sdr-api`, `discover`...).
    #[serde(default)]
    pub source: Option<String>,
    /// Política de refresco.
    #[serde(default)]
    pub refresh: Option<String>,
}

/// Rango de puertos inclusivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    /// Primer puerto.
    pub start: u16,
    /// Último puerto.
    pub end: u16,
}

/// Interpreta `"3074"` o `"27015-27140"`.
pub fn parse_port_range(s: &str) -> anyhow::Result<PortRange> {
    let s = s.trim();
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s, s),
    };
    let start: u16 = a
        .parse()
        .with_context(|| format!("puerto inválido: {s:?}"))?;
    let end: u16 = b
        .parse()
        .with_context(|| format!("puerto inválido: {s:?}"))?;
    if start == 0 {
        bail!("el puerto 0 no es válido: {s:?}");
    }
    if start > end {
        bail!("rango de puertos invertido: {s:?}");
    }
    Ok(PortRange { start, end })
}

/// Comprueba que `s` es un CIDR IPv4 válido (`"a.b.c.d/len"`, `len` ≤ 32).
pub fn validate_cidr(s: &str) -> anyhow::Result<()> {
    let (ip, len) = s
        .trim()
        .split_once('/')
        .with_context(|| format!("CIDR sin máscara: {s:?}"))?;
    ip.parse::<Ipv4Addr>()
        .with_context(|| format!("IP inválida en {s:?}"))?;
    let prefix: u8 = len
        .parse()
        .with_context(|| format!("máscara inválida en {s:?}"))?;
    if prefix > 32 {
        bail!("máscara mayor que 32 en {s:?}");
    }
    Ok(())
}

impl GamesConfig {
    /// Lee y valida un `games.toml`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("no se pudo leer {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("configuración inválida en {}", path.display()))
    }

    /// Interpreta y valida el contenido de un `games.toml`.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: GamesConfig = toml::from_str(text).context("TOML inválido")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Valida MTU, modo de duplicación, puertos y prefijos.
    pub fn validate(&self) -> anyhow::Result<()> {
        // Con más de MAX_TUNNEL_MTU los datagramas se fragmentarían en un enlace de
        // 1500 bytes, y el relay los descarta.
        if !(576..=MAX_TUNNEL_MTU).contains(&usize::from(self.defaults.tunnel_mtu)) {
            bail!(
                "defaults.tunnel_mtu fuera de rango (576-{MAX_TUNNEL_MTU}): {}",
                self.defaults.tunnel_mtu
            );
        }
        match self.defaults.dup_mode.as_str() {
            "off" | "selective" | "always" => {}
            other => bail!("defaults.dup_mode desconocido: {other:?} (off | selective | always)"),
        }
        if self.games.is_empty() {
            bail!("no hay ningún perfil [games.<id>]");
        }
        for (id, g) in &self.games {
            for p in &g.udp_ports {
                parse_port_range(p).with_context(|| format!("games.{id}.udp_ports"))?;
            }
            for c in &g.cidrs {
                validate_cidr(c).with_context(|| format!("games.{id}.cidrs"))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[defaults]
tunnel_mtu = 1380
dup_mode = "selective"

[games.cs2]
name = "Counter-Strike 2"
udp_ports = ["27015-27140"]
cidrs = ["155.133.246.0/24"]

[games.valorant]
udp_ports = ["7000-8000", "8180-8181"]
cidrs = []
"#;

    #[test]
    fn parses_valid_config() {
        let cfg = GamesConfig::parse(SAMPLE).unwrap();
        assert_eq!(cfg.games.len(), 2);
        assert_eq!(cfg.defaults.tunnel_mtu, 1380);
        assert!(cfg.games["valorant"].cidrs.is_empty());
    }

    #[test]
    fn rejects_bad_values() {
        let bad = [
            r#"[games.x]
cidrs = ["10.0.0.0/33"]"#,
            r#"[games.x]
cidrs = ["10.0.0.0"]"#,
            r#"[games.x]
udp_ports = ["10-5"]"#,
            r#"[games.x]
udp_ports = ["0"]"#,
            "[defaults]
dup_mode = 'mucho'
[games.x]
",
            "[defaults]
tunnel_mtu = 9000
[games.x]
",
            "[defaults]
tunnel_mtu = 1380
",
            "[games.x]
cidr = []
",
        ];
        for b in bad {
            assert!(GamesConfig::parse(b).is_err(), "debería fallar: {b}");
        }
    }

    #[test]
    fn mtu_limit_avoids_fragmentation() {
        let with_mtu = |mtu: u16| format!("[defaults]\ntunnel_mtu = {mtu}\n[games.x]\n");
        assert!(GamesConfig::parse(&with_mtu(1434)).is_ok());
        assert!(GamesConfig::parse(&with_mtu(1435)).is_err());
    }

    #[test]
    fn port_ranges() {
        assert_eq!(
            parse_port_range("3074").unwrap(),
            PortRange {
                start: 3074,
                end: 3074
            }
        );
        assert!(parse_port_range("27015-27140").unwrap().end == 27140);
    }
}
