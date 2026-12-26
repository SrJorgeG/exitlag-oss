//! Carga y validación de `configs/games.toml`.
//!
//! El formato es el de la sección 3 de `docs/02-diseno-tecnico-mvp.md`:
//! una tabla `[defaults]` y una tabla `[games.<id>]` por juego con
//! `udp_ports` (puertos o rangos `"a-b"`) y `cidrs` (`"a.b.c.d/len"`).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use exitlag_proto::MAX_TUNNEL_MTU;
use serde::Deserialize;

use crate::cidr::Cidr;

/// Perfil reservado para `bench`: autoriza sus destinos en el relay, no es un juego.
pub const BENCH_PROFILE: &str = "bench";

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

/// Regla compilada de un perfil: qué paquetes van por el relay.
#[derive(Debug, Clone, Default)]
pub struct GameRules {
    /// Prefijos de destino.
    pub cidrs: Vec<Cidr>,
    /// Puertos UDP de destino.
    pub ports: Vec<PortRange>,
}

impl GameRules {
    /// `true` si un datagrama UDP hacia `dst:port` es tráfico del juego.
    pub fn matches(&self, dst: Ipv4Addr, port: u16) -> bool {
        self.port_matches(port) && self.cidrs.iter().any(|c| c.contains(dst))
    }

    /// `true` si el puerto está en alguno de los rangos.
    pub fn port_matches(&self, port: u16) -> bool {
        self.ports.iter().any(|r| (r.start..=r.end).contains(&port))
    }
}

impl GameProfile {
    /// Compila puertos y prefijos.
    pub fn rules(&self) -> anyhow::Result<GameRules> {
        Ok(GameRules {
            cidrs: self
                .cidrs
                .iter()
                .map(|c| Cidr::parse(c))
                .collect::<Result<_, _>>()
                .context("cidrs")?,
            ports: self
                .udp_ports
                .iter()
                .map(|p| parse_port_range(p))
                .collect::<Result<_, _>>()
                .context("udp_ports")?,
        })
    }
}

/// Busca `games.toml` si no se indica ruta: carpeta actual, carpeta del
/// ejecutable y `configs/` del repositorio.
pub fn resolve_config_path(explicit: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("games.toml")));
    [
        Some("games.toml".into()),
        exe_dir,
        Some("configs/games.toml".into()),
    ]
    .into_iter()
    .flatten()
    .find(|p| p.is_file())
    .context("no se encuentra games.toml: ponlo junto al ejecutable o usa --config")
}

/// Rechaza prefijos que dejarían el equipo sin red o que no tienen sentido como
/// destino de un juego.
fn check_routable(c: &Cidr) -> anyhow::Result<()> {
    if c.prefix() < 8 {
        bail!("{c} es demasiado amplio: capturaría casi todo el tráfico (mínimo /8)");
    }
    let reserved = [
        (Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8), "red 0.0.0.0/8"),
        (Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8), "loopback"),
        (Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16), "enlace local"),
        (
            Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 3),
            "multicast o reservado",
        ),
        (
            Cidr::new(crate::tun::TUNNEL_IP, crate::tun::TUNNEL_PREFIX),
            "la red del túnel",
        ),
    ];
    for (r, why) in reserved {
        if c.overlaps(&r) {
            bail!("{c} no se puede enrutar por el túnel: se solapa con {why}");
        }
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
        // El Bloc de notas puede añadir un BOM al guardar.
        let text = text.trim_start_matches('\u{feff}');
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
            let rules = g.rules().with_context(|| format!("games.{id}"))?;
            // Sin puertos no se sabe qué es del juego, y no puede significar "todos".
            // El relay rechaza el mismo caso.
            if !rules.cidrs.is_empty() && rules.ports.is_empty() {
                bail!("games.{id}: hay cidrs pero falta udp_ports");
            }
            for c in &rules.cidrs {
                check_routable(c).with_context(|| format!("games.{id}.cidrs"))?;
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
            // Prefijos sin puertos: no puede significar "todos los puertos".
            "[games.x]\ncidrs = ['20.0.0.0/16']\n",
            "[games.x]\ncidrs = ['20.0.0.0/16']\nudp_ports = []\n",
            // Prefijos que romperían la red.
            "[games.x]\ncidrs = ['0.0.0.0/0']\nudp_ports = ['1']\n",
            "[games.x]\ncidrs = ['127.0.0.0/8']\nudp_ports = ['1']\n",
            "[games.x]\ncidrs = ['10.0.0.0/8']\nudp_ports = ['1']\n",
            "[games.x]\ncidrs = ['239.0.0.0/8']\nudp_ports = ['1']\n",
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

    #[test]
    fn missing_ports_error_is_clear() {
        let e = GamesConfig::parse("[games.x]\ncidrs = ['20.0.0.0/16']\n").unwrap_err();
        assert!(format!("{e:#}").contains("games.x: hay cidrs pero falta udp_ports"));
        // Puertos sin prefijos es válido: perfil pendiente de descubrir.
        assert!(GamesConfig::parse("\u{feff}[games.x]\nudp_ports = ['1']\n").is_ok());
    }

    #[test]
    fn repo_config_covers_r6s_without_touching_web_ports() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/games.toml");
        let cfg = GamesConfig::load(&path).unwrap();
        let r6 = cfg.games["r6s"].rules().unwrap();
        // Azure West Europe y North Europe, rango de puertos de PlayFab.
        assert!(r6.matches(Ipv4Addr::new(20, 101, 57, 9), 30_000));
        assert!(r6.matches(Ipv4Addr::new(20, 101, 57, 9), 31_000));
        assert!(!r6.matches(Ipv4Addr::new(20, 101, 57, 9), 443));
        assert!(!r6.matches(Ipv4Addr::new(20, 101, 57, 9), 53));
        assert!(!r6.matches(Ipv4Addr::new(8, 8, 8, 8), 30_000));
        // El relay de Oracle no puede quedar dentro del túnel.
        let relay = Ipv4Addr::new(51, 170, 63, 198);
        assert!(r6.cidrs.iter().all(|c| !c.contains(relay)));
    }
}
