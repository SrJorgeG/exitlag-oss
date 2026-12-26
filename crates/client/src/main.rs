//! CLI del cliente `exitlag-client`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Args, Parser, Subcommand};
use exitlag_client::config::GamesConfig;
use exitlag_client::probe::{run_probes, ProbeOptions};
use exitlag_client::tun::{backend_name, open_tunnel, TunnelConfig};
use exitlag_proto::Psk;

/// Cliente de ExitLag OSS (protocolo UDP v0.1).
#[derive(Debug, Parser)]
#[command(name = "exitlag-client", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Mide RTT, jitter y pérdida hacia un relay con sondas PROBE cifradas.
    Probe(ProbeArgs),
    /// Arranca el túnel de una ruta para un juego (esqueleto en esta fase).
    Run(RunArgs),
    /// Carga y valida configs/games.toml.
    CheckConfig(CheckConfigArgs),
}

#[derive(Debug, Args)]
struct PskArgs {
    /// Fichero con la PSK en hexadecimal (64 caracteres).
    #[arg(long, env = "EXITLAG_PSK_FILE")]
    psk_file: Option<PathBuf>,
    /// PSK en hexadecimal. Preferible usar --psk-file.
    #[arg(long, env = "EXITLAG_PSK_HEX", hide_env_values = true)]
    psk_hex: Option<String>,
}

impl PskArgs {
    fn load(&self) -> anyhow::Result<Psk> {
        // Cada una puede venir de la línea de órdenes o del entorno: no se elige
        // una clave en silencio.
        if self.psk_file.is_some() && self.psk_hex.is_some() {
            bail!(
                "hay dos PSK indicadas: usa solo --psk-file (o EXITLAG_PSK_FILE) \
                 o solo --psk-hex (o EXITLAG_PSK_HEX)"
            );
        }
        if let Some(p) = &self.psk_file {
            let text = std::fs::read_to_string(p)
                .with_context(|| format!("no se pudo leer la PSK de {}", p.display()))?;
            let line = text
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .context("el fichero de PSK está vacío")?;
            return Psk::from_hex(line).context("PSK inválida en el fichero");
        }
        if let Some(h) = &self.psk_hex {
            return Psk::from_hex(h).context("--psk-hex inválida");
        }
        bail!("indica la PSK con --psk-file o --psk-hex")
    }
}

#[derive(Debug, Args)]
struct ProbeArgs {
    /// Relay de destino (host:puerto), por ejemplo 51.170.63.198:51821.
    #[arg(long)]
    relay: SocketAddr,
    #[command(flatten)]
    psk: PskArgs,
    /// Número de sondas.
    #[arg(long, default_value_t = 20)]
    count: u32,
    /// Intervalo entre sondas, en milisegundos (1-60000).
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    interval_ms: u64,
    /// Espera máxima del PROBE_ACK de cada sonda, en milisegundos (1-60000).
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    timeout_ms: u64,
    /// Ruta (path_id) de las sondas.
    #[arg(long, default_value_t = 0)]
    path_id: u8,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Relay de egreso (host:puerto).
    #[arg(long)]
    relay: SocketAddr,
    #[command(flatten)]
    psk: PskArgs,
    /// Perfiles de juego.
    #[arg(long, default_value = "configs/games.toml")]
    games_config: PathBuf,
    /// Juego cuyo perfil se enruta por el túnel (cs2, valorant, r6s).
    #[arg(long)]
    game: String,
    /// Nombre de la interfaz de túnel.
    #[arg(long)]
    tun_name: Option<String>,
    /// Solo valida la configuración y muestra las rutas previstas, sin abrir el TUN.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct CheckConfigArgs {
    /// Fichero de perfiles de juego.
    #[arg(long, default_value = "configs/games.toml")]
    games_config: PathBuf,
}

fn check_config(args: &CheckConfigArgs) -> anyhow::Result<()> {
    let cfg = GamesConfig::load(&args.games_config)?;
    println!(
        "{}: OK (MTU {}, duplicación {})",
        args.games_config.display(),
        cfg.defaults.tunnel_mtu,
        cfg.defaults.dup_mode
    );
    for (id, g) in &cfg.games {
        println!(
            "  {id}: {} · {} puertos/rangos UDP · {} prefijos{}",
            g.name.as_deref().unwrap_or(id),
            g.udp_ports.len(),
            g.cidrs.len(),
            if g.cidrs.is_empty() {
                " (pendiente de descubrimiento)"
            } else {
                ""
            }
        );
    }
    Ok(())
}

async fn probe(args: ProbeArgs) -> anyhow::Result<()> {
    let psk = args.psk.load()?;
    let mut opts = ProbeOptions::new(args.relay, psk);
    opts.count = args.count;
    opts.interval = Duration::from_millis(args.interval_ms);
    opts.timeout = Duration::from_millis(args.timeout_ms);
    opts.path_id = args.path_id;
    let report = run_probes(&opts).await?;

    let ms = |us: f64| us / 1000.0;
    println!(
        "relay {} · ruta {} · sesión {:08x}",
        args.relay, args.path_id, report.session_id
    );
    println!(
        "enviadas {} · recibidas {} · pérdida {:.1} %",
        report.sent,
        report.received,
        report.loss_percent()
    );
    match (
        report.stats.min_rtt_us(),
        report.stats.avg_rtt_us(),
        report.stats.max_rtt_us(),
    ) {
        (Some(min), Some(avg), Some(max)) => println!(
            "RTT min/avg/max = {:.3}/{:.3}/{:.3} ms · srtt {:.3} ms · jitter {:.3} ms",
            ms(min as f64),
            ms(avg),
            ms(max as f64),
            ms(report.stats.srtt_us().unwrap_or(0.0)),
            ms(report.stats.jitter_us()),
        ),
        _ => println!("sin respuestas: no hay muestras de RTT"),
    }
    if report.received == 0 {
        bail!("ninguna sonda obtuvo respuesta del relay");
    }
    Ok(())
}

fn run(args: RunArgs) -> anyhow::Result<()> {
    let cfg = GamesConfig::load(&args.games_config)?;
    let Some(game) = cfg.games.get(&args.game) else {
        bail!(
            "juego desconocido: {:?} (disponibles: {})",
            args.game,
            cfg.games.keys().cloned().collect::<Vec<_>>().join(", ")
        );
    };
    // La PSK se valida ya, aunque el bucle de datos llegue después.
    let _psk = args.psk.load()?;

    let mut tun = TunnelConfig {
        mtu: cfg.defaults.tunnel_mtu,
        ..TunnelConfig::default()
    };
    if let Some(n) = &args.tun_name {
        tun.name = n.clone();
    }
    println!(
        "juego {} · relay {} · interfaz {} ({}) · MTU {}",
        args.game,
        args.relay,
        tun.name,
        backend_name(),
        tun.mtu
    );
    println!("prefijos a enrutar por el túnel: {}", game.cidrs.len());
    for c in &game.cidrs {
        println!("  {c}");
    }
    if game.cidrs.is_empty() {
        println!("  (ninguno: este juego necesita el modo descubrimiento)");
    }
    if args.dry_run {
        return Ok(());
    }
    let dev = open_tunnel(&tun)?;
    println!("interfaz {} abierta", dev.name());
    bail!("el bucle de datos del túnel todavía no está implementado; usa --dry-run o el subcomando probe");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    match Cli::parse().command {
        Command::Probe(a) => probe(a).await,
        Command::Run(a) => run(a),
        Command::CheckConfig(a) => check_config(&a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_psk_sources_are_an_error() {
        let hex = "ab".repeat(32);
        let args = |file: Option<&str>, hex: Option<&str>| PskArgs {
            psk_file: file.map(PathBuf::from),
            psk_hex: hex.map(String::from),
        };
        let err = args(Some("/no/existe"), Some(&hex)).load().unwrap_err();
        assert!(err.to_string().contains("dos PSK"), "{err}");
        assert!(args(None, Some(&hex)).load().is_ok());
        assert!(args(None, None).load().is_err());
    }

    #[test]
    fn probe_times_are_bounded() {
        let parse = |flag: &str, value: &str| {
            let relay = ["exitlag-client", "probe", "--relay", "127.0.0.1:1"];
            Cli::try_parse_from(relay.into_iter().chain([flag, value]))
        };
        for flag in ["--interval-ms", "--timeout-ms"] {
            assert!(parse(flag, "60000").is_ok());
            assert!(parse(flag, "0").is_err());
            assert!(parse(flag, "18446744073709551615").is_err());
        }
    }
}
