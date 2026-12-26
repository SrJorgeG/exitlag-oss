//! CLI del cliente `exitlag-client`.

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Args, Parser, Subcommand};
use exitlag_client::bench::{run_bench, BenchOptions, DEFAULT_TARGETS};
use exitlag_client::bench_json;
use exitlag_client::config::{resolve_config_path, GamesConfig, BENCH_PROFILE};
use exitlag_client::discover;
use exitlag_client::egress::Egress;
use exitlag_client::probe::{run_probes, ProbeOptions};
use exitlag_client::up::{self, UpOptions};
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
    /// Arranca el túnel para jugar. Requiere administrador (o root).
    #[command(alias = "run")]
    Up(UpArgs),
    /// Compara la ruta directa con la ruta por el relay. No requiere administrador.
    Bench(BenchArgs),
    /// Lista los destinos UDP de una captura de pktmon o tcpdump en texto.
    Discover(DiscoverArgs),
    /// Carga y valida games.toml.
    CheckConfig(ConfigArg),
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
                .trim_start_matches('\u{feff}') // BOM del Bloc de notas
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
struct ConfigArg {
    /// Perfiles de juego. Por defecto games.toml en la carpeta actual, junto al
    /// ejecutable o en configs/.
    #[arg(long, alias = "games-config")]
    config: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UpArgs {
    /// Relay de egreso (IPv4:puerto).
    #[arg(long)]
    relay: SocketAddr,
    #[command(flatten)]
    psk: PskArgs,
    #[command(flatten)]
    config: ConfigArg,
    /// Juego cuyo perfil se enruta por el túnel (r6s, cs2...).
    #[arg(long)]
    game: String,
    /// Nombre de la interfaz de túnel.
    #[arg(long)]
    tun_name: Option<String>,
    /// Muestra las rutas previstas sin cambiar nada en el equipo.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct BenchArgs {
    /// Relay (IPv4:puerto).
    #[arg(long)]
    relay: SocketAddrV4,
    #[command(flatten)]
    psk: PskArgs,
    /// Destino IPv4:puerto; se puede repetir. El 53 se pregunta por DNS, el 123 por NTP
    /// y el resto debe devolver eco. El relay tiene que permitirlo en su games.toml.
    #[arg(long)]
    target: Vec<SocketAddrV4>,
    /// Preguntas por destino y ruta.
    #[arg(long, default_value_t = 40, value_parser = clap::value_parser!(u16).range(1..=10_000))]
    count: u16,
    /// Intervalo entre preguntas, en milisegundos.
    #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(20..=60_000))]
    interval_ms: u64,
    /// Espera máxima de cada respuesta, en milisegundos.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    timeout_ms: u64,
    /// Guarda además el resultado y todas las muestras en este fichero JSON.
    // Si se repite vale la última: así bench-r6s.bat admite otro --json.
    #[arg(long, value_name = "FICHERO", overrides_with = "json")]
    json: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DiscoverArgs {
    /// Texto de 'pktmon etl2txt' o 'tcpdump -nn'.
    #[arg(long)]
    input: PathBuf,
    /// Fichero con los puertos UDP locales del juego, uno por línea.
    #[arg(long)]
    local_ports: Option<PathBuf>,
    /// Perfil con el que comparar.
    #[arg(long, default_value = "r6s")]
    game: String,
    #[command(flatten)]
    config: ConfigArg,
}

fn check_config(args: &ConfigArg) -> anyhow::Result<()> {
    let path = resolve_config_path(args.config.as_deref())?;
    let cfg = GamesConfig::load(&path)?;
    println!(
        "{}: OK (MTU {}, duplicación {})",
        path.display(),
        cfg.defaults.tunnel_mtu,
        cfg.defaults.dup_mode
    );
    for (id, g) in &cfg.games {
        let note = match id.as_str() {
            BENCH_PROFILE => " (solo para bench)",
            _ if g.cidrs.is_empty() => " (AVISO: sin prefijos, 'up' no lo acepta; usa discover)",
            _ => "",
        };
        println!(
            "  {id}: {} · {} puertos/rangos UDP · {} prefijos{note}",
            g.name.as_deref().unwrap_or(id),
            g.udp_ports.len(),
            g.cidrs.len(),
        );
    }
    Ok(())
}

async fn bench(args: BenchArgs) -> anyhow::Result<()> {
    // Antes de medir, para no descubrir al final que no se puede guardar.
    if let Some(p) = &args.json {
        bench_json::check_path(p)?;
    }
    let targets = if args.target.is_empty() {
        DEFAULT_TARGETS
            .iter()
            .map(|(t, _)| t.parse().expect("destino por defecto válido"))
            .collect()
    } else {
        args.target
    };
    let opts = BenchOptions {
        relay: args.relay,
        psk: args.psk.load()?,
        targets,
        count: args.count,
        interval: Duration::from_millis(args.interval_ms),
        timeout: Duration::from_millis(args.timeout_ms),
    };
    // Atado a la conexión normal: con el túnel abierto, "directo" sigue siendo directo.
    let egress = Egress::detect(*args.relay.ip())?;
    let wait = opts.interval * (u32::from(opts.count) + 1) + opts.timeout;
    println!("Midiendo unos {} segundos...\n", wait.as_secs());
    let report = run_bench(&opts, &egress).await?;
    print!("{report}");
    if let Some(p) = &args.json {
        bench_json::write(&report, p)?;
        // Por stderr: la tabla de stdout no cambia.
        eprintln!("\nJSON guardado en {}", p.display());
    }
    if report.probe.received == 0 {
        bail!("el relay no ha contestado a ninguna sonda");
    }
    Ok(())
}

fn run_discover(args: &DiscoverArgs) -> anyhow::Result<()> {
    let read = |p: &PathBuf| {
        std::fs::read(p)
            .map(|b| discover::decode_text(&b))
            .with_context(|| format!("no se pudo leer {}", p.display()))
    };
    let cfg = GamesConfig::load(&resolve_config_path(args.config.config.as_deref())?)?;
    let rules = cfg
        .games
        .get(&args.game)
        .with_context(|| format!("juego desconocido: {:?}", args.game))?
        .rules()?;
    let ports: Option<BTreeSet<u16>> = match &args.local_ports {
        Some(p) => Some(
            read(p)?
                .split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect(),
        ),
        None => None,
    };
    // Lista vacía: el juego no estaba abierto o Windows no la ha dado.
    let ports = ports.filter(|p| {
        if p.is_empty() {
            println!("Sin puertos locales del juego: se muestran todos los programas.\n");
        }
        !p.is_empty()
    });
    let remotes = discover::parse_capture(&read(&args.input)?, ports.as_ref());
    print!("{}", discover::report(&remotes, &rules));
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // La consola clásica de Windows muestra los códigos de color como basura.
    let color = cfg!(unix) && std::io::stdout().is_terminal();
    tracing_subscriber::fmt()
        .with_ansi(color)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    match Cli::parse().command {
        Command::Probe(a) => probe(a).await,
        Command::Up(a) => {
            up::run(UpOptions {
                relay: a.relay,
                psk: a.psk.load()?,
                config: resolve_config_path(a.config.config.as_deref())?,
                game: a.game,
                tun_name: a.tun_name,
                dry_run: a.dry_run,
            })
            .await
        }
        Command::Bench(a) => bench(a).await,
        Command::Discover(a) => run_discover(&a),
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
    fn documented_command_lines_parse() {
        for line in [
            "up --game r6s --relay 51.170.63.198:51821 --psk-file relay-v1.psk",
            "up --game r6s --relay 51.170.63.198:51821 --psk-file relay-v1.psk --config games.toml",
            "bench --relay 51.170.63.198:51821 --psk-file relay-v1.psk --target 1.1.1.1:53 --count 5",
            "bench --json a.json --relay 51.170.63.198:51821 --psk-file relay-v1.psk --json b.json",
            "discover --input captura.txt --local-ports puertos.txt",
            "check-config --config games.toml",
        ] {
            let args = std::iter::once("exitlag-client").chain(line.split(' '));
            Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{line}: {e}"));
        }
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
