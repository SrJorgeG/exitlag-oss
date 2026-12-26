//! Binario del relay.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::Parser;
use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::{read_psk_file, Relay, RelayConfig};
use tracing::info;

/// Relay de egreso de ExitLag OSS (protocolo UDP v0.1).
#[derive(Debug, Parser)]
#[command(name = "exitlag-relay", version, about)]
struct Args {
    /// Dirección UDP de escucha para clientes.
    #[arg(long, default_value = "0.0.0.0:51821")]
    listen: SocketAddr,

    /// PSK en hexadecimal (64 caracteres). Preferible usar --psk-file.
    #[arg(long, env = "EXITLAG_PSK_HEX", hide_env_values = true)]
    psk_hex: Option<String>,

    /// Fichero con una PSK hexadecimal por línea (una por usuario).
    #[arg(long)]
    psk_file: Option<PathBuf>,

    /// Perfiles de destino permitidos (configs/games.toml). Sin él solo se permite loopback.
    #[arg(long)]
    games_config: Option<PathBuf>,

    /// Permite también destinos loopback cuando se usa --games-config.
    #[arg(long)]
    allow_loopback: bool,

    /// Permite cualquier destino. Solo para pruebas: convierte el relay en proxy abierto.
    #[arg(long)]
    allow_any_destination: bool,

    /// Segundos sin tráfico tras los que caduca un flujo NAT.
    #[arg(long, default_value_t = 60)]
    nat_timeout: u64,

    /// Segundos sin tráfico tras los que caduca una sesión.
    #[arg(long, default_value_t = 180)]
    session_timeout: u64,

    /// Máximo de sesiones simultáneas.
    #[arg(long, default_value_t = 256)]
    max_sessions: usize,

    /// Máximo de flujos NAT (sockets) por sesión.
    #[arg(long, default_value_t = 64)]
    max_flows_per_session: usize,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();

    let mut psks = Vec::new();
    if let Some(h) = &args.psk_hex {
        psks.push(Psk::from_hex(h).context("--psk-hex inválida")?);
    }
    if let Some(p) = &args.psk_file {
        let text = std::fs::read_to_string(p)
            .with_context(|| format!("no se pudo leer {}", p.display()))?;
        for line in text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            psks.push(
                Psk::from_hex(line).with_context(|| format!("PSK inválida en {}", p.display()))?,
            );
        }
        let _ = read_psk_file;
    }
    if psks.is_empty() {
        bail!("indica al menos una PSK con --psk-file o --psk-hex");
    }

    let allow = match (&args.games_config, args.allow_any_destination) {
        (_, true) => AllowList::Any,
        (Some(path), false) => AllowList::from_games_file(path, args.allow_loopback)?,
        (None, false) => AllowList::LoopbackOnly,
    };
    if matches!(allow, AllowList::LoopbackOnly) {
        info!("sin --games-config: solo se reenvía a destinos loopback");
    }

    let mut config = RelayConfig::new(args.listen, psks, allow);
    config.nat_timeout = Duration::from_secs(args.nat_timeout);
    config.session_timeout = Duration::from_secs(args.session_timeout);
    config.max_sessions = args.max_sessions;
    config.max_flows_per_session = args.max_flows_per_session;

    let relay = Arc::new(Relay::bind(config).await?);
    info!(listen = %relay.local_addr()?, "exitlag-relay escuchando");
    tokio::select! {
        r = relay.clone().run() => r,
        _ = tokio::signal::ctrl_c() => {
            info!("parada solicitada");
            Ok(())
        }
    }
}
