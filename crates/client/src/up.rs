//! Sesión de juego completa: comprobaciones, interfaz, rutas, bucle y limpieza.

use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context};
use exitlag_proto::Psk;

use crate::cidr::tunnel_routes;
use crate::config::{GameRules, GamesConfig, BENCH_PROFILE};
use crate::egress::{Egress, SharedEgress};
use crate::engine::{self, EngineConfig, Stats};
use crate::netcfg::RouteGuard;
use crate::probe::{run_probes, ProbeOptions};
use crate::session::Timing;
use crate::tun::{backend_name, TunnelConfig, TunnelDevice};

/// Periodo de las estadísticas en pantalla.
const REPORT_EVERY: Duration = Duration::from_secs(5);

/// Opciones de `up`.
#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Relay.
    pub relay: SocketAddr,
    /// PSK del usuario.
    pub psk: Psk,
    /// Ruta de `games.toml`.
    pub config: PathBuf,
    /// Perfil.
    pub game: String,
    /// Nombre de la interfaz, si no es el habitual.
    pub tun_name: Option<String>,
    /// Solo mostrar lo que se haría.
    pub dry_run: bool,
}

/// Elige el perfil y comprueba que se puede jugar con él.
pub fn select_game(cfg: &GamesConfig, game: &str) -> anyhow::Result<GameRules> {
    let playable = || {
        let ids = cfg.games.keys().filter(|k| *k != BENCH_PROFILE);
        ids.cloned().collect::<Vec<_>>().join(", ")
    };
    let Some(profile) = cfg.games.get(game).filter(|_| game != BENCH_PROFILE) else {
        bail!("juego desconocido: {game:?} (disponibles: {})", playable());
    };
    let rules = profile.rules()?;
    if rules.cidrs.is_empty() {
        bail!(
            "el perfil {game:?} no tiene cidrs: no hay nada que enrutar. Averigua los \
             servidores con 'exitlag-client discover' y añádelos a games.toml (también en el relay)"
        );
    }
    Ok(rules)
}

/// Señales de parada: Ctrl+C y, en Windows, cerrar la ventana o apagar el equipo.
struct Shutdown {
    #[cfg(unix)]
    signals: [tokio::signal::unix::Signal; 2],
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    ctrl_break: tokio::signal::windows::CtrlBreak,
    #[cfg(windows)]
    close: tokio::signal::windows::CtrlClose,
    #[cfg(windows)]
    logoff: tokio::signal::windows::CtrlLogoff,
    #[cfg(windows)]
    power_off: tokio::signal::windows::CtrlShutdown,
}

impl Shutdown {
    /// Registra los manejadores ya, antes de tocar la red.
    fn register() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Ok(Self {
                signals: [
                    signal(SignalKind::interrupt())?,
                    signal(SignalKind::terminate())?,
                ],
            })
        }
        #[cfg(windows)]
        {
            use tokio::signal::windows as w;
            Ok(Self {
                ctrl_c: w::ctrl_c()?,
                ctrl_break: w::ctrl_break()?,
                close: w::ctrl_close()?,
                logoff: w::ctrl_logoff()?,
                power_off: w::ctrl_shutdown()?,
            })
        }
    }

    async fn wait(&mut self) {
        #[cfg(unix)]
        {
            let [int, term] = &mut self.signals;
            tokio::select! { _ = int.recv() => {}, _ = term.recv() => {} }
        }
        #[cfg(windows)]
        tokio::select! {
            _ = self.ctrl_c.recv() => {}
            _ = self.ctrl_break.recv() => {}
            _ = self.close.recv() => {}
            _ = self.logoff.recv() => {}
            _ = self.power_off.recv() => {}
        }
    }
}

/// Comprueba relay y PSK antes de cambiar nada en el equipo.
async fn preflight(relay: SocketAddrV4, psk: &Psk) -> anyhow::Result<()> {
    let mut o = ProbeOptions::new(relay.into(), psk.clone());
    o.count = 8;
    o.interval = Duration::from_millis(100);
    let r = run_probes(&o).await?;
    let Some(avg) = r.stats.avg_rtt_us() else {
        bail!(
            "el relay {relay} no contesta. Comprueba que está en marcha, que relay-v1.psk es la \
             clave correcta y que tu red o antivirus no bloquea UDP {}",
            relay.port()
        );
    };
    println!(
        "Relay {relay}: contesta en {:.1} ms de media ({}/{} sondas).",
        avg / 1000.0,
        r.received,
        r.sent
    );
    Ok(())
}

/// Abre y configura la interfaz, y prepara la tabla de rutas de la plataforma.
#[cfg(target_os = "linux")]
fn open_device(
    cfg: &TunnelConfig,
) -> anyhow::Result<(Box<dyn TunnelDevice>, crate::netcfg::linux::Routes)> {
    let dev = crate::tun::linux::LinuxTun::open(cfg)?;
    crate::netcfg::linux::configure(dev.name(), cfg.mtu)?;
    let routes = crate::netcfg::linux::Routes::new(dev.name());
    Ok((Box::new(dev), routes))
}

/// Abre y configura la interfaz, y prepara la tabla de rutas de la plataforma.
#[cfg(windows)]
fn open_device(
    cfg: &TunnelConfig,
) -> anyhow::Result<(Box<dyn TunnelDevice>, crate::netcfg::windows::Routes)> {
    use crate::netcfg::windows as net;
    match net::remove_stale_routes(&cfg.name) {
        Ok(0) => {}
        Ok(n) => println!("Borradas {n} rutas de un cierre anterior."),
        Err(e) => tracing::warn!("no se pudieron revisar rutas anteriores: {e:#}"),
    }
    let dev = crate::tun::windows::WintunDevice::open(cfg)?;
    // La pila TCP/IP puede tardar un momento en ver el adaptador nuevo.
    let mut attempts = 0;
    while let Err(e) = net::configure(dev.luid, cfg.mtu) {
        attempts += 1;
        if attempts == 20 {
            return Err(e);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let routes = net::Routes::new(dev.luid);
    Ok((Box::new(dev), routes))
}

/// Ejecuta la sesión hasta Ctrl+C o un error. Las rutas se borran en todos los casos.
pub async fn run(opts: UpOptions) -> anyhow::Result<()> {
    let cfg = GamesConfig::load(&opts.config)?;
    let rules = select_game(&cfg, &opts.game)?;
    let SocketAddr::V4(relay) = opts.relay else {
        bail!("el relay tiene que ser una dirección IPv4");
    };
    let mut tun = TunnelConfig {
        mtu: cfg.defaults.tunnel_mtu,
        ..TunnelConfig::default()
    };
    if let Some(n) = &opts.tun_name {
        tun.name.clone_from(n);
    }
    let name = cfg.games[&opts.game].name.as_deref().unwrap_or(&opts.game);
    println!("{name}: perfil de {}", opts.config.display());

    if opts.dry_run {
        let routes = tunnel_routes(&rules.cidrs, &[*relay.ip()]);
        println!(
            "Interfaz {} ({}), MTU {}. Rutas que se añadirían: {}",
            tun.name,
            backend_name(),
            tun.mtu,
            routes.len()
        );
        for r in routes {
            println!("  {r}");
        }
        return Ok(());
    }

    #[cfg(windows)]
    let _instance = {
        if !crate::netcfg::windows::is_admin() {
            bail!(
                "hacen falta permisos de administrador para crear el adaptador de red. Haz clic \
                 derecho en play-r6s.bat y elige \"Ejecutar como administrador\""
            );
        }
        crate::netcfg::windows::SingleInstance::acquire()?
    };

    let mut shutdown = Shutdown::register().context("no se pudo registrar Ctrl+C")?;
    preflight(relay, &opts.psk).await?;
    // Antes de añadir rutas: esta es la salida normal del equipo.
    let egress = Egress::detect(*relay.ip())?;
    let routes = tunnel_routes(&rules.cidrs, &[*relay.ip(), egress.ip]);
    let egress = SharedEgress::new(egress);
    let (device, table) = open_device(&tun)?;
    let device_name = device.name().to_string();
    let guard = Arc::new(Mutex::new(RouteGuard::install(table, &routes)?));
    println!(
        "Túnel activo: {device_name}, {} rutas. Abre ahora el juego. Para salir, Ctrl+C.",
        routes.len()
    );

    let stats = Arc::new(Stats::default());
    let reporter = tokio::spawn(report_loop(stats.clone()));
    let on_shutdown = guard.clone();
    let result = engine::run(
        device.split(),
        EngineConfig {
            relay,
            psk: opts.psk,
            rules,
            mtu: tun.mtu,
            timing: Timing::default(),
        },
        egress,
        stats.clone(),
        async move {
            shutdown.wait().await;
            println!("\nCerrando: borrando rutas y adaptador...");
            // Primero las rutas: el tráfico vuelve a la conexión normal en el acto.
            let failed = on_shutdown
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove_all();
            if failed == 0 {
                println!("Rutas borradas.");
            }
        },
    )
    .await;
    reporter.abort();
    drop(guard); // si el bucle ha fallado, las rutas se borran aquí
    print_destinations(&stats);
    result
}

/// Línea de estado cada cinco segundos.
async fn report_loop(stats: Arc<Stats>) {
    let mut tick = tokio::time::interval(REPORT_EVERY);
    tick.tick().await;
    let (mut last_tx, mut last_rx, mut idle) = (0, 0, 0u32);
    loop {
        tick.tick().await;
        let (tx, rx) = (
            stats.tx_packets.load(Relaxed),
            stats.rx_packets.load(Relaxed),
        );
        println!("{}", status_line(&stats, tx - last_tx, rx - last_rx));
        idle = if tx == 0 { idle + 1 } else { 0 };
        if idle == 36 {
            println!(
                "Aviso: 3 minutos sin tráfico del juego por el relay. Si ya estás en partida, \
                 los servidores no están en el perfil: usa discover-r6s.bat."
            );
        }
        (last_tx, last_rx) = (tx, rx);
    }
}

fn status_line(s: &Stats, tx: u64, rx: u64) -> String {
    let link = s.link();
    let secs = REPORT_EVERY.as_secs();
    let get = |c: &std::sync::atomic::AtomicU64| c.load(Relaxed);
    let rtt = match link.srtt_us {
        _ if link.silence >= Duration::from_secs(3) => {
            format!(
                "relay SIN RESPUESTA desde hace {} s",
                link.silence.as_secs()
            )
        }
        Some(us) => format!(
            "RTT {:.1} ms (min {:.1}) jitter {:.1}",
            us / 1000.0,
            link.min_us.unwrap_or(0) as f64 / 1000.0,
            link.jitter_us / 1000.0
        ),
        None => "RTT --".into(),
    };
    let mut line = format!(
        "{rtt} | pérdida {:.1} % bajada {:.1} % | TX {} paq {} KB ({}/s) | RX {} paq {} KB ({}/s) | directo {} paq",
        link.probe_loss,
        link.down_loss,
        get(&s.tx_packets),
        get(&s.tx_bytes) / 1024,
        tx / secs,
        get(&s.rx_packets),
        get(&s.rx_bytes) / 1024,
        rx / secs,
        get(&s.passthrough),
    );
    for (label, c) in [
        ("colas llenas", &s.queue_drops),
        ("bajada inválida", &s.bad_downlink),
        ("renovaciones", &s.renewals),
    ] {
        if get(c) > 0 {
            line.push_str(&format!(" | {label} {}", get(c)));
        }
    }
    line
}

/// Resumen de destinos UDP al salir: ayuda a afinar el perfil.
fn print_destinations(stats: &Stats) {
    let seen = stats.seen.lock().unwrap_or_else(|p| p.into_inner());
    if seen.is_empty() {
        return;
    }
    let mut rows: Vec<_> = seen.iter().collect();
    rows.sort_by_key(|(_, (_, n))| std::cmp::Reverse(*n));
    println!("Destinos UDP vistos por el túnel:");
    for ((ip, port), (relayed, n)) in rows.into_iter().take(15) {
        let via = if *relayed { "relay" } else { "directo" };
        println!(
            "  {:<22} {n:>9} paquetes  {via}",
            SocketAddr::new(IpAddr::V4(*ip), *port).to_string()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_playable_profiles_are_accepted() {
        let cfg = GamesConfig::parse(
            "[games.a]\nudp_ports=['1']\ncidrs=['20.0.0.0/16']\n\
             [games.vacio]\nudp_ports=['1']\n\
             [games.bench]\nudp_ports=['53']\ncidrs=['8.8.8.8/32']\n",
        )
        .unwrap();
        assert_eq!(select_game(&cfg, "a").unwrap().cidrs.len(), 1);
        let empty = select_game(&cfg, "vacio").unwrap_err().to_string();
        assert!(empty.contains("no tiene cidrs"), "{empty}");
        for id in ["bench", "nada"] {
            let e = select_game(&cfg, id).unwrap_err().to_string();
            assert!(e.contains("(disponibles: a, vacio)"), "{e}");
        }
    }

    #[test]
    fn status_line_shows_traffic_and_outages() {
        let s = Stats::default();
        s.tx_packets.store(10, Relaxed);
        s.tx_bytes.store(2048, Relaxed);
        s.link.lock().unwrap().srtt_us = Some(12_340.0);
        let l = status_line(&s, 10, 0);
        assert!(
            l.contains("RTT 12.3 ms") && l.contains("TX 10 paq 2 KB (2/s)"),
            "{l}"
        );
        assert!(!l.contains("renovaciones"));
        s.link.lock().unwrap().silence = Duration::from_secs(9);
        s.renewals.store(1, Relaxed);
        let l = status_line(&s, 0, 0);
        assert!(
            l.contains("SIN RESPUESTA desde hace 9 s") && l.contains("renovaciones 1"),
            "{l}"
        );
    }
}
