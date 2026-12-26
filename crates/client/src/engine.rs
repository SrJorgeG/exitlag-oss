//! Bucle de datos del cliente.
//!
//! ```text
//! interfaz ─► hilo lector ─► clasificar ─┬─ juego ─► cifrar ─► relay
//!                                        └─ resto ─► passthrough ─► red normal
//! relay ─► descifrar ─► validar ─► interfaz
//! ```
//!
//! La clasificación se hace en el hilo lector para que una descarga grande por
//! passthrough no retrase los paquetes del juego, que van por su propia cola.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use exitlag_proto::ippkt::{build_ipv4_udp, parse_ipv4_udp};
use exitlag_proto::Psk;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::config::GameRules;
use crate::egress::SharedEgress;
use crate::packet::{classify, Reassembler, Verdict};
use crate::passthrough::{self, Injector, Outbound};
use crate::session::{Incoming, Link, LinkStats, Timing};
use crate::tun::{PacketReader, TunError, TunnelHalves, TUNNEL_IP};

const TICK: Duration = Duration::from_millis(100);
const MAX_SEEN: usize = 256;

/// Parámetros del bucle.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Relay.
    pub relay: SocketAddrV4,
    /// PSK del usuario.
    pub psk: Psk,
    /// Qué tráfico va por el relay.
    pub rules: GameRules,
    /// MTU de la interfaz.
    pub mtu: u16,
    /// Tiempos de la sesión.
    pub timing: Timing,
}

macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// Contadores del bucle, compartidos entre hilos.
        #[derive(Default)]
        pub struct Stats {
            $($(#[$doc])* pub $name: AtomicU64,)*
            /// Destinos UDP vistos: `(ip, puerto)` → (por el relay, paquetes).
            pub seen: Mutex<BTreeMap<(Ipv4Addr, u16), (bool, u64)>>,
            /// Estado del enlace en el último tic.
            pub link: Mutex<LinkStats>,
        }
    };
}

counters! {
    /// Paquetes del juego enviados al relay.
    tx_packets,
    /// Bytes IP del juego enviados.
    tx_bytes,
    /// Paquetes del juego recibidos del relay.
    rx_packets,
    /// Bytes IP del juego recibidos.
    rx_bytes,
    /// Paquetes sacados por la conexión normal.
    passthrough,
    /// Paquetes perdidos por colas llenas.
    queue_drops,
    /// Paquetes mal formados o de protocolos no soportados.
    unsupported,
    /// Paquetes del juego con el checksum recalculado.
    repaired,
    /// Bajadas del relay que no superan la validación.
    bad_downlink,
    /// Renovaciones de sesión.
    renewals,
}

impl Stats {
    fn see(&self, dst: (Ipv4Addr, u16), relayed: bool) {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if seen.len() < MAX_SEEN || seen.contains_key(&dst) {
            let e = seen.entry(dst).or_insert((relayed, 0));
            e.0 = relayed;
            e.1 += 1;
        }
    }

    /// Copia del estado del enlace.
    pub fn link(&self) -> LinkStats {
        self.link.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

/// Lee la interfaz y reparte los paquetes. Termina al cerrarse la interfaz.
fn read_loop(
    mut reader: Box<dyn PacketReader>,
    rules: &GameRules,
    stats: &Stats,
    game: &mpsc::Sender<Vec<u8>>,
    pass: &mpsc::Sender<Outbound>,
) -> Result<(), TunError> {
    let mut reassembler = Reassembler::default();
    let mut warned = [false; 256];
    loop {
        let pkt = match reader.read_packet() {
            Ok(p) => p,
            Err(TunError::Closed) => return Ok(()),
            Err(e) => return Err(e),
        };
        let Some(pkt) = reassembler.push(pkt, Instant::now()) else {
            continue;
        };
        let out = match classify(&pkt, rules) {
            Verdict::Game {
                packet,
                dst,
                repaired,
            } => {
                stats.see(dst, true);
                stats.repaired.fetch_add(u64::from(repaired), Relaxed);
                if game.try_send(packet).is_err() {
                    stats.queue_drops.fetch_add(1, Relaxed);
                }
                continue;
            }
            Verdict::PassUdp(d) => {
                stats.see(d.dst, false);
                Outbound::Udp(d)
            }
            Verdict::PassTcp(p) => Outbound::Tcp(p),
            Verdict::PassIcmp(p) => Outbound::Icmp(p),
            Verdict::Unsupported(proto) => {
                stats.unsupported.fetch_add(1, Relaxed);
                if !std::mem::replace(&mut warned[usize::from(proto)], true) {
                    warn!(
                        protocolo = proto,
                        "protocolo IP sin passthrough: se descarta"
                    );
                }
                continue;
            }
            Verdict::Invalid => {
                stats.unsupported.fetch_add(1, Relaxed);
                continue;
            }
            Verdict::LocalNoise => continue,
        };
        stats.passthrough.fetch_add(1, Relaxed);
        if pass.try_send(out).is_err() {
            stats.queue_drops.fetch_add(1, Relaxed);
        }
    }
}

/// Valida una bajada y la reconstruye para la interfaz. `None` si el relay envía
/// algo que no corresponde a tráfico del juego dirigido a este equipo.
fn rebuild_downlink(packet: &[u8], rules: &GameRules, id: u16) -> Option<Vec<u8>> {
    let u = parse_ipv4_udp(packet).ok()?;
    if u.dst != TUNNEL_IP || !rules.matches(u.src, u.src_port) {
        return None;
    }
    Some(build_ipv4_udp(
        u.src, u.dst, u.src_port, u.dst_port, &u.payload, id,
    ))
}

async fn open_socket(egress: &SharedEgress, relay: SocketAddrV4) -> std::io::Result<UdpSocket> {
    let s = egress.get().udp()?;
    s.connect(SocketAddr::V4(relay)).await?;
    Ok(s)
}

/// Mueve paquetes hasta que `shutdown` termine o falle la interfaz.
pub async fn run(
    halves: TunnelHalves,
    cfg: EngineConfig,
    egress: SharedEgress,
    stats: Arc<Stats>,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let TunnelHalves {
        reader,
        writer,
        closer,
    } = halves;
    let mut socket = open_socket(&egress, cfg.relay)
        .await
        .context("no se pudo abrir el socket hacia el relay")?;
    let (game_tx, mut game_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (pass_tx, pass_rx) = mpsc::channel(4096);
    let injector = Injector::new(writer, cfg.mtu);
    let passthrough = tokio::spawn(passthrough::run(
        pass_rx,
        egress.clone(),
        injector.clone(),
        cfg.mtu,
    ));
    let (rules, reader_stats) = (cfg.rules.clone(), stats.clone());
    let reader = std::thread::Builder::new()
        .name("exitlag-tun".into())
        .spawn(move || read_loop(reader, &rules, &reader_stats, &game_tx, &pass_tx))
        .context("no se pudo crear el hilo de lectura")?;

    let mut link = Link::new(cfg.psk.clone(), cfg.timing, Instant::now());
    let mut buf = vec![0u8; 65_535];
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let next_id = AtomicU16::new(1);
    let mut warned_denied = false;
    tokio::pin!(shutdown);

    let interrupted = loop {
        tokio::select! {
            _ = &mut shutdown => break false,
            pkt = game_rx.recv() => {
                // El hilo lector ha terminado: la interfaz ha fallado.
                let Some(pkt) = pkt else { break true };
                let Some(dg) = link.seal_data(&pkt, Instant::now()) else { continue };
                match socket.send(&dg).await {
                    Ok(_) => {
                        stats.tx_packets.fetch_add(1, Relaxed);
                        stats.tx_bytes.fetch_add(pkt.len() as u64, Relaxed);
                    }
                    Err(e) => debug!("envío al relay: {e}"),
                }
            }
            r = socket.recv(&mut buf) => {
                let n = match r {
                    Ok(n) => n,
                    // ICMP de un envío anterior (relay parado, sin ruta): pasajero.
                    Err(e) => {
                        debug!("recepción del relay: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                match link.receive(&mut buf[..n], Instant::now()) {
                    Incoming::Data(p) => {
                        match rebuild_downlink(&p, &cfg.rules, next_id.fetch_add(1, Relaxed)) {
                            Some(p) => {
                                stats.rx_packets.fetch_add(1, Relaxed);
                                stats.rx_bytes.fetch_add(p.len() as u64, Relaxed);
                                injector.inject(p);
                            }
                            None => {
                                stats.bad_downlink.fetch_add(1, Relaxed);
                            }
                        }
                    }
                    Incoming::Renewed(why) => {
                        stats.renewals.fetch_add(1, Relaxed);
                        warn!("sesión renovada: {why}");
                    }
                    Incoming::Nothing => {}
                }
            }
            _ = ticker.tick() => {
                let now = Instant::now();
                let t = link.tick(now);
                if let Some(why) = t.renewed {
                    stats.renewals.fetch_add(1, Relaxed);
                    warn!("sesión renovada: {why}");
                }
                if t.reopen {
                    egress.refresh(*cfg.relay.ip());
                    match open_socket(&egress, cfg.relay).await {
                        Ok(s) => socket = s,
                        Err(e) => debug!("no se pudo reabrir el socket: {e}"),
                    }
                }
                for dg in t.send {
                    if let Err(e) = socket.send(&dg).await {
                        debug!("envío de control al relay: {e}");
                    }
                }
                *stats.link.lock().unwrap_or_else(|p| p.into_inner()) = link.stats(now);
                let (tx, rx) = (stats.tx_packets.load(Relaxed), stats.rx_packets.load(Relaxed));
                if !warned_denied && tx > 500 && rx == 0 {
                    warned_denied = true;
                    warn!(
                        "el relay no devuelve nada del juego: comprueba que usa el mismo \
                         games.toml (--games-config)"
                    );
                }
            }
        }
    };

    // El lector tiene que soltar la interfaz antes de que se borren rutas y adaptador.
    closer.close();
    passthrough.abort();
    let _ = passthrough.await;
    let outcome = tokio::task::spawn_blocking(move || reader.join())
        .await
        .context("hilo de espera")?;
    match outcome {
        Err(_) => Err(anyhow!("el hilo de lectura del túnel ha fallado (panic)")),
        Ok(Err(e)) => Err(anyhow!(e).context("la interfaz del túnel ha fallado")),
        Ok(Ok(())) if interrupted => Err(anyhow!("la interfaz del túnel se ha cerrado")),
        Ok(Ok(())) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cidr::Cidr;
    use crate::config::PortRange;
    use exitlag_proto::ippkt::ipv4_header_checksum_ok;

    #[test]
    fn downlink_must_be_game_traffic_for_this_host() {
        let rules = GameRules {
            cidrs: vec![Cidr::parse("20.101.0.0/16").unwrap()],
            ports: vec![PortRange {
                start: 30_000,
                end: 31_000,
            }],
        };
        let server = Ipv4Addr::new(20, 101, 1, 2);
        let ok = build_ipv4_udp(server, TUNNEL_IP, 30_100, 50_000, b"estado", 0);
        let out = rebuild_downlink(&ok, &rules, 7).unwrap();
        assert!(ipv4_header_checksum_ok(&out));
        assert_eq!(parse_ipv4_udp(&out), parse_ipv4_udp(&ok));

        let elsewhere = Ipv4Addr::new(192, 168, 1, 5);
        for bad in [
            build_ipv4_udp(server, elsewhere, 30_100, 50_000, b"x", 0),
            build_ipv4_udp(server, TUNNEL_IP, 53, 50_000, b"x", 0),
            build_ipv4_udp(elsewhere, TUNNEL_IP, 30_100, 50_000, b"x", 0),
            b"basura".to_vec(),
        ] {
            assert!(rebuild_downlink(&bad, &rules, 0).is_none());
        }
    }
}
