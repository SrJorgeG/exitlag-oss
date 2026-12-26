//! Comparación de la ruta directa con la ruta por el relay.
//!
//! La misma pregunta UDP se envía al mismo destino por los dos caminos, alternando
//! en el tiempo para que una congestión pasajera afecte a ambos por igual:
//!
//! - directo: socket normal, equipo → destino;
//! - relay: paquete DATA, equipo → relay → destino, y la respuesta de vuelta.
//!
//! Así el RTT es de extremo a extremo en los dos casos, sin sumar tramos medidos por
//! separado. No necesita administrador ni Wintun.

use std::fmt;
use std::net::SocketAddrV4;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use exitlag_proto::ippkt::{build_ipv4_udp, parse_ipv4_udp};
use exitlag_proto::stats::loss_percent;
use exitlag_proto::Psk;
use tokio::net::UdpSocket;
use tokio::time::{sleep_until, Instant};

use crate::egress::Egress;
use crate::probe::{run_probes, ProbeOptions, ProbeReport, Sample};
use crate::session::{Incoming, Link, Timing};
use crate::tun::TUNNEL_IP;

/// Destinos por defecto. Deben estar en el perfil `bench` de `games.toml`.
pub const DEFAULT_TARGETS: [(&str, &str); 3] = [
    ("20.101.57.9:123", "Azure West Europe (región de R6S), NTP"),
    ("8.8.8.8:53", "DNS de Google"),
    ("1.1.1.1:53", "DNS de Cloudflare"),
];

/// Parámetros de la medida.
#[derive(Debug, Clone)]
pub struct BenchOptions {
    /// Relay.
    pub relay: SocketAddrV4,
    /// PSK del usuario.
    pub psk: Psk,
    /// Destinos.
    pub targets: Vec<SocketAddrV4>,
    /// Preguntas por destino y camino.
    pub count: u16,
    /// Intervalo entre preguntas de un mismo camino.
    pub interval: Duration,
    /// Espera máxima de cada respuesta.
    pub timeout: Duration,
}

/// Resumen de una serie de RTT.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Summary {
    /// Preguntas enviadas.
    pub sent: usize,
    /// Respuestas a tiempo.
    pub received: usize,
    /// Mínimo, en ms.
    pub min: f64,
    /// Media, en ms.
    pub avg: f64,
    /// Mediana, en ms.
    pub median: f64,
    /// Percentil 95 (rango más cercano), en ms.
    pub p95: f64,
    /// Máximo, en ms.
    pub max: f64,
    /// Media de las diferencias entre muestras consecutivas, en ms.
    pub jitter: f64,
}

impl Summary {
    /// Resume las muestras (en ms, por orden de envío; `None` es una pérdida).
    pub fn new(samples: &[Option<f64>]) -> Self {
        let ok: Vec<f64> = samples.iter().flatten().copied().collect();
        let n = ok.len();
        let mut sorted = ok.clone();
        sorted.sort_by(f64::total_cmp);
        let mean = |sum: f64, n: usize| if n == 0 { 0.0 } else { sum / n as f64 };
        Self {
            sent: samples.len(),
            received: n,
            min: sorted.first().copied().unwrap_or(0.0),
            avg: mean(ok.iter().sum(), n),
            median: match n {
                0 => 0.0,
                _ => (sorted[(n - 1) / 2] + sorted[n / 2]) / 2.0,
            },
            p95: sorted
                .get(((n as f64 * 0.95).ceil() as usize).saturating_sub(1))
                .copied()
                .unwrap_or(0.0),
            max: sorted.last().copied().unwrap_or(0.0),
            jitter: mean(
                ok.windows(2).map(|w| (w[1] - w[0]).abs()).sum(),
                n.saturating_sub(1),
            ),
        }
    }

    /// Pérdida en porcentaje.
    pub fn loss(&self) -> f64 {
        loss_percent(self.sent as u64, self.received as u64)
    }
}

/// Tipo de pregunta, según el puerto de destino.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Query {
    Dns,
    Ntp,
    /// Para servidores de eco. Con el prefijo 0xFFFF sirve también para las balizas de
    /// latencia de PlayFab (UDP 3075), que devuelven el resto sin cambios.
    Echo,
}

const ECHO_MARK: &[u8] = b"EXITLAG";

impl Query {
    fn for_port(port: u16) -> Self {
        match port {
            53 => Self::Dns,
            123 => Self::Ntp,
            _ => Self::Echo,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Ntp => "ntp",
            Self::Echo => "echo",
        }
    }

    fn request(self, id: u16) -> Vec<u8> {
        let id = id.to_be_bytes();
        match self {
            Self::Dns => {
                // Consulta estándar, recursiva, del registro A de example.com.
                let mut q = id.to_vec();
                q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                q.extend_from_slice(b"\x07example\x03com\0\0\x01\0\x01");
                q
            }
            Self::Ntp => {
                // Cliente NTPv4; el servidor devuelve nuestro "transmit timestamp".
                let mut q = vec![0u8; 48];
                q[0] = 0x23;
                q[40..46].copy_from_slice(b"EXITLG");
                q[46..].copy_from_slice(&id);
                q
            }
            Self::Echo => [&[0xff, 0xff], ECHO_MARK, &id].concat(),
        }
    }

    fn reply_id(self, reply: &[u8]) -> Option<u16> {
        let at = match self {
            // Bit QR a 1: es una respuesta.
            Self::Dns => (reply.len() >= 12 && reply[2] & 0x80 != 0).then_some(0)?,
            Self::Ntp => (reply.len() >= 48 && &reply[24..30] == b"EXITLG").then_some(30)?,
            Self::Echo => {
                let mut windows = reply.windows(ECHO_MARK.len());
                windows.position(|w| w == ECHO_MARK)? + ECHO_MARK.len()
            }
        };
        Some(u16::from_be_bytes([*reply.get(at)?, *reply.get(at + 1)?]))
    }
}

/// Envíos y respuestas de un camino.
struct Track {
    sent: Vec<Option<Instant>>,
    rtt: Vec<Option<f64>>,
}

impl Track {
    fn new(rounds: usize) -> Self {
        Self {
            sent: vec![None; rounds],
            rtt: vec![None; rounds],
        }
    }

    fn reply(&mut self, index: Option<usize>, now: Instant, timeout: Duration) {
        let Some(i) = index.filter(|i| *i < self.sent.len()) else {
            return;
        };
        if let (Some(at), None) = (self.sent[i], self.rtt[i]) {
            let rtt = now - at;
            if rtt <= timeout {
                self.rtt[i] = Some(rtt.as_secs_f64() * 1000.0);
            }
        }
    }

    /// La primera ronda abre sockets y rellena cachés: no se cuenta.
    fn finish(self) -> PathResult {
        let samples: Vec<Sample> = (self.sent.into_iter().zip(self.rtt).skip(1))
            .map(|(sent_at, rtt_ms)| Sample { sent_at, rtt_ms })
            .collect();
        PathResult::new(samples)
    }
}

/// Medida de un camino.
#[derive(Debug, Clone)]
pub struct PathResult {
    /// Resumen.
    pub summary: Summary,
    /// Muestras por orden de envío, sin la ronda de calentamiento.
    pub samples: Vec<Sample>,
}

impl PathResult {
    /// Resume las muestras.
    pub fn new(samples: Vec<Sample>) -> Self {
        let rtt: Vec<_> = samples.iter().map(|s| s.rtt_ms).collect();
        Self {
            summary: Summary::new(&rtt),
            samples,
        }
    }
}

/// Medida de un destino por los dos caminos.
#[derive(Debug, Clone)]
pub struct TargetResult {
    /// Destino.
    pub target: SocketAddrV4,
    /// Protocolo de las preguntas: `dns`, `ntp` o `echo`.
    pub protocol: &'static str,
    /// Camino directo.
    pub direct: PathResult,
    /// Camino por el relay.
    pub relay: PathResult,
}

async fn connected(egress: &Egress, to: SocketAddrV4) -> anyhow::Result<UdpSocket> {
    let s = egress.udp().context("no se pudo abrir un socket UDP")?;
    s.connect(std::net::SocketAddr::V4(to)).await?;
    Ok(s)
}

async fn measure(
    opts: &BenchOptions,
    egress: &Egress,
    target: SocketAddrV4,
) -> anyhow::Result<TargetResult> {
    // La interfaz normal hacia el destino. Con el túnel abierto esa ruta puede ser el
    // propio túnel, y `detect` falla: entonces vale la que se usa para el relay.
    let normal = if *egress == Egress::unbound() {
        egress.clone()
    } else {
        Egress::detect(*target.ip()).unwrap_or_else(|_| egress.clone())
    };
    let direct = connected(&normal, target).await?;
    let relay = connected(egress, opts.relay).await?;
    let mut link = Link::new(
        opts.psk.clone(),
        Timing::default(),
        std::time::Instant::now(),
    );
    let query = Query::for_port(target.port());
    let base: u16 = rand::random();
    let local_port = 40_000 + rand::random::<u16>() % 20_000;
    let rounds = usize::from(opts.count) + 1;
    let (mut d, mut r) = (Track::new(rounds), Track::new(rounds));
    let (mut d_buf, mut r_buf) = (vec![0u8; 65_535], vec![0u8; 65_535]);

    let start = Instant::now();
    let steps = rounds * 2;
    let end = start + opts.interval / 2 * steps as u32 + opts.timeout;
    let mut step = 0usize;
    loop {
        let next = start + opts.interval / 2 * step as u32;
        // Un error de recepción es un ICMP de un envío anterior: esa pregunta queda
        // como perdida. La pausa evita girar en vacío.
        tokio::select! {
            _ = sleep_until(next), if step < steps => {
                let round = step / 2;
                let body = query.request(base.wrapping_add(round as u16));
                if step % 2 == 0 {
                    d.sent[round] = Some(Instant::now());
                    let _ = direct.send(&body).await;
                } else {
                    let packet = build_ipv4_udp(
                        TUNNEL_IP, *target.ip(), local_port, target.port(), &body, round as u16,
                    );
                    if let Some(dg) = link.seal_data(&packet, std::time::Instant::now()) {
                        r.sent[round] = Some(Instant::now());
                        let _ = relay.send(&dg).await;
                    }
                }
                step += 1;
            }
            got = direct.recv(&mut d_buf) => {
                let now = Instant::now();
                match got {
                    Ok(n) => {
                        let id = query.reply_id(&d_buf[..n]);
                        d.reply(id.map(|i| i.wrapping_sub(base).into()), now, opts.timeout);
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
                }
            }
            got = relay.recv(&mut r_buf) => {
                let now = Instant::now();
                let Ok(n) = got else {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    continue;
                };
                if let Incoming::Data(p) = link.receive(&mut r_buf[..n], now.into_std()) {
                    if let Ok(u) = parse_ipv4_udp(&p) {
                        let id = query.reply_id(&u.payload);
                        r.reply(id.map(|i| i.wrapping_sub(base).into()), now, opts.timeout);
                    }
                }
            }
            _ = sleep_until(end) => break,
        }
    }
    Ok(TargetResult {
        target,
        protocol: query.name(),
        direct: d.finish(),
        relay: r.finish(),
    })
}

/// Informe completo.
#[derive(Debug)]
pub struct BenchReport {
    /// Relay medido.
    pub relay: SocketAddrV4,
    /// Hora de inicio.
    pub started_at: SystemTime,
    /// El mismo instante en el reloj monotónico, origen de los `sent_at`.
    pub origin: Instant,
    /// Preguntas por destino y camino.
    pub count: u16,
    /// Intervalo entre preguntas de un mismo camino.
    pub interval: Duration,
    /// Espera máxima de cada respuesta.
    pub timeout: Duration,
    /// Sondas PROBE al relay (solo el tramo equipo → relay).
    pub probe: ProbeReport,
    /// Resultado por destino.
    pub results: Vec<TargetResult>,
}

/// Mide todos los destinos a la vez.
pub async fn run_bench(opts: &BenchOptions, egress: &Egress) -> anyhow::Result<BenchReport> {
    anyhow::ensure!(opts.count > 0, "--count debe ser mayor que 0");
    anyhow::ensure!(!opts.targets.is_empty(), "no hay destinos que medir");
    let mut probe = ProbeOptions::new(opts.relay.into(), opts.psk.clone());
    probe.count = opts.count.into();
    probe.interval = opts.interval;
    probe.timeout = opts.timeout;
    let (started_at, origin) = (SystemTime::now(), Instant::now());
    let probes = tokio::spawn(async move { run_probes(&probe).await });
    let mut tasks = Vec::new();
    for &target in &opts.targets {
        let (opts, egress) = (opts.clone(), egress.clone());
        tasks.push(tokio::spawn(async move {
            measure(&opts, &egress, target).await
        }));
    }
    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await??);
    }
    Ok(BenchReport {
        relay: opts.relay,
        started_at,
        origin,
        count: opts.count,
        interval: opts.interval,
        timeout: opts.timeout,
        probe: probes.await??,
        results,
    })
}

/// Descripción de un destino por defecto.
pub fn target_name(target: SocketAddrV4) -> Option<&'static str> {
    let t = target.to_string();
    let known = DEFAULT_TARGETS.iter().find(|(a, _)| *a == t);
    known.map(|(_, name)| *name)
}

fn row(f: &mut fmt::Formatter<'_>, label: &str, s: &Summary) -> fmt::Result {
    if s.received == 0 {
        return writeln!(f, "  {label:<10} sin respuesta ({} enviadas)", s.sent);
    }
    writeln!(
        f,
        "  {label:<10} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1} %",
        s.min,
        s.avg,
        s.p95,
        s.jitter,
        s.loss()
    )
}

impl fmt::Display for BenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = &self.probe;
        write!(f, "PROBE al relay {}: ", self.relay)?;
        match (p.stats.min_rtt_us(), p.stats.avg_rtt_us()) {
            (Some(min), Some(avg)) => writeln!(
                f,
                "min {:.1} ms, media {:.1} ms, jitter {:.1} ms, pérdida {:.1} %",
                min as f64 / 1000.0,
                avg / 1000.0,
                p.stats.jitter_us() / 1000.0,
                p.loss_percent()
            )?,
            _ => writeln!(
                f,
                "sin respuesta. Revisa la PSK y que el relay esté en marcha"
            )?,
        }
        for r in &self.results {
            let name = target_name(r.target).unwrap_or("");
            writeln!(f, "\n{}  {name}", r.target)?;
            let (direct, relay) = (&r.direct.summary, &r.relay.summary);
            writeln!(
                f,
                "  {:<10} {:>9} {:>9} {:>9} {:>9} {:>11}",
                "ruta (ms)", "min", "media", "p95", "jitter", "pérdida"
            )?;
            row(f, "directo", direct)?;
            row(f, "relay", relay)?;
            if direct.received > 0 && relay.received > 0 {
                writeln!(
                    f,
                    "  {:<10} {:>+9.1} {:>+9.1} {:>+9.1} {:>+9.1} {:>+9.1} %",
                    "diferencia",
                    relay.min - direct.min,
                    relay.avg - direct.avg,
                    relay.p95 - direct.p95,
                    relay.jitter - direct.jitter,
                    relay.loss() - direct.loss()
                )?;
            } else if relay.received == 0 && p.received > 0 && direct.received > 0 {
                writeln!(
                    f,
                    "  El relay responde, pero no a este destino: seguramente su games.toml \
                     no lo permite (perfil bench)."
                )?;
            }
        }
        writeln!(
            f,
            "\nDiferencia = relay menos directo: en negativo, el relay es mejor."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_math() {
        let s = Summary::new(&[Some(10.0), Some(14.0), None, Some(12.0)]);
        assert_eq!((s.sent, s.received), (4, 3));
        assert_eq!((s.min, s.avg, s.p95), (10.0, 12.0, 14.0));
        assert_eq!((s.median, s.max), (12.0, 14.0));
        assert_eq!(s.jitter, 3.0, "media de |14-10| y |12-14|");
        assert_eq!(s.loss(), 25.0);

        let hundred: Vec<_> = (1..=100).rev().map(|v| Some(f64::from(v))).collect();
        assert_eq!(Summary::new(&hundred).p95, 95.0);
        assert_eq!(Summary::new(&hundred).median, 50.5);
        assert_eq!(Summary::new(&hundred[..1]).p95, 100.0);

        let none = Summary::new(&[None, None]);
        assert_eq!((none.received, none.avg, none.jitter), (0, 0.0, 0.0));
        assert_eq!(none.loss(), 100.0);
        assert_eq!(Summary::new(&[]).loss(), 0.0);
    }

    #[test]
    fn replies_are_matched_to_their_query() {
        let q = Query::for_port(53);
        let mut reply = q.request(0xBEEF);
        assert_eq!(q.reply_id(&reply), None, "una pregunta no es una respuesta");
        reply[2] |= 0x80;
        assert_eq!(q.reply_id(&reply), Some(0xBEEF));

        let q = Query::for_port(123);
        let req = q.request(77);
        let mut reply = vec![0u8; 48];
        reply[24..32].copy_from_slice(&req[40..48]);
        assert_eq!(q.reply_id(&reply), Some(77));

        let q = Query::for_port(3075);
        let mut reply = q.request(5);
        reply[..2].fill(0); // así contesta una baliza de PlayFab
        assert_eq!(q.reply_id(&reply), Some(5));
        for q in [Query::Dns, Query::Ntp, Query::Echo] {
            assert_eq!(q.reply_id(&[]), None);
            assert_eq!(q.reply_id(b"EXITLAG\x01"), None);
        }
    }

    #[test]
    fn late_duplicate_and_unknown_replies_do_not_count() {
        let mut t = Track::new(3);
        let now = Instant::now();
        let ms = Duration::from_millis;
        t.sent = vec![Some(now), Some(now), Some(now)];
        t.reply(Some(0), now + ms(5), ms(100));
        t.reply(Some(1), now + ms(10), ms(100));
        t.reply(Some(1), now + ms(50), ms(100));
        t.reply(Some(2), now + ms(101), ms(100));
        t.reply(Some(3), now, ms(100));
        t.reply(None, now, ms(100));
        let s = t.finish().summary;
        assert_eq!((s.sent, s.received, s.avg), (2, 1, 10.0), "sin la ronda 0");
    }

    #[test]
    fn default_targets_are_allowed_by_the_repo_config() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/games.toml");
        let cfg = crate::config::GamesConfig::load(&path).unwrap();
        let rules = cfg.games[crate::config::BENCH_PROFILE].rules().unwrap();
        for (t, _) in DEFAULT_TARGETS {
            let t: SocketAddrV4 = t.parse().unwrap();
            assert!(rules.matches(*t.ip(), t.port()), "{t}");
        }
    }
}
