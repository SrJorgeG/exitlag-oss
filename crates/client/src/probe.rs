//! Sondas `PROBE` cifradas hacia un relay y estadísticas de ruta.
//!
//! Cada sonda lleva su `probe_id` y el `timestamp_us` local en la cabecera. El
//! relay responde con `PROBE_ACK` por la misma ruta, devolviendo ese
//! `timestamp_us` en `t1_echo`. El RTT de la muestra es el tiempo local de
//! recepción menos `t1_echo` (sección 2, "Telemetría de ruta").

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use exitlag_proto::crypto::{open, seal};
use exitlag_proto::frame::{Flags, Header, PacketType, Probe, ProbeAck};
use exitlag_proto::stats::{loss_percent, PathStats};
use exitlag_proto::Psk;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::monotonic_us;

/// Espera entre errores de recepción consecutivos, para no girar en vacío.
const RECV_ERROR_DELAY: Duration = Duration::from_millis(10);

/// Parámetros de una tanda de sondas.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Dirección UDP del relay.
    pub relay: SocketAddr,
    /// PSK del usuario.
    pub psk: Psk,
    /// Número de sondas a enviar.
    pub count: u32,
    /// Intervalo entre sondas.
    pub interval: Duration,
    /// Espera máxima del `PROBE_ACK` tras enviar cada sonda.
    pub timeout: Duration,
    /// Ruta (`path_id`) por la que se envían las sondas.
    pub path_id: u8,
    /// `session_id`; si es `None` se genera uno aleatorio.
    pub session_id: Option<u32>,
}

impl ProbeOptions {
    /// Valores por defecto de la spec: 20 sondas cada 250 ms, 1 s de espera.
    pub fn new(relay: SocketAddr, psk: Psk) -> Self {
        Self {
            relay,
            psk,
            count: 20,
            interval: Duration::from_millis(250),
            timeout: Duration::from_secs(1),
            path_id: 0,
            session_id: None,
        }
    }
}

/// Una medida: cuándo salió y cuánto tardó la respuesta.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// Momento del envío; `None` si no llegó a enviarse.
    pub sent_at: Option<Instant>,
    /// Ida y vuelta en ms; `None` si se perdió o llegó tarde.
    pub rtt_ms: Option<f64>,
}

/// Resultado de una tanda de sondas.
#[derive(Debug, Clone)]
pub struct ProbeReport {
    /// `session_id` usado.
    pub session_id: u32,
    /// Sondas enviadas.
    pub sent: u32,
    /// `PROBE_ACK` válidos recibidos a tiempo.
    pub received: u32,
    /// Estadísticas de RTT y jitter.
    pub stats: PathStats,
    /// Todas las sondas, por orden de envío.
    pub samples: Vec<Sample>,
}

impl ProbeReport {
    /// Porcentaje de sondas perdidas.
    pub fn loss_percent(&self) -> f64 {
        loss_percent(u64::from(self.sent), u64::from(self.received))
    }
}

struct Pending {
    sent_at: Instant,
    acked: bool,
}

/// Envía `opts.count` sondas `PROBE` cifradas y devuelve el informe.
pub async fn run_probes(opts: &ProbeOptions) -> anyhow::Result<ProbeReport> {
    anyhow::ensure!(opts.count > 0, "el número de sondas debe ser mayor que 0");
    let bind: SocketAddr = if opts.relay.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind)
        .await
        .context("no se pudo abrir el socket UDP local")?;
    sock.connect(opts.relay)
        .await
        .with_context(|| format!("no se pudo asociar el socket a {}", opts.relay))?;

    let session_id = opts.session_id.unwrap_or_else(rand::random::<u32>);
    let mut pending: HashMap<u32, Pending> = HashMap::new();
    let mut seen_acks: HashSet<u32> = HashSet::new();
    let mut stats = PathStats::new();
    let mut samples: Vec<Sample> = Vec::new();
    let mut received = 0u32;
    let mut sent = 0u32;
    let mut buf = vec![0u8; 65_535];

    let start = Instant::now();
    let mut next_send = start;
    // Tras la última sonda se espera su timeout completo.
    let deadline = opts
        .interval
        .checked_mul(opts.count.saturating_sub(1))
        .and_then(|d| start.checked_add(d)?.checked_add(opts.timeout))
        .context("intervalo o espera de las sondas demasiado grandes")?;
    let mut recv_errors = 0u32;

    loop {
        let now = Instant::now();
        if sent >= opts.count && (received >= sent || now >= deadline) {
            break;
        }
        if now >= deadline && sent >= opts.count {
            break;
        }
        let send_timer = if sent < opts.count {
            next_send
        } else {
            deadline
        };

        tokio::select! {
            _ = tokio::time::sleep_until(send_timer), if sent < opts.count => {
                let probe_id = sent;
                let ts = monotonic_us();
                let header = Header::new(
                    PacketType::Probe,
                    Flags::uplink(),
                    session_id,
                    probe_id,
                    opts.path_id,
                    ts,
                );
                let payload = Probe { probe_id, seq_echo_max: 0 }.encode();
                let dg = seal(&opts.psk, &header, &payload).context("no se pudo cifrar la sonda")?;
                // Sin ruta, interfaz caída o ICMP pendiente de una sonda anterior:
                // esta sonda cuenta como perdida y la tanda sigue.
                if let Err(e) = sock.send(&dg).await {
                    warn!(probe_id, error = %e, "no se pudo enviar la sonda");
                }
                let sent_at = Instant::now();
                pending.insert(probe_id, Pending { sent_at, acked: false });
                samples.push(Sample { sent_at: Some(sent_at), rtt_ms: None });
                sent += 1;
                next_send += opts.interval;
            }
            r = sock.recv(&mut buf) => {
                let n = match r {
                    Ok(n) => n,
                    // El socket conectado informa aquí de los ICMP recibidos (puerto
                    // cerrado, host inalcanzable...). La sonda queda como perdida y
                    // el plazo de la tanda acota el bucle.
                    Err(e) => {
                        debug!(error = %e, "error recibiendo del relay");
                        recv_errors = recv_errors.saturating_add(1);
                        if recv_errors > 1 {
                            tokio::time::sleep(RECV_ERROR_DELAY).await;
                        }
                        continue;
                    }
                };
                recv_errors = 0;
                let recv_us = monotonic_us();
                let Ok(opened) = open(&opts.psk, &buf[..n]) else {
                    debug!("datagrama no autenticado descartado");
                    continue;
                };
                if opened.header.packet_type != PacketType::ProbeAck
                    || !opened.header.flags.down
                    || opened.header.session_id != session_id
                {
                    continue;
                }
                let Ok(ack) = ProbeAck::decode(&opened.payload) else {
                    continue;
                };
                let Some(p) = pending.get_mut(&ack.probe_id) else {
                    continue;
                };
                if p.acked || !seen_acks.insert(ack.probe_id) {
                    continue; // eco duplicado
                }
                if p.sent_at.elapsed() > opts.timeout {
                    continue; // llegó tarde: cuenta como pérdida
                }
                p.acked = true;
                received += 1;
                let rtt_us = recv_us.saturating_sub(ack.t1_echo);
                stats.add_rtt_sample(rtt_us);
                // `probe_id` cuenta desde 0: es la posición en la lista.
                if let Some(s) = samples.get_mut(ack.probe_id as usize) {
                    s.rtt_ms = Some(rtt_us as f64 / 1000.0);
                }
            }
            _ = tokio::time::sleep_until(deadline), if sent >= opts.count => {
                break;
            }
        }
    }

    Ok(ProbeReport {
        session_id,
        sent,
        received,
        stats,
        samples,
    })
}
