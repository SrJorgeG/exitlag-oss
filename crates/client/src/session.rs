//! Sesión v0.1 con el relay: numeración, sondas, pérdida y renovación.
//!
//! Es una máquina de estados sin E/S ([`Link`]): recibe datagramas y el reloj, y
//! devuelve qué enviar. El protocolo no tiene handshake: el relay crea la sesión con
//! el primer paquete autenticado de un `session_id` nuevo, así que "renovar" es
//! elegir otro `session_id`. Hay que hacerlo cuando:
//!
//! - la sesión ha caducado en el relay (180 s sin recibir nada nuestro): el relay
//!   retira ese `session_id` y lo ignora para siempre, sin avisar;
//! - el relay se ha reiniciado: aceptaría el `session_id` antiguo, pero con su
//!   contador de bajada a cero, lo que repite nonces y choca con nuestra ventana
//!   anti-replay;
//! - se agota el contador de secuencia.
//!
//! Renovar cambia el puerto con el que el relay habla con el servidor del juego, lo
//! que puede cortar la partida. Por eso un corte breve no renueva nada: tras unos
//! segundos de silencio se envían además sondas con una sesión de prueba, y solo si
//! el relay contesta a esa y no a la actual se hace el cambio.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use exitlag_proto::crypto::{open_in_place, seal};
use exitlag_proto::frame::{Flags, Header, PacketType, Probe, ProbeAck};
use exitlag_proto::stats::{loss_percent, PathStats};
use exitlag_proto::{DedupeWindow, Psk};

use crate::monotonic_us;

/// Tiempos de la sesión.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Periodo de las sondas, que también mantienen abierta la NAT del router.
    pub probe_interval: Duration,
    /// Espera tras la que una sonda cuenta como perdida.
    pub probe_timeout: Duration,
    /// Silencio del relay tras el que se reabre el socket y se prueba otra sesión.
    pub silence: Duration,
    /// Silencio tras el que la sesión se da por caducada. Algo menor que los 180 s
    /// del relay.
    pub expiry: Duration,
    /// Periodo de KEEPALIVE.
    pub keepalive: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_millis(500),
            probe_timeout: Duration::from_secs(2),
            silence: Duration::from_secs(5),
            expiry: Duration::from_secs(170),
            keepalive: Duration::from_secs(20),
        }
    }
}

/// Motivo de una renovación de sesión.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    /// Demasiado tiempo sin noticias del relay.
    Expired,
    /// El relay contesta a una sesión nueva pero no a la actual.
    Rejected,
    /// El reloj o el contador del relay han vuelto a empezar.
    RelayRestarted,
    /// Contador de secuencia agotado.
    SequenceExhausted,
}

impl std::fmt::Display for Renewal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Expired => "caducó por inactividad",
            Self::Rejected => "el relay ya no reconoce la anterior",
            Self::RelayRestarted => "el relay se ha reiniciado",
            Self::SequenceExhausted => "contador de secuencia agotado",
        })
    }
}

/// Resultado de procesar un datagrama del relay.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// Paquete IPv4 de bajada, nuevo.
    Data(Vec<u8>),
    /// Datagrama de control o descartado.
    Nothing,
    /// Se ha cambiado de sesión.
    Renewed(Renewal),
}

/// Lo que hay que hacer tras un tic del reloj.
#[derive(Debug, Default)]
pub struct Tick {
    /// Datagramas que hay que enviar.
    pub send: Vec<Vec<u8>>,
    /// Conviene reabrir el socket: puede haber cambiado la red.
    pub reopen: bool,
    /// Se ha cambiado de sesión.
    pub renewed: Option<Renewal>,
}

/// Medidas de la ruta para mostrar.
#[derive(Debug, Clone, Default)]
pub struct LinkStats {
    /// RTT suavizado, si hay muestras.
    pub srtt_us: Option<f64>,
    /// RTT mínimo.
    pub min_us: Option<u64>,
    /// Jitter RFC 3550.
    pub jitter_us: f64,
    /// Pérdida de las últimas sondas (ida y vuelta), en porcentaje.
    pub probe_loss: f64,
    /// Huecos en la numeración de bajada de la sesión, en porcentaje.
    pub down_loss: f64,
    /// Tiempo sin noticias del relay.
    pub silence: Duration,
}

const LOSS_WINDOW: usize = 64;
/// Retroceso del reloj del relay que delata un reinicio.
const CLOCK_REGRESSION_US: u64 = 2_000_000;
/// Respuestas seguidas con numeración imposible que delatan un reinicio.
const REJECTED_ACKS: u32 = 3;
/// Respuestas a la sesión de prueba necesarias para cambiar a ella.
const TRIAL_ACKS: u32 = 3;

struct Session {
    id: u32,
    data_seq: u32,
    probe_seq: u32,
    keepalive_seq: u32,
    down: DedupeWindow,
    first_down: Option<u32>,
    /// Sondas sin respuesta todavía.
    pending: HashMap<u32, Instant>,
    /// Último reloj del relay visto en un PROBE_ACK.
    relay_clock: Option<u64>,
    acks: u32,
    rejected_acks: u32,
}

/// Contenido de un datagrama autenticado de una sesión.
enum Opened {
    Data(Vec<u8>),
    Ack { rtt_us: u64, restarted: bool },
    Nothing,
}

impl Session {
    fn new() -> Self {
        Self {
            id: rand::random(),
            data_seq: 0,
            probe_seq: 0,
            keepalive_seq: 0,
            down: DedupeWindow::new(),
            first_down: None,
            pending: HashMap::new(),
            relay_clock: None,
            acks: 0,
            rejected_acks: 0,
        }
    }

    fn seal(&self, psk: &Psk, t: PacketType, seq: u32, body: &[u8]) -> Option<Vec<u8>> {
        let h = Header::new(t, Flags::uplink(), self.id, seq, 0, monotonic_us());
        seal(psk, &h, body).ok()
    }

    fn probe(&mut self, psk: &Psk, now: Instant) -> Option<Vec<u8>> {
        let seq = self.probe_seq;
        self.probe_seq += 1;
        self.pending.insert(seq, now);
        let body = Probe {
            probe_id: seq,
            seq_echo_max: self.down.max_seq().unwrap_or(0),
        };
        self.seal(psk, PacketType::Probe, seq, &body.encode())
    }

    fn handle(&mut self, header: &Header, payload: &[u8]) -> Opened {
        let received = monotonic_us();
        // Ventana única: el relay numera DATA y PROBE_ACK con el mismo contador.
        let fresh = self.down.check(header.seq_num).is_accepted();
        self.first_down.get_or_insert(header.seq_num);
        match header.packet_type {
            PacketType::Data if fresh => Opened::Data(payload.to_vec()),
            PacketType::ProbeAck => {
                let Ok(ack) = ProbeAck::decode(payload) else {
                    return Opened::Nothing;
                };
                // Solo cuenta la primera respuesta a una sonda pendiente, así que un
                // paquete capturado y repetido no puede simular un reinicio.
                if self.pending.remove(&ack.probe_id).is_none() {
                    return Opened::Nothing;
                }
                self.acks += 1;
                // Seguidas: tras un reinicio se rechazan todas. Sueltas son respuestas
                // muy atrasadas, y en una partida larga acabarían sumando.
                self.rejected_acks = if fresh { 0 } else { self.rejected_acks + 1 };
                let clock_back = self
                    .relay_clock
                    .is_some_and(|c| ack.t_recv.saturating_add(CLOCK_REGRESSION_US) < c);
                self.relay_clock = Some(self.relay_clock.unwrap_or(0).max(ack.t_recv));
                Opened::Ack {
                    rtt_us: received.saturating_sub(ack.t1_echo),
                    restarted: clock_back || self.rejected_acks >= REJECTED_ACKS,
                }
            }
            _ => Opened::Nothing,
        }
    }

    fn down_loss(&self) -> f64 {
        match (self.first_down, self.down.max_seq()) {
            (Some(first), Some(max)) => {
                let expected = u64::from(max.saturating_sub(first)) + 1;
                loss_percent(expected, self.down.accepted())
            }
            _ => 0.0,
        }
    }
}

/// Enlace con el relay: sesión actual y, durante un corte, sesión de prueba.
pub struct Link {
    psk: Psk,
    timing: Timing,
    current: Session,
    trial: Option<Session>,
    /// Última prueba de vida de la sesión actual (o su creación).
    last_contact: Instant,
    last_probe: Option<Instant>,
    last_keepalive: Instant,
    last_reopen: Instant,
    path: PathStats,
    outcomes: VecDeque<bool>,
}

impl Link {
    /// Enlace nuevo con una sesión aleatoria.
    pub fn new(psk: Psk, timing: Timing, now: Instant) -> Self {
        Self {
            psk,
            timing,
            current: Session::new(),
            trial: None,
            last_contact: now,
            last_probe: None,
            last_keepalive: now,
            last_reopen: now,
            path: PathStats::new(),
            outcomes: VecDeque::new(),
        }
    }

    /// `session_id` actual.
    pub fn session_id(&self) -> u32 {
        self.current.id
    }

    fn renew(&mut self, reason: Renewal, now: Instant) -> Renewal {
        self.current = match (reason, self.trial.take()) {
            (Renewal::Rejected | Renewal::Expired, Some(t)) => t,
            _ => Session::new(),
        };
        self.last_contact = now;
        reason
    }

    /// Cifra un paquete del juego en un datagrama DATA.
    pub fn seal_data(&mut self, packet: &[u8], now: Instant) -> Option<Vec<u8>> {
        if self.current.data_seq == u32::MAX {
            self.renew(Renewal::SequenceExhausted, now);
        }
        let seq = self.current.data_seq;
        self.current.data_seq += 1;
        self.current.seal(&self.psk, PacketType::Data, seq, packet)
    }

    /// Procesa un datagrama recibido del relay; lo descifra en el propio buffer.
    pub fn receive(&mut self, datagram: &mut [u8], now: Instant) -> Incoming {
        let Ok((header, range)) = open_in_place(&self.psk, datagram) else {
            return Incoming::Nothing;
        };
        if !header.flags.down {
            return Incoming::Nothing;
        }
        let payload = &datagram[range];
        if header.session_id == self.current.id {
            match self.current.handle(&header, payload) {
                Opened::Data(p) => {
                    self.alive(now);
                    Incoming::Data(p)
                }
                Opened::Ack {
                    restarted: true, ..
                } => Incoming::Renewed(self.renew(Renewal::RelayRestarted, now)),
                Opened::Ack { rtt_us, .. } => {
                    self.alive(now);
                    self.path.add_rtt_sample(rtt_us);
                    self.outcome(true);
                    Incoming::Nothing
                }
                Opened::Nothing => Incoming::Nothing,
            }
        } else if let Some(t) = self.trial.as_mut().filter(|t| t.id == header.session_id) {
            t.handle(&header, payload);
            if t.acks >= TRIAL_ACKS {
                return Incoming::Renewed(self.renew(Renewal::Rejected, now));
            }
            Incoming::Nothing
        } else {
            Incoming::Nothing
        }
    }

    fn alive(&mut self, now: Instant) {
        self.last_contact = now;
        self.trial = None;
    }

    fn outcome(&mut self, ok: bool) {
        self.outcomes.push_back(ok);
        if self.outcomes.len() > LOSS_WINDOW {
            self.outcomes.pop_front();
        }
    }

    /// Avanza el reloj: caducidades, sondas y latidos.
    pub fn tick(&mut self, now: Instant) -> Tick {
        let mut out = Tick::default();
        let timeout = self.timing.probe_timeout;
        let before = self.current.pending.len();
        self.current
            .pending
            .retain(|_, at| now.duration_since(*at) < timeout);
        for _ in self.current.pending.len()..before {
            self.outcome(false);
        }

        let silence = now.duration_since(self.last_contact);
        if silence >= self.timing.expiry {
            out.renewed = Some(self.renew(Renewal::Expired, now));
        }
        let silent = silence >= self.timing.silence;
        if silent && now.duration_since(self.last_reopen) >= self.timing.silence {
            self.last_reopen = now;
            out.reopen = true;
        }
        if self
            .last_probe
            .is_none_or(|at| now.duration_since(at) >= self.timing.probe_interval)
        {
            self.last_probe = Some(now);
            out.send.extend(self.current.probe(&self.psk, now));
            // Sin respuestas previas la sesión actual ya hace de prueba.
            if silent && out.renewed.is_none() && self.current.acks > 0 {
                let trial = self.trial.get_or_insert_with(Session::new);
                out.send.extend(trial.probe(&self.psk, now));
            }
        }
        if now.duration_since(self.last_keepalive) >= self.timing.keepalive {
            self.last_keepalive = now;
            let seq = self.current.keepalive_seq;
            self.current.keepalive_seq += 1;
            out.send.extend(
                self.current
                    .seal(&self.psk, PacketType::Keepalive, seq, &[]),
            );
        }
        out
    }

    /// Medidas actuales.
    pub fn stats(&self, now: Instant) -> LinkStats {
        let lost = self.outcomes.iter().filter(|ok| !**ok).count();
        LinkStats {
            srtt_us: self.path.srtt_us(),
            min_us: self.path.min_rtt_us(),
            jitter_us: self.path.jitter_us(),
            probe_loss: loss_percent(
                self.outcomes.len() as u64,
                (self.outcomes.len() - lost) as u64,
            ),
            down_loss: self.current.down_loss(),
            silence: now.duration_since(self.last_contact),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exitlag_proto::crypto::open;

    fn psk() -> Psk {
        Psk::from_bytes([5; 32])
    }

    /// Relay mínimo con reloj y contador controlables.
    #[derive(Default)]
    struct FakeRelay {
        seq: u32,
        clock: u64,
        ignore: Vec<u32>,
    }

    impl FakeRelay {
        fn answer(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
            let p = open(&psk(), datagram).unwrap();
            if p.header.packet_type != PacketType::Probe
                || self.ignore.contains(&p.header.session_id)
            {
                return None;
            }
            self.clock += 1000;
            let ack = ProbeAck {
                probe_id: Probe::decode(&p.payload).unwrap().probe_id,
                t1_echo: p.header.timestamp_us,
                t_recv: self.clock,
                t_send: self.clock,
            };
            Some(self.send(p.header.session_id, PacketType::ProbeAck, &ack.encode()))
        }

        fn send(&mut self, id: u32, t: PacketType, body: &[u8]) -> Vec<u8> {
            let h = Header::new(t, Flags::downlink(), id, self.seq, 0, 0);
            self.seq += 1;
            seal(&psk(), &h, body).unwrap()
        }
    }

    /// Avanza `secs` con el relay `relay` (o sin él) y devuelve las renovaciones.
    fn run(
        link: &mut Link,
        now: &mut Instant,
        secs: u64,
        mut relay: Option<&mut FakeRelay>,
    ) -> Vec<Renewal> {
        let mut renewals = Vec::new();
        for _ in 0..secs * 4 {
            *now += Duration::from_millis(250);
            let t = link.tick(*now);
            renewals.extend(t.renewed);
            for dg in t.send {
                if let Some(mut a) = relay.as_mut().and_then(|r| r.answer(&dg)) {
                    if let Incoming::Renewed(r) = link.receive(&mut a, *now) {
                        renewals.push(r);
                    }
                }
            }
        }
        renewals
    }

    fn link() -> (Link, Instant) {
        let now = Instant::now();
        (Link::new(psk(), Timing::default(), now), now)
    }

    #[test]
    fn healthy_link_never_renews() {
        let (mut l, mut now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay::default();
        assert!(run(&mut l, &mut now, 600, Some(&mut relay)).is_empty());
        assert_eq!(l.session_id(), id);
        let s = l.stats(now);
        assert_eq!((s.probe_loss, s.down_loss), (0.0, 0.0));
        assert!(s.srtt_us.is_some());
    }

    #[test]
    fn short_outage_keeps_the_session() {
        let (mut l, mut now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay::default();
        run(&mut l, &mut now, 20, Some(&mut relay));
        assert!(run(&mut l, &mut now, 60, None).is_empty());
        assert!(l.trial.is_some(), "durante el corte se prueba otra sesión");
        assert!(l.stats(now).probe_loss > 50.0);
        // Vuelve la red: contestan las dos, y gana la actual.
        assert!(run(&mut l, &mut now, 20, Some(&mut relay)).is_empty());
        assert_eq!(l.session_id(), id);
        assert!(l.trial.is_none());
    }

    #[test]
    fn long_silence_expires_the_session() {
        let (mut l, mut now) = link();
        let id = l.session_id();
        run(&mut l, &mut now, 10, Some(&mut FakeRelay::default()));
        assert_eq!(run(&mut l, &mut now, 175, None), [Renewal::Expired]);
        assert_ne!(l.session_id(), id);
    }

    #[test]
    fn session_retired_by_the_relay_is_replaced_quickly() {
        let (mut l, mut now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay::default();
        run(&mut l, &mut now, 10, Some(&mut relay));
        relay.ignore.push(id);
        assert_eq!(
            run(&mut l, &mut now, 10, Some(&mut relay)),
            [Renewal::Rejected]
        );
        assert_ne!(l.session_id(), id);
        assert!(run(&mut l, &mut now, 60, Some(&mut relay)).is_empty());
    }

    #[test]
    fn relay_restart_is_detected_by_clock_or_counter() {
        // Reloj que retrocede.
        let (mut l, mut now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay {
            clock: 60_000_000,
            ..FakeRelay::default()
        };
        run(&mut l, &mut now, 100, Some(&mut relay));
        let mut fresh = FakeRelay::default();
        assert_eq!(
            run(&mut l, &mut now, 5, Some(&mut fresh)),
            [Renewal::RelayRestarted]
        );
        assert_ne!(l.session_id(), id);
        assert!(run(&mut l, &mut now, 60, Some(&mut fresh)).is_empty());

        // Reloj que no delata nada, pero el contador vuelve a cero.
        let (mut l, mut now) = link();
        let mut relay = FakeRelay::default();
        run(&mut l, &mut now, 100, Some(&mut relay));
        let mut fresh = FakeRelay {
            clock: relay.clock + 1,
            ..FakeRelay::default()
        };
        assert_eq!(
            run(&mut l, &mut now, 5, Some(&mut fresh)),
            [Renewal::RelayRestarted]
        );
    }

    #[test]
    fn isolated_late_acks_do_not_add_up_to_a_restart() {
        let (mut l, mut now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay::default();
        for _ in 0..10 {
            // Un ACK adelantado por una ráfaga mayor que la ventana anti-replay.
            now += Duration::from_millis(500);
            let probe = l.tick(now).send.remove(0);
            let mut late = relay.answer(&probe).unwrap();
            for _ in 0..200 {
                let mut dg = relay.send(id, PacketType::Data, b"x");
                l.receive(&mut dg, now);
            }
            assert_eq!(l.receive(&mut late, now), Incoming::Nothing);
            assert!(run(&mut l, &mut now, 2, Some(&mut relay)).is_empty());
        }
        assert_eq!(l.session_id(), id);
    }

    #[test]
    fn data_is_delivered_once_and_forgeries_are_ignored() {
        let (mut l, now) = link();
        let id = l.session_id();
        let mut relay = FakeRelay::default();
        let dg = relay.send(id, PacketType::Data, b"estado");
        assert_eq!(
            l.receive(&mut dg.clone(), now),
            Incoming::Data(b"estado".to_vec())
        );
        assert_eq!(
            l.receive(&mut dg.clone(), now),
            Incoming::Nothing,
            "repetido"
        );
        let mut bad = relay.send(id, PacketType::Data, b"x");
        bad[30] ^= 1;
        assert_eq!(l.receive(&mut bad, now), Incoming::Nothing);
        let mut other = relay.send(id ^ 1, PacketType::Data, b"x");
        assert_eq!(l.receive(&mut other, now), Incoming::Nothing);
        // Un datagrama de subida reflejado no se acepta como bajada.
        let mut up = l.seal_data(b"juego", now).unwrap();
        assert_eq!(l.receive(&mut up, now), Incoming::Nothing);
        // Hueco en la numeración: se han perdido los números 1 y 2.
        let mut dg = relay.send(id, PacketType::Data, b"y");
        l.receive(&mut dg, now);
        assert_eq!(l.stats(now).down_loss, 50.0);
    }

    #[test]
    fn replayed_acks_do_not_trigger_a_renewal() {
        let (mut l, now) = link();
        let mut relay = FakeRelay::default();
        let probe = l.tick(now).send.remove(0);
        let ack = relay.answer(&probe).unwrap();
        for _ in 0..10 {
            assert_eq!(l.receive(&mut ack.clone(), now), Incoming::Nothing);
        }
    }

    #[test]
    fn exhausted_counter_changes_session() {
        let (mut l, now) = link();
        let id = l.session_id();
        l.current.data_seq = u32::MAX;
        assert!(l.seal_data(b"x", now).is_some());
        assert_ne!(l.session_id(), id);
        assert_eq!(l.current.data_seq, 1);
    }
}
