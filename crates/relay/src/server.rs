//! Relay de egreso: sesiones, NAT estable y reenvío.
//!
//! - Tabla de sesiones por `session_id`, con ventanas anti-replay de subida
//!   y rutas conocidas (`path_id` → dirección de origen vista). La dirección de
//!   retorno solo se aprende tras validar el tag y descartar repeticiones
//!   (la regla exacta está en `Session::register`).
//! - Tabla NAT `(session_id, src_ip, src_port, dst_ip, dst_port)` → socket UDP
//!   propio, que conserva su puerto mientras viva el flujo. El origen interior
//!   forma parte de la clave para que dos puertos locales del juego hacia el
//!   mismo destino no se pisen. Cada socket tiene una tarea que recibe
//!   respuestas; se cifran con el `seq_num` de bajada y se devuelven al último
//!   endpoint activo del cliente.
//! - Expiración: flujo NAT tras `nat_timeout` (60 s) sin tráfico; sesión tras
//!   `session_timeout` (180 s) sin tráfico nuevo del cliente. Limpieza cada 10 s.
//!   Al caducar, la sesión se lleva sus flujos y su `session_id` queda retirado.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::Context;
use exitlag_proto::crypto::{open_in_place, seal, Psk};
use exitlag_proto::frame::{Flags, Header, PacketType, Probe, ProbeAck};
use exitlag_proto::{DedupeWindow, MAX_TUNNEL_MTU, TUNNEL_OVERHEAD};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::task::AbortHandle;
use tracing::{debug, info, warn};

use crate::allowlist::AllowList;
use crate::ippkt::{build_ipv4_udp, parse_ipv4_udp};

/// Tamaño de los buffers de recepción.
const RECV_BUF: usize = 65_535;
/// Datagrama de cliente más grande que se intenta autenticar: el que cabe sin
/// fragmentar en un enlace de 1500 bytes.
const MAX_CLIENT_DATAGRAM: usize = MAX_TUNNEL_MTU + TUNNEL_OVERHEAD;
/// Tiempo durante el que se recuerda un `session_id` retirado.
const RETIRED_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Máximo de `session_id` retirados que se recuerdan.
const RETIRED_MAX: usize = 65_536;
/// Espera entre errores de recepción consecutivos, para no girar en vacío.
const RECV_ERROR_DELAY: Duration = Duration::from_millis(10);

/// Configuración del relay.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Dirección de escucha de clientes.
    pub listen: SocketAddr,
    /// PSK admitidas (una por usuario).
    pub psks: Vec<Psk>,
    /// Destinos permitidos.
    pub allow: AllowList,
    /// Inactividad tras la que caduca un flujo NAT.
    pub nat_timeout: Duration,
    /// Inactividad tras la que caduca una sesión.
    pub session_timeout: Duration,
    /// Periodo de limpieza.
    pub cleanup_interval: Duration,
    /// Máximo de sesiones simultáneas.
    pub max_sessions: usize,
    /// Máximo de flujos NAT por sesión (cada uno ocupa un socket y una tarea).
    pub max_flows_per_session: usize,
}

impl RelayConfig {
    /// Configuración por defecto de la spec para una dirección y unas PSK.
    pub fn new(listen: SocketAddr, psks: Vec<Psk>, allow: AllowList) -> Self {
        Self {
            listen,
            psks,
            allow,
            nat_timeout: Duration::from_secs(60),
            session_timeout: Duration::from_secs(180),
            cleanup_interval: Duration::from_secs(10),
            max_sessions: 256,
            max_flows_per_session: 64,
        }
    }
}

/// Contadores del relay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Datagramas recibidos de clientes.
    pub received: u64,
    /// Descartados por tamaño, por no autenticar, por estar mal formados o por
    /// no admitirse su sesión (retirada, de otra PSK o tope alcanzado).
    pub rejected: u64,
    /// PROBE respondidos.
    pub probes: u64,
    /// KEEPALIVE recibidos.
    pub keepalives: u64,
    /// DATA de subida reenviados al destino.
    pub forwarded: u64,
    /// Paquetes de subida repetidos descartados (de cualquier tipo).
    pub duplicates: u64,
    /// DATA descartados por destino no permitido, paquete interior inválido o
    /// tope de flujos NAT alcanzado.
    pub denied: u64,
    /// Respuestas del destino devueltas al cliente.
    pub returned: u64,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)] // se usarán en la fase 2 (duplicación por ruta)
struct PathEndpoint {
    addr: SocketAddr,
    last_seen: Instant,
}

struct Session {
    psk_index: usize,
    /// Ventana global de DATA: decide qué copia se entrega.
    up_dedupe: DedupeWindow,
    /// Ventanas anti-replay por tipo y ruta (ver `register`).
    path_windows: HashMap<(PacketType, u8), DedupeWindow>,
    down_seq: u32,
    paths: HashMap<u8, PathEndpoint>,
    last_endpoint: SocketAddr,
    /// Último paquete válido y no repetido del cliente.
    last_seen: Instant,
}

impl Session {
    fn new(psk_index: usize, from: SocketAddr, now: Instant) -> Self {
        Self {
            psk_index,
            up_dedupe: DedupeWindow::new(),
            path_windows: HashMap::new(),
            down_seq: 0,
            paths: HashMap::new(),
            last_endpoint: from,
            last_seen: now,
        }
    }

    /// Pasa un paquete ya autenticado por el anti-replay y, si es nuevo,
    /// actualiza actividad y direcciones. Devuelve `true` si hay que procesarlo.
    ///
    /// Regla:
    /// - Hay una ventana por `(tipo, path_id)`. Por tipo, porque PROBE numera su
    ///   `seq_num` aparte de DATA; por ruta, porque la copia legítima de un DATA
    ///   llega por otra ruta con el mismo `seq_num` y debe servir para aprender
    ///   la dirección de esa ruta. `path_id` va autenticado, así que nadie puede
    ///   presentar un paquete capturado como si fuera de otra ruta.
    /// - Un paquete repetido en su ventana no cambia nada: ni actividad, ni
    ///   direcciones, ni respuesta.
    /// - La dirección solo se aprende si el paquete avanza el máximo de su
    ///   ventana. Uno atrasado se procesa, pero no deshace un cambio de IP.
    /// - DATA pasa además por la ventana global de la sesión, que entrega solo la
    ///   primera copia. Una copia tardía no mueve `last_endpoint`: la bajada
    ///   sigue por la ruta que llegó antes.
    ///
    /// Límite conocido: si el paquete capturado llega antes que el original (o el
    /// original se pierde), es indistinguible de un cambio de IP legítimo. El
    /// siguiente paquete del cliente restaura la dirección.
    fn register(&mut self, header: &Header, from: SocketAddr, now: Instant) -> bool {
        let window = self
            .path_windows
            .entry((header.packet_type, header.path_id))
            .or_default();
        let previous_max = window.max_seq();
        if !window.check(header.seq_num).is_accepted() {
            return false;
        }
        let advances = window.max_seq() != previous_max;
        let first_copy = header.packet_type != PacketType::Data
            || self.up_dedupe.check(header.seq_num).is_accepted();

        self.last_seen = now;
        if advances {
            self.paths.insert(
                header.path_id,
                PathEndpoint {
                    addr: from,
                    last_seen: now,
                },
            );
            if first_copy {
                self.last_endpoint = from;
            }
        }
        first_copy
    }

    /// Siguiente `seq_num` de bajada, o `None` si el contador se ha agotado: dar
    /// la vuelta repetiría nonces con la misma clave.
    fn next_down_seq(&mut self) -> Option<u32> {
        let s = self.down_seq;
        self.down_seq = s.checked_add(1)?;
        Some(s)
    }
}

/// Sesiones ya cerradas cuyo `session_id` no se puede volver a usar.
///
/// Recrear una sesión reiniciaría `down_seq` a 0 y repetiría nonces de bajada con
/// la misma PSK, y bastaría con reenviar un paquete capturado para provocarlo.
///
/// Es una mitigación parcial: la lista vive en memoria, así que no cubre los
/// reinicios del relay, y olvida entradas pasado `RETIRED_TTL` o al superar
/// `RETIRED_MAX`. La solución definitiva es derivar una clave por sesión con el
/// handshake HKDF previsto para la fase 2 en la spec.
#[derive(Default)]
struct RetiredSessions {
    /// Claves `(session_id, psk_index)` por orden de retirada.
    order: VecDeque<(Instant, (u32, usize))>,
    keys: HashSet<(u32, usize)>,
}

impl RetiredSessions {
    fn insert(&mut self, session_id: u32, psk_index: usize, now: Instant) {
        let key = (session_id, psk_index);
        if self.keys.insert(key) {
            self.order.push_back((now, key));
        }
        self.purge(now);
    }

    fn contains(&self, session_id: u32, psk_index: usize) -> bool {
        self.keys.contains(&(session_id, psk_index))
    }

    /// Olvida las entradas vencidas y las más antiguas que excedan el tope.
    fn purge(&mut self, now: Instant) {
        while let Some((at, key)) = self.order.front() {
            if self.order.len() <= RETIRED_MAX && now.duration_since(*at) < RETIRED_TTL {
                break;
            }
            self.keys.remove(key);
            self.order.pop_front();
        }
    }
}

/// Flujo interior: origen en el cliente y destino real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct NatKey {
    session_id: u32,
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
}

struct NatFlow {
    socket: Arc<UdpSocket>,
    last_seen: Instant,
    task: AbortHandle,
}

impl Drop for NatFlow {
    /// La tarea está bloqueada en `recv_from` con su propia referencia al socket:
    /// sin abortarla, quitar el flujo del mapa dejaría ambos vivos.
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct State {
    sessions: HashMap<u32, Session>,
    retired: RetiredSessions,
    nat: HashMap<NatKey, NatFlow>,
    stats: RelayStats,
}

impl State {
    /// Cierra una sesión: elimina sus flujos NAT y retira su `session_id`.
    fn retire_session(&mut self, session_id: u32, now: Instant) {
        if let Some(session) = self.sessions.remove(&session_id) {
            self.nat.retain(|k, _| k.session_id != session_id);
            self.retired.insert(session_id, session.psk_index, now);
        }
    }

    /// Siguiente `seq_num` de bajada de una sesión. Si se ha agotado, la cierra.
    fn next_down_seq(&mut self, session_id: u32) -> Option<u32> {
        let seq = self.sessions.get_mut(&session_id)?.next_down_seq();
        if seq.is_none() {
            warn!(session_id, "seq_num de bajada agotado: se cierra la sesión");
            self.retire_session(session_id, Instant::now());
        }
        seq
    }
}

/// `true` si un error de recepción UDP es pasajero (normalmente un ICMP de un
/// envío anterior) y el socket sigue siendo utilizable.
fn is_transient_recv_error(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ConnectionReset
            | ConnectionRefused
            | HostUnreachable
            | NetworkUnreachable
            | Interrupted
            | WouldBlock
    )
}

/// Relay en ejecución.
pub struct Relay {
    socket: Arc<UdpSocket>,
    state: Arc<Mutex<State>>,
    config: RelayConfig,
    /// Respuestas de los sockets NAT hacia el bucle principal.
    nat_rx: Mutex<mpsc::Receiver<NatReply>>,
    nat_tx: mpsc::Sender<NatReply>,
}

struct NatReply {
    key: NatKey,
    payload: Vec<u8>,
}

impl Relay {
    /// Abre el socket de escucha.
    pub async fn bind(config: RelayConfig) -> anyhow::Result<Self> {
        let socket = UdpSocket::bind(config.listen)
            .await
            .with_context(|| format!("no se pudo escuchar en {}", config.listen))?;
        let (nat_tx, nat_rx) = mpsc::channel(1024);
        Ok(Self {
            socket: Arc::new(socket),
            state: Arc::new(Mutex::new(State {
                sessions: HashMap::new(),
                retired: RetiredSessions::default(),
                nat: HashMap::new(),
                stats: RelayStats::default(),
            })),
            config,
            nat_rx: Mutex::new(nat_rx),
            nat_tx,
        })
    }

    /// Dirección local real (útil si se pidió el puerto 0).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Copia de los contadores.
    pub async fn stats(&self) -> RelayStats {
        self.state.lock().await.stats
    }

    /// Número de sesiones activas.
    pub async fn session_count(&self) -> usize {
        self.state.lock().await.sessions.len()
    }

    /// Número de flujos NAT activos.
    pub async fn nat_flow_count(&self) -> usize {
        self.state.lock().await.nat.len()
    }

    /// Bucle principal. Solo termina si el socket falla de forma no transitoria.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let mut buf = vec![0u8; RECV_BUF];
        let mut nat_rx = self.nat_rx.lock().await;
        let mut cleanup = tokio::time::interval(self.config.cleanup_interval);
        cleanup.tick().await;
        let mut recv_errors = 0u32;
        loop {
            tokio::select! {
                r = self.socket.recv_from(&mut buf) => {
                    match r {
                        Ok((len, from)) => {
                            recv_errors = 0;
                            self.handle_client_datagram(&mut buf[..len], from).await;
                        }
                        Err(e) if is_transient_recv_error(e.kind()) => {
                            debug!(error = %e, "error transitorio recibiendo de clientes");
                            recv_errors = recv_errors.saturating_add(1);
                            if recv_errors > 1 {
                                tokio::time::sleep(RECV_ERROR_DELAY).await;
                            }
                        }
                        Err(e) => return Err(e).context("error recibiendo de clientes"),
                    }
                }
                Some(reply) = nat_rx.recv() => {
                    self.handle_nat_reply(reply).await;
                }
                _ = cleanup.tick() => {
                    self.expire().await;
                }
            }
        }
    }

    async fn expire(&self) {
        let now = Instant::now();
        let mut st = self.state.lock().await;
        let nat_timeout = self.config.nat_timeout;
        let before = st.nat.len();
        st.nat
            .retain(|_, f| now.duration_since(f.last_seen) < nat_timeout);
        let expired_nat = before - st.nat.len();
        let session_timeout = self.config.session_timeout;
        let expired: Vec<u32> = st
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_seen) >= session_timeout)
            .map(|(id, _)| *id)
            .collect();
        let expired_sessions = expired.len();
        for id in expired {
            st.retire_session(id, now);
        }
        st.retired.purge(now);
        if expired_nat + expired_sessions > 0 {
            debug!(expired_nat, expired_sessions, "limpieza de estado caducado");
        }
    }

    /// Intenta abrir el datagrama con cada PSK. Devuelve índice de PSK, cabecera y payload.
    fn authenticate(&self, datagram: &mut [u8]) -> Option<(usize, Header, Vec<u8>)> {
        for (i, psk) in self.config.psks.iter().enumerate() {
            let mut copy = datagram.to_vec();
            if let Ok((header, range)) = open_in_place(psk, &mut copy) {
                return Some((i, header, copy[range].to_vec()));
            }
        }
        None
    }

    async fn handle_client_datagram(&self, datagram: &mut [u8], from: SocketAddr) {
        {
            let mut st = self.state.lock().await;
            st.stats.received += 1;
            // Antes de gastar CPU en copiar y descifrar.
            if datagram.len() > MAX_CLIENT_DATAGRAM {
                st.stats.rejected += 1;
                return;
            }
        }
        let Some((psk_index, header, payload)) = self.authenticate(datagram) else {
            let mut st = self.state.lock().await;
            st.stats.rejected += 1;
            debug!(%from, "datagrama rechazado: no autentica");
            return;
        };
        // El relay solo acepta tráfico de subida.
        if header.flags.down {
            let mut st = self.state.lock().await;
            st.stats.rejected += 1;
            return;
        }
        if header.packet_type == PacketType::ProbeAck {
            // En v0.1 el relay no envía sondas a los clientes.
            debug!(%from, "PROBE_ACK de subida ignorado");
            return;
        }
        let now = Instant::now();
        let t_recv = monotonic_us();

        {
            let mut guard = self.state.lock().await;
            let st = &mut *guard;
            let id = header.session_id;
            if !st.sessions.contains_key(&id) {
                if st.retired.contains(id, psk_index) {
                    st.stats.rejected += 1;
                    debug!(%from, session_id = id, "sesión retirada: no se recrea");
                    return;
                }
                if st.sessions.len() >= self.config.max_sessions {
                    st.stats.rejected += 1;
                    warn!(%from, "tope de sesiones alcanzado");
                    return;
                }
                st.sessions.insert(id, Session::new(psk_index, from, now));
            }
            let session = st.sessions.get_mut(&id).expect("sesión creada");
            if session.psk_index != psk_index {
                // Misma sesión con otra clave: no mezclar usuarios.
                st.stats.rejected += 1;
                return;
            }
            if !session.register(&header, from, now) {
                st.stats.duplicates += 1;
                return;
            }
        }

        match header.packet_type {
            PacketType::Probe => {
                let Ok(probe) = Probe::decode(&payload) else {
                    self.state.lock().await.stats.rejected += 1;
                    return;
                };
                let ack = ProbeAck {
                    probe_id: probe.probe_id,
                    t1_echo: header.timestamp_us,
                    t_recv,
                    t_send: monotonic_us(),
                };
                let reply = {
                    let mut st = self.state.lock().await;
                    let Some(seq) = st.next_down_seq(header.session_id) else {
                        return;
                    };
                    st.stats.probes += 1;
                    let mut flags = Flags::downlink();
                    flags.dup = header.flags.dup;
                    let h = Header::new(
                        PacketType::ProbeAck,
                        flags,
                        header.session_id,
                        seq,
                        header.path_id,
                        ack.t_send,
                    );
                    seal(&self.config.psks[psk_index], &h, &ack.encode())
                };
                if let Ok(dg) = reply {
                    if let Err(e) = self.socket.send_to(&dg, from).await {
                        warn!(%from, error = %e, "no se pudo enviar PROBE_ACK");
                    }
                }
            }
            PacketType::Keepalive => {
                self.state.lock().await.stats.keepalives += 1;
            }
            PacketType::Data => self.handle_data(header, payload).await,
            PacketType::ProbeAck => {} // descartado arriba
        }
    }

    /// Reenvía al destino un DATA ya deduplicado.
    async fn handle_data(&self, header: Header, payload: Vec<u8>) {
        let inner = match parse_ipv4_udp(&payload) {
            Ok(p) => p,
            Err(e) => {
                debug!(?e, "DATA interior no es IPv4/UDP reenviable");
                self.state.lock().await.stats.denied += 1;
                return;
            }
        };
        if !self.config.allow.allows(inner.dst.into(), inner.dst_port) {
            info!(dst = %inner.dst, port = inner.dst_port, "destino fuera de la lista permitida");
            self.state.lock().await.stats.denied += 1;
            return;
        }
        let key = NatKey {
            session_id: header.session_id,
            src: inner.src,
            src_port: inner.src_port,
            dst: inner.dst,
            dst_port: inner.dst_port,
        };
        let now = Instant::now();
        let socket = {
            let mut st = self.state.lock().await;
            if let Some(flow) = st.nat.get_mut(&key) {
                flow.last_seen = now;
                flow.socket.clone()
            } else {
                let flows = st
                    .nat
                    .keys()
                    .filter(|k| k.session_id == key.session_id)
                    .count();
                if flows >= self.config.max_flows_per_session {
                    debug!(
                        session_id = key.session_id,
                        "tope de flujos NAT de la sesión alcanzado"
                    );
                    st.stats.denied += 1;
                    return;
                }
                let bind: SocketAddr = if inner.dst.is_loopback() {
                    "127.0.0.1:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let sock = match UdpSocket::bind(bind).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        warn!(error = %e, "no se pudo crear socket NAT");
                        return;
                    }
                };
                // La tarea no consulta el mapa hasta que se suelte el cerrojo.
                let flow = NatFlow {
                    socket: sock.clone(),
                    last_seen: now,
                    task: self.spawn_nat_task(key, sock.clone()),
                };
                st.nat.insert(key, flow);
                sock
            }
        };
        let dst = SocketAddr::new(inner.dst.into(), inner.dst_port);
        match socket.send_to(&inner.payload, dst).await {
            Ok(_) => self.state.lock().await.stats.forwarded += 1,
            Err(e) => warn!(%dst, error = %e, "no se pudo reenviar al destino"),
        }
    }

    /// Lanza la tarea que recibe las respuestas de un flujo. Solo guarda una
    /// referencia débil al estado para no mantenerlo vivo si se suelta el relay.
    fn spawn_nat_task(&self, key: NatKey, socket: Arc<UdpSocket>) -> AbortHandle {
        let tx = self.nat_tx.clone();
        let state = Arc::downgrade(&self.state);
        tokio::spawn(async move {
            nat_receive_loop(key, &socket, &tx, &state).await;
            // Si la tarea acaba por su cuenta, el flujo ya no sirve. Se comprueba
            // el socket para no borrar otro flujo recreado con la misma clave.
            if let Some(state) = state.upgrade() {
                let mut st = state.lock().await;
                if st
                    .nat
                    .get(&key)
                    .is_some_and(|f| Arc::ptr_eq(&f.socket, &socket))
                {
                    st.nat.remove(&key);
                }
            }
        })
        .abort_handle()
    }

    async fn handle_nat_reply(&self, reply: NatReply) {
        let key = reply.key;
        let packet = build_ipv4_udp(
            key.dst,
            key.src,
            key.dst_port,
            key.src_port,
            &reply.payload,
            0,
        );
        let out = {
            let mut st = self.state.lock().await;
            // La bajada no refresca `last_seen`: si el cliente desaparece, la sesión
            // debe caducar aunque el servidor siga emitiendo.
            let Some(session) = st.sessions.get(&key.session_id) else {
                return;
            };
            let psk_index = session.psk_index;
            let to = session.last_endpoint;
            // Preparado para multipath: en la fase 2 se enviará una copia por
            // cada ruta activa de `session.paths`.
            let _paths = session.paths.len();
            let Some(seq) = st.next_down_seq(key.session_id) else {
                return;
            };
            let h = Header::new(
                PacketType::Data,
                Flags::downlink(),
                key.session_id,
                seq,
                0,
                monotonic_us(),
            );
            st.stats.returned += 1;
            seal(&self.config.psks[psk_index], &h, &packet)
                .ok()
                .map(|dg| (dg, to))
        };
        if let Some((dg, to)) = out {
            if let Err(e) = self.socket.send_to(&dg, to).await {
                warn!(%to, error = %e, "no se pudo devolver DATA al cliente");
            }
        }
    }
}

/// Recibe respuestas del destino de un flujo y las pasa al bucle principal.
/// Vuelve si el socket falla de forma no transitoria o el flujo ya no existe.
async fn nat_receive_loop(
    key: NatKey,
    socket: &Arc<UdpSocket>,
    tx: &mpsc::Sender<NatReply>,
    state: &Weak<Mutex<State>>,
) {
    let expected = SocketAddr::new(key.dst.into(), key.dst_port);
    let mut buf = vec![0u8; RECV_BUF];
    let mut recv_errors = 0u32;
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) if is_transient_recv_error(e.kind()) => {
                debug!(dst = %expected, error = %e, "error transitorio en socket NAT");
                recv_errors = recv_errors.saturating_add(1);
                if recv_errors > 1 {
                    tokio::time::sleep(RECV_ERROR_DELAY).await;
                }
                continue;
            }
            Err(e) => {
                warn!(dst = %expected, error = %e, "socket NAT cerrado por error");
                return;
            }
        };
        recv_errors = 0;
        // Solo se aceptan respuestas del destino esperado.
        if from != expected {
            continue;
        }
        {
            let Some(state) = state.upgrade() else {
                return;
            };
            let mut st = state.lock().await;
            match st.nat.get_mut(&key) {
                Some(flow) if Arc::ptr_eq(&flow.socket, socket) => {
                    flow.last_seen = Instant::now();
                }
                _ => return, // flujo caducado
            }
        }
        let reply = NatReply {
            key,
            payload: buf[..len].to_vec(),
        };
        if tx.send(reply).await.is_err() {
            return;
        }
    }
}

/// Microsegundos de un reloj monotónico del proceso.
pub fn monotonic_us() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: u32 = 7;

    fn psk() -> Psk {
        Psk::from_bytes([3u8; 32])
    }

    async fn relay() -> Relay {
        let mut cfg = RelayConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![psk()],
            AllowList::LoopbackOnly,
        );
        cfg.nat_timeout = Duration::from_millis(50);
        cfg.session_timeout = Duration::from_millis(50);
        Relay::bind(cfg).await.unwrap()
    }

    fn header(t: PacketType, seq: u32, path_id: u8) -> Header {
        Header::new(t, Flags::uplink(), SESSION, seq, path_id, 0)
    }

    fn data(seq: u32, dst: SocketAddr) -> Vec<u8> {
        let SocketAddr::V4(dst) = dst else { panic!() };
        let src = Ipv4Addr::new(10, 77, 0, 2);
        let inner = build_ipv4_udp(src, *dst.ip(), 40_000, dst.port(), b"x", 0);
        seal(&psk(), &header(PacketType::Data, seq, 0), &inner).unwrap()
    }

    fn probe(seq: u32) -> Vec<u8> {
        let p = Probe {
            probe_id: seq,
            seq_echo_max: 0,
        };
        seal(&psk(), &header(PacketType::Probe, seq, 0), &p.encode()).unwrap()
    }

    async fn socket_ref(relay: &Relay) -> Weak<UdpSocket> {
        let st = relay.state.lock().await;
        Arc::downgrade(&st.nat.values().next().expect("un flujo NAT").socket)
    }

    /// Espera a que nadie (ni el mapa ni la tarea) retenga el socket.
    async fn assert_socket_closed(socket: &Weak<UdpSocket>) {
        for _ in 0..200 {
            if socket.strong_count() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("la tarea NAT sigue viva y retiene su socket");
    }

    #[test]
    fn transient_errors() {
        use io::ErrorKind::*;
        for kind in [
            ConnectionReset,
            ConnectionRefused,
            HostUnreachable,
            NetworkUnreachable,
            Interrupted,
            WouldBlock,
        ] {
            assert!(is_transient_recv_error(kind), "{kind:?}");
        }
        for kind in [NotConnected, InvalidInput, PermissionDenied, Other] {
            assert!(!is_transient_recv_error(kind), "{kind:?}");
        }
    }

    #[test]
    fn register_learns_endpoints_only_from_new_packets() {
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:2000".parse().unwrap();
        let c: SocketAddr = "192.0.2.3:3000".parse().unwrap();
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        let mut s = Session::new(0, a, start);
        assert!(s.register(&header(PacketType::Data, 5, 0), a, start));

        // Repetición en la misma ruta: no cambia nada.
        assert!(!s.register(&header(PacketType::Data, 5, 0), b, later));
        assert_eq!((s.last_endpoint, s.last_seen), (a, start));
        assert_eq!(s.paths[&0].addr, a);

        // Copia legítima por otra ruta: se aprende esa ruta, no se entrega.
        assert!(!s.register(&header(PacketType::Data, 5, 1), c, later));
        assert_eq!(s.paths[&1].addr, c);
        assert_eq!((s.last_endpoint, s.last_seen), (a, later));

        // PROBE lleva su propia numeración.
        assert!(s.register(&header(PacketType::Probe, 0, 0), a, later));
        assert!(!s.register(&header(PacketType::Probe, 0, 0), b, later));

        // Cambio de IP con un paquete nuevo; uno atrasado no lo deshace.
        assert!(s.register(&header(PacketType::Data, 7, 0), b, later));
        assert!(s.register(&header(PacketType::Data, 6, 0), a, later));
        assert_eq!((s.last_endpoint, s.paths[&0].addr), (b, b));
    }

    #[test]
    fn retired_sessions_are_bounded() {
        let now = Instant::now();
        let mut r = RetiredSessions::default();
        for id in 0..=RETIRED_MAX as u32 {
            r.insert(id, 0, now);
        }
        assert!(!r.contains(0, 0), "se desaloja la más antigua");
        assert!(r.contains(1, 0));
        assert!(!r.contains(1, 1), "la retirada es por PSK");
        assert_eq!(r.keys.len(), RETIRED_MAX);
        r.purge(now + RETIRED_TTL);
        assert!(r.keys.is_empty() && r.order.is_empty());
    }

    #[tokio::test]
    async fn removed_flow_stops_its_task_and_can_be_recreated() {
        let relay = relay().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = server.local_addr().unwrap();
        let from = "127.0.0.1:9".parse().unwrap();

        relay.handle_client_datagram(&mut data(1, dst), from).await;
        let first = socket_ref(&relay).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        // El KEEPALIVE refresca la sesión pero no el flujo, que caduca solo.
        let mut keepalive = seal(&psk(), &header(PacketType::Keepalive, 1, 0), &[]).unwrap();
        relay.handle_client_datagram(&mut keepalive, from).await;
        relay.expire().await;
        assert_eq!(relay.session_count().await, 1);
        assert_eq!(relay.nat_flow_count().await, 0);
        assert_socket_closed(&first).await;

        // Misma clave: un flujo nuevo, que cae con su sesión.
        relay.handle_client_datagram(&mut data(2, dst), from).await;
        assert_eq!(relay.nat_flow_count().await, 1);
        let second = socket_ref(&relay).await;
        relay
            .state
            .lock()
            .await
            .retire_session(SESSION, Instant::now());
        assert_eq!(relay.nat_flow_count().await, 0);
        assert_socket_closed(&second).await;
    }

    #[tokio::test]
    async fn downlink_does_not_keep_session_alive() {
        let relay = relay().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = server.local_addr().unwrap();
        relay
            .handle_client_datagram(&mut data(1, dst), "127.0.0.1:9".parse().unwrap())
            .await;
        let key = *relay.state.lock().await.nat.keys().next().unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        let payload = b"estado".to_vec();
        relay.handle_nat_reply(NatReply { key, payload }).await;
        assert_eq!(relay.stats().await.returned, 1);
        relay.expire().await;
        assert_eq!(relay.session_count().await, 0);
    }

    #[tokio::test]
    async fn exhausted_down_seq_closes_session() {
        let relay = relay().await;
        let from = "127.0.0.1:9".parse().unwrap();
        relay.handle_client_datagram(&mut probe(0), from).await;
        assert_eq!(relay.session_count().await, 1);
        relay
            .state
            .lock()
            .await
            .sessions
            .get_mut(&SESSION)
            .unwrap()
            .down_seq = u32::MAX;
        relay.handle_client_datagram(&mut probe(1), from).await;
        assert_eq!(relay.session_count().await, 0);
        relay.handle_client_datagram(&mut probe(2), from).await;
        assert_eq!(relay.session_count().await, 0, "queda retirada");
        assert_eq!(relay.stats().await.probes, 1);
    }
}
