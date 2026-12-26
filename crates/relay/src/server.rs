//! Relay de egreso: sesiones, NAT estable y reenvío.
//!
//! - Tabla de sesiones por `session_id`, con ventana de deduplicación de subida
//!   y rutas conocidas (`path_id` → dirección de origen vista). La dirección de
//!   retorno solo se aprende tras validar el tag.
//! - Tabla NAT `@(session_id, dst_ip, dst_port)` → socket UDP propio, que conserva
//!   su puerto durante toda la sesión. Cada socket tiene una tarea que recibe
//!   respuestas, las cifra con el `seq_num` de bajada y las devuelve al último
//!   endpoint activo del cliente.
//! - Expiración: flujo NAT tras `nat_timeout` (60 s) sin tráfico; sesión tras
//!   `session_timeout` (180 s). Limpieza cada 10 s.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use exitlag_proto::crypto::{open_in_place, seal, Psk};
use exitlag_proto::frame::{Flags, Header, PacketType, Probe, ProbeAck};
use exitlag_proto::DedupeWindow;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::allowlist::AllowList;
use crate::ippkt::{build_ipv4_udp, parse_ipv4_udp};

/// Tamaño máximo de datagrama aceptado.
const RECV_BUF: usize = 65_535;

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
        }
    }
}

/// Contadores del relay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Datagramas recibidos de clientes.
    pub received: u64,
    /// Descartados por no autenticar o estar mal formados.
    pub rejected: u64,
    /// PROBE respondidos.
    pub probes: u64,
    /// KEEPALIVE recibidos.
    pub keepalives: u64,
    /// DATA de subida reenviados al destino.
    pub forwarded: u64,
    /// Duplicados de subida descartados.
    pub duplicates: u64,
    /// DATA descartados por destino no permitido o paquete interior inválido.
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
    up_dedupe: DedupeWindow,
    down_seq: u32,
    paths: HashMap<u8, PathEndpoint>,
    last_endpoint: SocketAddr,
    last_seen: Instant,
}

impl Session {
    /// Siguiente `seq_num` de bajada.
    fn next_down_seq(&mut self) -> u32 {
        let s = self.down_seq;
        self.down_seq = self.down_seq.wrapping_add(1);
        s
    }
}

/// Datos del cliente interior de un flujo NAT, para reconstruir la bajada.
#[derive(Debug, Clone, Copy)]
struct InnerClient {
    ip: Ipv4Addr,
    port: u16,
}

struct NatFlow {
    socket: Arc<UdpSocket>,
    inner_client: InnerClient,
    last_seen: Instant,
}

type NatKey = (u32, Ipv4Addr, u16);

struct State {
    sessions: HashMap<u32, Session>,
    nat: HashMap<NatKey, NatFlow>,
    stats: RelayStats,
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
    session_id: u32,
    server: SocketAddr,
    inner_client: InnerClient,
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

    /// Bucle principal. Termina si el socket falla.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        let mut buf = vec![0u8; RECV_BUF];
        let mut nat_rx = self.nat_rx.lock().await;
        let mut cleanup = tokio::time::interval(self.config.cleanup_interval);
        cleanup.tick().await;
        loop {
            tokio::select! {
                r = self.socket.recv_from(&mut buf) => {
                    let (len, from) = r.context("error recibiendo de clientes")?;
                    self.handle_client_datagram(&mut buf[..len], from).await;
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
        let before = st.sessions.len();
        st.sessions
            .retain(|_, s| now.duration_since(s.last_seen) < session_timeout);
        let expired_sessions = before - st.sessions.len();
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
        let now = Instant::now();
        let t_recv = monotonic_us();

        // Aprendizaje de dirección, solo tras validar el tag.
        {
            let mut st = self.state.lock().await;
            let session = st
                .sessions
                .entry(header.session_id)
                .or_insert_with(|| Session {
                    psk_index,
                    up_dedupe: DedupeWindow::new(),
                    down_seq: 0,
                    paths: HashMap::new(),
                    last_endpoint: from,
                    last_seen: now,
                });
            if session.psk_index != psk_index {
                // Misma sesión con otra clave: no mezclar usuarios.
                st.stats.rejected += 1;
                return;
            }
            session.last_seen = now;
            session.last_endpoint = from;
            session.paths.insert(
                header.path_id,
                PathEndpoint {
                    addr: from,
                    last_seen: now,
                },
            );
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
                    st.stats.probes += 1;
                    let session = st
                        .sessions
                        .get_mut(&header.session_id)
                        .expect("sesión creada");
                    let mut flags = Flags::downlink();
                    flags.dup = header.flags.dup;
                    let h = Header::new(
                        PacketType::ProbeAck,
                        flags,
                        header.session_id,
                        session.next_down_seq(),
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
            PacketType::ProbeAck => {
                // En v0.1 el relay no envía sondas a los clientes.
                debug!(%from, "PROBE_ACK de subida ignorado");
            }
        }
    }

    async fn handle_data(&self, header: Header, payload: Vec<u8>) {
        // Deduplicación de subida, first-packet-wins.
        {
            let mut st = self.state.lock().await;
            let session = st
                .sessions
                .get_mut(&header.session_id)
                .expect("sesión creada");
            if !session.up_dedupe.check(header.seq_num).is_accepted() {
                st.stats.duplicates += 1;
                return;
            }
        }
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
        let key: NatKey = (header.session_id, inner.dst, inner.dst_port);
        let now = Instant::now();
        let socket = {
            let mut st = self.state.lock().await;
            if let Some(flow) = st.nat.get_mut(&key) {
                flow.last_seen = now;
                flow.inner_client = InnerClient {
                    ip: inner.src,
                    port: inner.src_port,
                };
                flow.socket.clone()
            } else {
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
                let flow = NatFlow {
                    socket: sock.clone(),
                    inner_client: InnerClient {
                        ip: inner.src,
                        port: inner.src_port,
                    },
                    last_seen: now,
                };
                st.nat.insert(key, flow);
                self.spawn_nat_task(key, sock.clone());
                sock
            }
        };
        let dst = SocketAddr::new(inner.dst.into(), inner.dst_port);
        match socket.send_to(&inner.payload, dst).await {
            Ok(_) => self.state.lock().await.stats.forwarded += 1,
            Err(e) => warn!(%dst, error = %e, "no se pudo reenviar al destino"),
        }
    }

    fn spawn_nat_task(&self, key: NatKey, socket: Arc<UdpSocket>) {
        let tx = self.nat_tx.clone();
        let state = self.state.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; RECV_BUF];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                // Solo se aceptan respuestas del destino esperado.
                if from != SocketAddr::new(key.1.into(), key.2) {
                    continue;
                }
                let inner_client = {
                    let mut st = state.lock().await;
                    match st.nat.get_mut(&key) {
                        Some(flow) => {
                            flow.last_seen = Instant::now();
                            flow.inner_client
                        }
                        None => break, // flujo caducado
                    }
                };
                let reply = NatReply {
                    session_id: key.0,
                    server: from,
                    inner_client,
                    payload: buf[..len].to_vec(),
                };
                if tx.send(reply).await.is_err() {
                    break;
                }
            }
        });
    }

    async fn handle_nat_reply(&self, reply: NatReply) {
        let SocketAddr::V4(server) = reply.server else {
            return;
        };
        let packet = build_ipv4_udp(
            *server.ip(),
            reply.inner_client.ip,
            server.port(),
            reply.inner_client.port,
            &reply.payload,
            0,
        );
        let out = {
            let mut st = self.state.lock().await;
            let Some(session) = st.sessions.get_mut(&reply.session_id) else {
                return;
            };
            session.last_seen = Instant::now();
            let psk_index = session.psk_index;
            let to = session.last_endpoint;
            // Preparado para multipath: en la fase 2 se enviará una copia por
            // cada ruta activa de `session.paths`.
            let _paths = session.paths.len();
            let h = Header::new(
                PacketType::Data,
                Flags::downlink(),
                reply.session_id,
                session.next_down_seq(),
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

/// Microsegundos de un reloj monotónico del proceso.
pub fn monotonic_us() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}
