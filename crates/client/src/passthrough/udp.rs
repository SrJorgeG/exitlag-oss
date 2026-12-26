//! NAT de UDP en espacio de usuario.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use exitlag_proto::ippkt::build_ipv4_udp;
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use tracing::debug;

use super::Injector;
use crate::egress::{Egress, SharedEgress};
use crate::packet::UdpDatagram;

const IDLE: Duration = Duration::from_secs(120);
const MAX_FLOWS: usize = 1024;

struct Shared {
    /// IP con las que ha hablado el flujo: solo se aceptan respuestas suyas.
    peers: HashSet<Ipv4Addr>,
    last_used: Instant,
}

struct Flow {
    socket: Arc<UdpSocket>,
    shared: Arc<Mutex<Shared>>,
    egress: Egress,
    task: AbortHandle,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Tabla de flujos por origen local. Todos los destinos de un mismo puerto local
/// comparten socket, así que el puerto público no cambia de un destino a otro.
pub struct UdpNat {
    egress: SharedEgress,
    injector: Injector,
    flows: HashMap<(Ipv4Addr, u16), Flow>,
    last_sweep: Instant,
}

impl UdpNat {
    /// Tabla vacía.
    pub fn new(egress: SharedEgress, injector: Injector) -> Self {
        Self {
            egress,
            injector,
            flows: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    /// Envía un datagrama por la conexión normal.
    pub async fn send(&mut self, d: UdpDatagram) {
        let now = Instant::now();
        if now.duration_since(self.last_sweep) > IDLE / 8 || self.flows.len() >= MAX_FLOWS {
            self.last_sweep = now;
            self.flows
                .retain(|_, f| now.duration_since(lock(&f.shared).last_used) < IDLE);
        }
        let egress = self.egress.get();
        if self.flows.get(&d.src).is_some_and(|f| f.egress != egress) {
            self.flows.remove(&d.src); // cambió la red: ese socket ya no sirve
        }
        if !self.flows.contains_key(&d.src) {
            if self.flows.len() >= MAX_FLOWS {
                debug!("tope de flujos UDP de passthrough");
                return;
            }
            match self.open(d.src, egress) {
                Ok(f) => drop(self.flows.insert(d.src, f)),
                Err(e) => {
                    debug!("no se pudo abrir el socket de passthrough: {e}");
                    return;
                }
            }
        }
        let flow = &self.flows[&d.src];
        {
            let mut s = lock(&flow.shared);
            s.last_used = now;
            s.peers.insert(d.dst.0);
        }
        if let Err(e) = flow.socket.send_to(&d.payload, d.dst).await {
            debug!(dst = ?d.dst, "passthrough UDP: {e}");
        }
    }

    fn open(&self, local: (Ipv4Addr, u16), egress: Egress) -> std::io::Result<Flow> {
        let socket = Arc::new(egress.udp()?);
        let shared = Arc::new(Mutex::new(Shared {
            peers: HashSet::new(),
            last_used: Instant::now(),
        }));
        let task = tokio::spawn(receive(
            socket.clone(),
            shared.clone(),
            local,
            self.injector.clone(),
        ))
        .abort_handle();
        Ok(Flow {
            socket,
            shared,
            egress,
            task,
        })
    }
}

fn lock(m: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

async fn receive(
    socket: Arc<UdpSocket>,
    shared: Arc<Mutex<Shared>>,
    local: (Ipv4Addr, u16),
    injector: Injector,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, SocketAddr::V4(from))) => {
                {
                    let mut s = lock(&shared);
                    if !s.peers.contains(from.ip()) {
                        continue;
                    }
                    s.last_used = Instant::now();
                }
                // Un datagrama IPv4 real no puede pasar de 65507 bytes.
                injector.inject(build_ipv4_udp(
                    *from.ip(),
                    local.0,
                    from.port(),
                    local.1,
                    &buf[..n],
                    0,
                ));
            }
            Ok(_) => {}
            // Windows informa aquí de los ICMP de envíos anteriores: no es fatal.
            Err(e) => {
                debug!("passthrough UDP, recepción: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}
