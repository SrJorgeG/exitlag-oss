//! Ping hacia los prefijos del túnel. Solo eco: `tracert` no funciona hacia ellos.

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use socket2::Socket;
use tracing::debug;

use super::Injector;
use crate::egress::{Egress, SharedEgress};
use crate::packet::{build_ipv4, Ipv4, PROTO_ICMP};

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const PENDING_TTL: Duration = Duration::from_secs(10);
const MAX_PENDING: usize = 256;

/// Destino, identificador y secuencia de un ping en curso.
type EchoKey = (Ipv4Addr, [u8; 4]);

struct Shared {
    socket: Socket,
    pending: Mutex<HashMap<EchoKey, (Ipv4Addr, Instant)>>,
}

/// NAT de ping.
pub struct IcmpNat {
    egress: SharedEgress,
    injector: Injector,
    open: Option<(Egress, Arc<Shared>)>,
}

impl IcmpNat {
    /// Todavía sin socket: se abre con el primer ping.
    pub fn new(egress: SharedEgress, injector: Injector) -> Self {
        Self {
            egress,
            injector,
            open: None,
        }
    }

    /// Reenvía un paquete ICMP si es una petición de eco.
    pub fn send(&mut self, pkt: &[u8]) {
        let Some(ip) = Ipv4::parse(pkt) else { return };
        let msg = &pkt[ip.header_len..ip.total_len];
        if msg.len() < 8 || msg[0] != ECHO_REQUEST {
            debug!("ICMP de tipo {:?} descartado", msg.first());
            return;
        }
        let egress = self.egress.get();
        if self.open.as_ref().is_none_or(|(e, _)| *e != egress) {
            match self.start(&egress) {
                Ok(s) => self.open = Some((egress, s)),
                Err(e) => return debug!("no se pudo abrir el socket ICMP: {e}"),
            }
        }
        let Some((_, shared)) = &self.open else {
            return;
        };
        {
            let now = Instant::now();
            let mut pending = shared.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.retain(|_, (_, at)| now.duration_since(*at) < PENDING_TTL);
            if pending.len() >= MAX_PENDING {
                return;
            }
            pending.insert((ip.dst, [msg[4], msg[5], msg[6], msg[7]]), (ip.src, now));
        }
        let to = SocketAddrV4::new(ip.dst, 0).into();
        if let Err(e) = shared.socket.send_to(msg, &to) {
            debug!("passthrough ICMP: {e}");
        }
    }

    fn start(&self, egress: &Egress) -> io::Result<Arc<Shared>> {
        let socket = egress.raw_icmp()?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let shared = Arc::new(Shared {
            socket,
            pending: Mutex::default(),
        });
        let (weak, injector) = (Arc::downgrade(&shared), self.injector.clone());
        std::thread::Builder::new()
            .name("exitlag-icmp".into())
            .spawn(move || receive(weak, injector))?;
        Ok(shared)
    }
}

/// Termina solo cuando se suelta el [`IcmpNat`].
fn receive(shared: Weak<Shared>, injector: Injector) {
    let mut buf = vec![MaybeUninit::new(0u8); 65_535];
    while let Some(s) = shared.upgrade() {
        let n = match s.socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                let idle = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
                if !idle.contains(&e.kind()) {
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
        };
        // SAFETY: todo el buffer se inicializó a cero y `recv` solo escribe en él.
        let pkt: Vec<u8> = buf[..n]
            .iter()
            .map(|b| unsafe { b.assume_init() })
            .collect();
        // El socket en bruto entrega el paquete con su cabecera IP.
        let Some(ip) = Ipv4::parse(&pkt) else {
            continue;
        };
        let msg = &pkt[ip.header_len..ip.total_len];
        if msg.len() < 8 || msg[0] != ECHO_REPLY {
            continue;
        }
        let key = (ip.src, [msg[4], msg[5], msg[6], msg[7]]);
        let client = s
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        if let Some((client, _)) = client {
            injector.inject(build_ipv4(ip.src, client, PROTO_ICMP, msg));
        }
    }
}
