//! Proxy TCP transparente.
//!
//! Windows no permite enviar TCP por sockets en bruto, así que cada conexión
//! capturada se termina aquí con la pila en espacio de usuario smoltcp y se une a
//! una conexión real abierta por la interfaz física.
//!
//! Primero se conecta con el servidor y solo entonces se acepta el SYN local: si el
//! servidor rechaza la conexión, la aplicación recibe un RST como lo recibiría sin
//! túnel. Los cierres a medias se respetan en los dos sentidos.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};
use tokio::task::AbortHandle;
use tracing::debug;

use super::Injector;
use crate::egress::SharedEgress;
use crate::packet::Ipv4;

/// IP propia de la pila; nunca aparece en los paquetes.
const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
const BUFFER: usize = 65_535;
const CHUNK: usize = 16 * 1024;
/// Trozos en vuelo por sentido: limita la memoria y propaga la contrapresión.
const QUEUE: usize = 8;
const MAX_CONNECTIONS: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Origen local y destino de una conexión.
type Key = (SocketAddrV4, SocketAddrV4);

#[derive(Default)]
struct Queues {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for Queues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.rx.pop_front()?), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        // Los paquetes vienen del sistema local, que puede dejar los checksums para
        // la tarjeta: se calculan al enviar, pero no se exigen al recibir.
        c.checksum.ipv4 = Checksum::Tx;
        c.checksum.tcp = Checksum::Tx;
        c
    }
}

struct Connection {
    handle: SocketHandle,
    /// Datos hacia el servidor; `None` cuando la aplicación ya cerró su lado.
    to_server: Option<mpsc::Sender<Vec<u8>>>,
    from_server: mpsc::Receiver<io::Result<Vec<u8>>>,
    /// Trozo recibido del servidor a medio escribir en el socket local.
    partial: Vec<u8>,
    task: AbortHandle,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Connection {
    /// Mueve datos entre el socket local y la conexión real. Devuelve `false`
    /// cuando la conexión ha terminado.
    fn service(&mut self, s: &mut Socket) -> bool {
        if matches!(s.state(), State::Closed | State::TimeWait) {
            return false;
        }
        while let Some(tx) = &self.to_server {
            if s.can_recv() {
                let Ok(slot) = tx.try_reserve() else {
                    if tx.is_closed() {
                        self.to_server = None;
                    }
                    break;
                };
                let data = s.recv(|b| {
                    let n = b.len().min(CHUNK);
                    (n, b[..n].to_vec())
                });
                match data {
                    Ok(d) => slot.send(d),
                    Err(_) => break,
                }
            } else {
                // Sin datos pendientes y con FIN recibido: cierre a medias.
                if !s.may_recv() && s.state() != State::SynReceived {
                    self.to_server = None;
                }
                break;
            }
        }
        loop {
            if self.partial.is_empty() {
                match self.from_server.try_recv() {
                    Ok(Ok(d)) if d.is_empty() => {
                        s.close();
                        break;
                    }
                    Ok(Ok(d)) => self.partial = d,
                    Ok(Err(e)) => {
                        debug!("conexión de passthrough cortada: {e}");
                        s.abort();
                        break;
                    }
                    Err(_) => break,
                }
            }
            match s.send_slice(&self.partial) {
                Ok(0) => break,
                Ok(n) => drop(self.partial.drain(..n)),
                Err(_) => {
                    // Todavía en SYN-RECEIVED (se reintenta) o ya cerrado.
                    break;
                }
            }
        }
        true
    }
}

/// Une la conexión real con las colas del bucle principal.
async fn pump(
    stream: TcpStream,
    mut to_server: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<io::Result<Vec<u8>>>,
    wake: Arc<Notify>,
) {
    let (mut r, mut w) = stream.into_split();
    let up = async {
        while let Some(d) = to_server.recv().await {
            wake.notify_one();
            w.write_all(&d).await?;
        }
        w.shutdown().await
    };
    let down = async {
        loop {
            let mut buf = vec![0; CHUNK];
            let n = r.read(&mut buf).await?;
            buf.truncate(n);
            if to_client.send(Ok(buf)).await.is_err() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            wake.notify_one();
            if n == 0 {
                return Ok(());
            }
        }
    };
    if let Err(e) = tokio::try_join!(up, down) {
        let _ = to_client.send(Err(e)).await;
        wake.notify_one();
    }
}

fn parse(pkt: &[u8]) -> Option<(Key, bool)> {
    let ip = Ipv4::parse(pkt)?;
    let t = pkt.get(ip.header_len..ip.total_len)?;
    if t.len() < 20 {
        return None;
    }
    let port = |i: usize| u16::from_be_bytes([t[i], t[i + 1]]);
    let new_connection = t[13] & 0x17 == 0x02; // SYN sin ACK, RST ni FIN
    let key = (
        SocketAddrV4::new(ip.src, port(0)),
        SocketAddrV4::new(ip.dst, port(2)),
    );
    Some((key, new_connection))
}

struct Proxy {
    device: Queues,
    iface: Interface,
    sockets: SocketSet<'static>,
    connections: HashMap<Key, Connection>,
    /// SYN a la espera de que conteste el servidor.
    connecting: HashMap<Key, Vec<u8>>,
    wake: Arc<Notify>,
    start: std::time::Instant,
}

impl Proxy {
    fn new(mtu: u16) -> Self {
        let mut device = Queues {
            mtu: usize::from(mtu),
            ..Queues::default()
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, SmolInstant::ZERO);
        // AnyIP: acepta paquetes para cualquier destino que se enrute a sí misma.
        iface.set_any_ip(true);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(STACK_IP), 24));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(STACK_IP);
        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            connections: HashMap::new(),
            connecting: HashMap::new(),
            wake: Arc::new(Notify::new()),
            start: std::time::Instant::now(),
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    /// Acepta localmente una conexión que el servidor ya ha aceptado.
    fn accept(&mut self, key: Key, syn: Vec<u8>, stream: TcpStream) {
        let mut s = Socket::new(
            SocketBuffer::new(vec![0; BUFFER]),
            SocketBuffer::new(vec![0; BUFFER]),
        );
        s.set_nagle_enabled(false);
        s.set_ack_delay(None);
        // Si la aplicación desaparece sin cerrar, el sistema responde con RST.
        s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(60)));
        let endpoint = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(*key.1.ip())),
            port: key.1.port(),
        };
        if s.listen(endpoint).is_err() {
            return;
        }
        let handle = self.sockets.add(s);
        // Procesar lo pendiente y después el SYN, con este como único socket a la
        // escucha: así no puede quedárselo otra conexión.
        self.device.rx.push_back(syn);
        self.poll();
        if self.sockets.get::<Socket>(handle).is_listening() {
            self.sockets.remove(handle);
            return;
        }
        let (up_tx, up_rx) = mpsc::channel(QUEUE);
        let (down_tx, down_rx) = mpsc::channel(QUEUE);
        let task = tokio::spawn(pump(stream, up_rx, down_tx, self.wake.clone())).abort_handle();
        self.connections.insert(
            key,
            Connection {
                handle,
                to_server: Some(up_tx),
                from_server: down_rx,
                partial: Vec::new(),
                task,
            },
        );
    }

    /// Avanza la pila y todas las conexiones, y entrega los paquetes resultantes.
    fn advance(&mut self, injector: &Injector) {
        self.poll();
        let sockets = &mut self.sockets;
        self.connections.retain(|_, c| {
            let alive = c.service(sockets.get_mut::<Socket>(c.handle));
            if !alive {
                sockets.remove(c.handle);
            }
            alive
        });
        self.poll();
        for p in self.device.tx.drain(..) {
            injector.inject(p);
        }
    }
}

/// Atiende los segmentos TCP capturados hasta que se cierre la cola.
pub async fn run(
    mut rx: mpsc::Receiver<Vec<u8>>,
    egress: SharedEgress,
    injector: Injector,
    mtu: u16,
) {
    let mut p = Proxy::new(mtu);
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(Key, io::Result<TcpStream>)>();
    loop {
        let now = p.now();
        let delay = p.iface.poll_delay(now, &p.sockets);
        let timer = async {
            match delay {
                Some(d) => tokio::time::sleep(d.into()).await,
                None => std::future::pending().await,
            }
        };
        let wake = p.wake.clone();
        tokio::select! {
            pkt = rx.recv() => {
                let Some(first) = pkt else { return };
                let mut next = Some(first);
                // Lote acotado, para no dejar sin turno al resto.
                for i in 0..64 {
                    let Some(pkt) = next.take() else { break };
                    if let Some((key, new)) = parse(&pkt) {
                        if !new || p.connections.contains_key(&key) {
                            p.device.rx.push_back(pkt);
                        } else if !p.connecting.contains_key(&key)
                            && p.connecting.len() + p.connections.len() < MAX_CONNECTIONS
                        {
                            p.connecting.insert(key, pkt);
                            let (egress, done) = (egress.get(), done_tx.clone());
                            tokio::spawn(async move {
                                let r = tokio::time::timeout(CONNECT_TIMEOUT, egress.tcp_connect(key.1))
                                    .await
                                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                                let _ = done.send((key, r));
                            });
                        }
                    }
                    if i < 63 {
                        next = rx.try_recv().ok();
                    }
                }
            }
            Some((key, result)) = done_rx.recv() => {
                if let Some(syn) = p.connecting.remove(&key) {
                    match result {
                        Ok(stream) => p.accept(key, syn, stream),
                        Err(e) => {
                            debug!(dst = %key.1, "passthrough TCP: {e}");
                            // Nadie escucha: smoltcp responde con RST.
                            p.device.rx.push_back(syn);
                        }
                    }
                }
            }
            _ = wake.notified() => {}
            _ = timer => {}
        }
        p.advance(&injector);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build_ipv4;
    use crate::tun::{MemoryDevice, TunnelDevice, TUNNEL_IP};

    /// Segmentos TCP deformados: la pila no puede hacer panic ni crear conexiones.
    #[test]
    fn malformed_segments_never_panic() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(2);
        let (device, _host) = MemoryDevice::new(1380);
        let injector = Injector::new(Box::new(device).split().writer, 1380);
        let mut p = Proxy::new(1380);
        let dst = Ipv4Addr::new(20, 101, 1, 2);
        for _ in 0..20_000 {
            let mut segment: Vec<u8> = (0..rng.gen_range(0..64)).map(|_| rng.gen()).collect();
            if segment.len() > 12 && rng.gen() {
                segment[12] = 0x50; // cabecera de 20 bytes, para llegar más lejos
            }
            let mut pkt = build_ipv4(TUNNEL_IP, dst, 6, &segment);
            if rng.gen_ratio(1, 4) {
                let at = rng.gen_range(0..pkt.len());
                pkt[at] = rng.gen();
            }
            if parse(&pkt).is_some() {
                p.device.rx.push_back(pkt);
                p.advance(&injector);
            }
        }
        assert!(p.connections.is_empty() && p.device.rx.is_empty());
    }
}
