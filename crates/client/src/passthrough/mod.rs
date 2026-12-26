//! Salida del tráfico capturado que no es del juego.
//!
//! Las rutas del túnel capturan todo lo que va a los prefijos del juego: HTTPS,
//! DNS, ping... Reenviar esos paquetes tal cual no sirve, porque llevan como origen
//! la IP del túnel y, además, Windows no deja enviar TCP por sockets en bruto. En
//! su lugar el cliente hace de NAT en espacio de usuario, con sockets normales
//! atados a la interfaz física ([`crate::egress`]):
//!
//! - UDP: un socket por puerto local ([`udp`]).
//! - TCP: se termina con smoltcp y se abre una conexión equivalente ([`tcp`]).
//! - ICMP: solo eco (ping) ([`icmp`]).
//!
//! Las aplicaciones siguen viendo el origen y destino que esperan. Otros
//! protocolos (GRE, ESP...) no se pueden sacar así y se descartan con un aviso.

pub mod icmp;
pub mod tcp;
pub mod udp;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;

use crate::egress::SharedEgress;
use crate::packet::{fragment, UdpDatagram};
use crate::tun::PacketWriter;

/// Entrega paquetes al sistema por la interfaz del túnel, fragmentando si hace falta.
#[derive(Clone)]
pub struct Injector {
    writer: Arc<Mutex<Box<dyn PacketWriter>>>,
    mtu: usize,
    next_id: Arc<AtomicU16>,
}

impl Injector {
    /// Sobre la mitad de escritura de una interfaz.
    pub fn new(writer: Box<dyn PacketWriter>, mtu: u16) -> Self {
        Self {
            writer: Arc::new(Mutex::new(writer)),
            mtu: usize::from(mtu),
            next_id: Arc::new(AtomicU16::new(1)),
        }
    }

    /// Inyecta un paquete IPv4 completo. Devuelve `false` si la interfaz lo rechaza.
    pub fn inject(&self, packet: Vec<u8>) -> bool {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut writer = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        fragment(packet, self.mtu, id).iter().all(|p| {
            writer
                .write_packet(p)
                .inspect_err(|e| tracing::debug!("no se pudo inyectar un paquete: {e}"))
                .is_ok()
        })
    }
}

/// Paquete que hay que sacar por la conexión normal.
#[derive(Debug)]
pub enum Outbound {
    /// Datagrama UDP.
    Udp(UdpDatagram),
    /// Paquete IPv4 con un segmento TCP.
    Tcp(Vec<u8>),
    /// Paquete IPv4 con un mensaje ICMP.
    Icmp(Vec<u8>),
}

/// Atiende la cola de paquetes hasta que se cierre.
pub async fn run(
    mut rx: mpsc::Receiver<Outbound>,
    egress: SharedEgress,
    injector: Injector,
    mtu: u16,
) {
    let mut udp = udp::UdpNat::new(egress.clone(), injector.clone());
    let mut icmp = icmp::IcmpNat::new(egress.clone(), injector.clone());
    let (tcp_tx, tcp_rx) = mpsc::channel(1024);
    let tcp = tcp::run(tcp_rx, egress, injector, mtu);
    let dispatch = async move {
        while let Some(out) = rx.recv().await {
            match out {
                Outbound::Udp(d) => udp.send(d).await,
                Outbound::Icmp(p) => icmp.send(&p),
                // Si la cola se llena se pierde el segmento y TCP lo retransmite.
                Outbound::Tcp(p) => drop(tcp_tx.try_send(p)),
            }
        }
    };
    tokio::join!(dispatch, tcp);
}
