//! Extremo a extremo por loopback: interfaz simulada, cliente real y relay real.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use exitlag_client::bench::{run_bench, BenchOptions};
use exitlag_client::cidr::Cidr;
use exitlag_client::config::{GameRules, PortRange};
use exitlag_client::egress::{Egress, SharedEgress};
use exitlag_client::engine::{self, EngineConfig, Stats};
use exitlag_client::session::Timing;
use exitlag_client::tun::{MemoryDevice, MemoryHost, TunnelDevice, TUNNEL_IP};
use exitlag_proto::ippkt::{
    build_ipv4_udp, ipv4_header_checksum_ok, parse_ipv4_udp, transport_checksum, InnerUdp,
    PROTO_UDP,
};
use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::{Relay, RelayConfig};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

fn psk() -> Psk {
    Psk::from_bytes([9; 32])
}

fn v4(a: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(a) = a else { panic!() };
    a
}

async fn start_relay(listen: &str) -> (Arc<Relay>, SocketAddrV4, JoinHandle<()>) {
    let cfg = RelayConfig::new(
        listen.parse().unwrap(),
        vec![psk()],
        AllowList::LoopbackOnly,
    );
    let relay = Arc::new(Relay::bind(cfg).await.unwrap());
    let addr = v4(relay.local_addr().unwrap());
    let run = relay.clone();
    let task = tokio::spawn(async move { drop(run.run().await) });
    (relay, addr, task)
}

/// Eco que antepone el puerto de origen que ve el servidor.
async fn echo_server() -> SocketAddrV4 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = v4(sock.local_addr().unwrap());
    tokio::spawn(async move {
        let mut buf = vec![0; 65_535];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let reply = [&from.port().to_be_bytes(), &buf[..n]].concat();
            let _ = sock.send_to(&reply, from).await;
        }
    });
    addr
}

struct Client {
    host: MemoryHost,
    stats: Arc<Stats>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<()>>,
}

fn start_client(relay: SocketAddrV4, game_port: u16, timing: Timing) -> Client {
    let (device, host) = MemoryDevice::new(1380);
    let stats = Arc::new(Stats::default());
    let (stop, stopped) = oneshot::channel::<()>();
    let cfg = EngineConfig {
        relay,
        psk: psk(),
        rules: GameRules {
            cidrs: vec![Cidr::parse("127.0.0.0/8").unwrap()],
            ports: vec![PortRange {
                start: game_port,
                end: game_port,
            }],
        },
        mtu: 1380,
        timing,
    };
    let task = tokio::spawn(engine::run(
        Box::new(device).split(),
        cfg,
        SharedEgress::new(Egress::unbound()),
        stats.clone(),
        async move { drop(stopped.await) },
    ));
    Client {
        host,
        stats,
        stop,
        task,
    }
}

impl Client {
    fn send(&self, dst: SocketAddrV4, src_port: u16, body: &[u8]) {
        let p = build_ipv4_udp(TUNNEL_IP, *dst.ip(), src_port, dst.port(), body, 1);
        self.host.send(p);
    }

    /// Siguiente paquete inyectado, con todos sus checksums comprobados.
    async fn injected(&self) -> Option<InnerUdp> {
        for _ in 0..300 {
            if let Ok(p) = self.host.injected.try_recv() {
                assert!(ipv4_header_checksum_ok(&p), "checksum IPv4");
                let u = parse_ipv4_udp(&p).expect("IPv4/UDP válido");
                assert_eq!(
                    transport_checksum(u.src, u.dst, PROTO_UDP, &p[20..]),
                    0,
                    "checksum UDP"
                );
                return Some(u);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn game_packet_round_trip_through_the_real_relay() {
    let (relay, relay_addr, _) = start_relay("127.0.0.1:0").await;
    let server = echo_server().await;
    let c = start_client(relay_addr, server.port(), Timing::default());

    let mut nat_ports = Vec::new();
    for (src_port, body) in [
        (50_001u16, &b"tick-1"[..]),
        (50_001, b"tick-2"),
        (50_002, b"otro socket"),
        (50_001, b""),
        (50_001, &[0xab; 1350]),
    ] {
        c.send(server, src_port, body);
        let u = c.injected().await.expect("respuesta inyectada");
        assert_eq!((u.src, u.src_port), (*server.ip(), server.port()));
        assert_eq!((u.dst, u.dst_port), (TUNNEL_IP, src_port));
        assert_eq!(&u.payload[2..], body);
        nat_ports.push(u16::from_be_bytes([u.payload[0], u.payload[1]]));
    }
    assert_eq!(nat_ports[0], nat_ports[1], "el puerto NAT es estable");
    assert_ne!(nat_ports[0], nat_ports[2], "un flujo por puerto local");

    let r = relay.stats().await;
    assert_eq!(
        (r.forwarded, r.returned, r.denied, r.rejected),
        (5, 5, 0, 0)
    );
    assert_eq!(c.stats.tx_packets.load(Relaxed), 5);
    assert_eq!(c.stats.rx_packets.load(Relaxed), 5);
    assert_eq!(c.stats.passthrough.load(Relaxed), 0);
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn other_udp_bypasses_the_relay_and_still_gets_its_reply() {
    let (relay, relay_addr, _) = start_relay("127.0.0.1:0").await;
    let server = echo_server().await;
    let c = start_client(relay_addr, 1, Timing::default());
    c.send(server, 50_010, b"dns?");
    let u = c
        .injected()
        .await
        .expect("respuesta por la conexión normal");
    assert_eq!((u.src, u.src_port), (*server.ip(), server.port()));
    assert_eq!((u.dst, u.dst_port), (TUNNEL_IP, 50_010));
    assert_eq!(&u.payload[2..], b"dns?");
    assert_eq!(relay.stats().await.forwarded, 0);
    assert_eq!(c.stats.passthrough.load(Relaxed), 1);
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovers_with_a_new_session_after_a_relay_restart() {
    let timing = Timing {
        probe_interval: Duration::from_millis(50),
        probe_timeout: Duration::from_millis(400),
        silence: Duration::from_millis(500),
        ..Timing::default()
    };
    let (_relay, addr, task) = start_relay("127.0.0.1:0").await;
    let server = echo_server().await;
    let c = start_client(addr, server.port(), timing);
    for i in 0..50u8 {
        c.send(server, 50_020, &[i]);
        assert!(c.injected().await.is_some());
    }
    // El relay muere y otro ocupa su puerto, sin memoria de la sesión.
    task.abort();
    let _ = task.await;
    drop(_relay);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (relay2, _, _) = start_relay(&addr.to_string()).await;
    let mut renewed = false;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        renewed = c.stats.renewals.load(Relaxed) > 0;
        if renewed {
            break;
        }
    }
    assert!(renewed, "debe detectar el reinicio");
    while c.host.injected.try_recv().is_ok() {}
    c.send(server, 50_020, b"sigo");
    let u = c.injected().await.expect("vuelve a haber tráfico");
    assert_eq!(&u.payload[2..], b"sigo");
    assert!(relay2.stats().await.forwarded >= 1);
    c.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn interface_failure_is_reported_as_an_error() {
    let (_relay, addr, _) = start_relay("127.0.0.1:0").await;
    let halves = Box::new(MemoryDevice::new(1380).0).split();
    halves.closer.close(); // se cierra sin que nadie haya pedido parar
    let r = engine::run(
        halves,
        EngineConfig {
            relay: addr,
            psk: psk(),
            rules: GameRules::default(),
            mtu: 1380,
            timing: Timing::default(),
        },
        SharedEgress::new(Egress::unbound()),
        Arc::default(),
        std::future::pending(),
    );
    let r = tokio::time::timeout(Duration::from_secs(5), r)
        .await
        .unwrap();
    assert!(r.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn bench_compares_both_paths() {
    let (relay, addr, _) = start_relay("127.0.0.1:0").await;
    let server = echo_server().await;
    let mut opts = BenchOptions {
        relay: addr,
        psk: psk(),
        targets: vec![server],
        count: 10,
        interval: Duration::from_millis(20),
        timeout: Duration::from_millis(500),
    };
    let r = run_bench(&opts, &Egress::unbound()).await.unwrap();
    let (direct, via) = (&r.results[0].direct.summary, &r.results[0].relay.summary);
    assert_eq!((direct.sent, direct.received), (10, 10));
    assert_eq!((via.sent, via.received), (10, 10));
    assert_eq!(r.probe.received, 10);
    assert!(via.min > 0.0 && via.min <= via.avg && via.avg <= 500.0);
    assert!(
        relay.stats().await.forwarded >= 11,
        "con la ronda de calentamiento"
    );
    let text = r.to_string();
    assert!(
        text.contains("directo") && text.contains("diferencia"),
        "{text}"
    );

    // Destino que el relay no permite: directo sí, relay no, y se explica.
    let own_ip = Egress::detect(Ipv4Addr::new(192, 0, 2, 1)).map(|e| e.ip);
    if let Ok(ip) = own_ip {
        let sock = UdpSocket::bind((ip, 0)).await.unwrap();
        opts.targets = vec![v4(sock.local_addr().unwrap())];
        tokio::spawn(async move {
            let mut b = [0; 200];
            while let Ok((n, from)) = sock.recv_from(&mut b).await {
                let _ = sock.send_to(&b[..n], from).await;
            }
        });
        let r = run_bench(&opts, &Egress::unbound()).await.unwrap();
        assert_eq!(r.results[0].direct.summary.received, 10);
        assert_eq!(r.results[0].relay.summary.received, 0);
        assert!(r.to_string().contains("no lo permite"));
    }
}
