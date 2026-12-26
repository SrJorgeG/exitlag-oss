//! Tests de integración del relay por loopback UDP.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use exitlag_proto::crypto::{open, seal};
use exitlag_proto::frame::{Flags, Header, PacketType, Probe, ProbeAck};
use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::ippkt::{build_ipv4_udp, parse_ipv4_udp};
use exitlag_relay::{Relay, RelayConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const SESSION: u32 = 0x1234_5678;

fn psk() -> Psk {
    Psk::from_bytes([7u8; 32])
}

async fn start_relay(allow: AllowList) -> (Arc<Relay>, SocketAddr) {
    start_relay_with(config(allow)).await
}

fn config(allow: AllowList) -> RelayConfig {
    RelayConfig::new("127.0.0.1:0".parse().unwrap(), vec![psk()], allow)
}

async fn start_relay_with(cfg: RelayConfig) -> (Arc<Relay>, SocketAddr) {
    let relay = Arc::new(Relay::bind(cfg).await.unwrap());
    let addr = relay.local_addr().unwrap();
    tokio::spawn(relay.clone().run());
    (relay, addr)
}

async fn client_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn recv(sock: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("tiempo agotado esperando respuesta")
        .unwrap();
    buf.truncate(n);
    buf
}

fn uplink(t: PacketType, seq: u32, ts: u64) -> Header {
    Header::new(t, Flags::uplink(), SESSION, seq, 0, ts)
}

#[tokio::test]
async fn probe_gets_encrypted_probe_ack() {
    let (_relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;
    let probe = Probe {
        probe_id: 42,
        seq_echo_max: 0,
    };
    let dg = seal(
        &psk(),
        &uplink(PacketType::Probe, 1, 987_654),
        &probe.encode(),
    )
    .unwrap();
    client.send_to(&dg, relay_addr).await.unwrap();

    let resp = recv(&client).await;
    let opened = open(&psk(), &resp).expect("PROBE_ACK autenticado");
    assert_eq!(opened.header.packet_type, PacketType::ProbeAck);
    assert!(opened.header.flags.down);
    assert_eq!(opened.header.session_id, SESSION);
    let ack = ProbeAck::decode(&opened.payload).unwrap();
    assert_eq!(ack.probe_id, 42);
    assert_eq!(
        ack.t1_echo, 987_654,
        "el eco refleja el timestamp_us de la sonda"
    );
    assert!(ack.t_send >= ack.t_recv);
}

#[tokio::test]
async fn wrong_key_or_tampered_probe_is_ignored() {
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;
    let probe = Probe {
        probe_id: 1,
        seq_echo_max: 0,
    }
    .encode();
    let other = Psk::from_bytes([8u8; 32]);
    let dg = seal(&other, &uplink(PacketType::Probe, 1, 1), &probe).unwrap();
    client.send_to(&dg, relay_addr).await.unwrap();

    let mut dg = seal(&psk(), &uplink(PacketType::Probe, 2, 1), &probe).unwrap();
    dg[25] ^= 0xff;
    client.send_to(&dg, relay_addr).await.unwrap();

    let mut buf = [0u8; 1500];
    let r = timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(r.is_err(), "no debe responder a paquetes no autenticados");
    let stats = relay.stats().await;
    assert_eq!(stats.rejected, 2);
    assert_eq!(relay.session_count().await, 0);
}

#[tokio::test]
async fn keepalive_is_accepted_without_reply() {
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;
    let dg = seal(&psk(), &uplink(PacketType::Keepalive, 1, 1), &[]).unwrap();
    client.send_to(&dg, relay_addr).await.unwrap();
    let mut buf = [0u8; 1500];
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert_eq!(relay.stats().await.keepalives, 1);
    assert_eq!(relay.session_count().await, 1);
}

/// Servidor de eco UDP que además devuelve el puerto de origen visto.
async fn echo_server() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let mut reply = from.port().to_be_bytes().to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = sock.send_to(&reply, from).await;
        }
    });
    addr
}

async fn send_data(
    client: &UdpSocket,
    relay: SocketAddr,
    seq: u32,
    server: SocketAddr,
    body: &[u8],
) {
    let dg = data_datagram(seq, 40000, server, body);
    client.send_to(&dg, relay).await.unwrap();
}

fn data_datagram(seq: u32, src_port: u16, server: SocketAddr, body: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(s) = server else { panic!() };
    let inner = build_ipv4_udp(
        Ipv4Addr::new(10, 77, 0, 2),
        *s.ip(),
        src_port,
        s.port(),
        body,
        seq as u16,
    );
    seal(&psk(), &uplink(PacketType::Data, seq, 0), &inner).unwrap()
}

fn probe_datagram(seq: u32) -> Vec<u8> {
    let probe = Probe {
        probe_id: seq,
        seq_echo_max: 0,
    };
    seal(&psk(), &uplink(PacketType::Probe, seq, 0), &probe.encode()).unwrap()
}

/// Recibe en el servidor simulado: contenido y dirección NAT de origen.
async fn server_recv(server: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = vec![0u8; 4096];
    let (n, from) = timeout(Duration::from_secs(2), server.recv_from(&mut buf))
        .await
        .expect("tiempo agotado esperando en el servidor")
        .unwrap();
    buf.truncate(n);
    (buf, from)
}

async fn assert_silent(sock: &UdpSocket) {
    let mut buf = [0u8; 4096];
    let r = timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await;
    assert!(r.is_err(), "no debía llegar nada a este socket");
}

#[tokio::test]
async fn replayed_data_does_not_divert_downlink() {
    // El destino no responde hasta que el atacante ya ha reenviado la captura.
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let (a, b) = (client_socket().await, client_socket().await);

    let dg = data_datagram(1, 40000, server_addr, b"hola");
    a.send_to(&dg, relay_addr).await.unwrap();
    let (_, nat) = server_recv(&server).await;
    b.send_to(&dg, relay_addr).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while relay.stats().await.received < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("el relay debe recibir la repetición");
    server.send_to(b"respuesta", nat).await.unwrap();

    let opened = open(&psk(), &recv(&a).await).unwrap();
    let inner = parse_ipv4_udp(&opened.payload).unwrap();
    assert_eq!(inner.payload, b"respuesta");
    assert_silent(&b).await;
    assert_eq!(relay.stats().await.duplicates, 1);

    // Cambio legítimo de IP o puerto: un paquete nuevo desde otro socket.
    let c = client_socket().await;
    send_data(&c, relay_addr, 2, server_addr, b"nuevo").await;
    assert_eq!(server_recv(&server).await, (b"nuevo".to_vec(), nat));
    server.send_to(b"sigue", nat).await.unwrap();
    let opened = open(&psk(), &recv(&c).await).unwrap();
    assert_eq!(parse_ipv4_udp(&opened.payload).unwrap().payload, b"sigue");
    assert_silent(&a).await;
}

#[tokio::test]
async fn replayed_probe_gets_no_second_ack() {
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let (a, b) = (client_socket().await, client_socket().await);
    let dg = probe_datagram(0);
    a.send_to(&dg, relay_addr).await.unwrap();
    recv(&a).await;
    b.send_to(&dg, relay_addr).await.unwrap();
    assert_silent(&b).await;
    assert_silent(&a).await;
    let stats = relay.stats().await;
    assert_eq!((stats.probes, stats.duplicates), (1, 1));
}

#[tokio::test]
async fn expired_session_is_not_recreated_by_replay() {
    let mut cfg = config(AllowList::LoopbackOnly);
    cfg.session_timeout = Duration::from_millis(50);
    cfg.cleanup_interval = Duration::from_millis(20);
    let (relay, relay_addr) = start_relay_with(cfg).await;
    let client = client_socket().await;
    let dg = probe_datagram(0);
    client.send_to(&dg, relay_addr).await.unwrap();
    recv(&client).await;
    timeout(Duration::from_secs(2), async {
        while relay.session_count().await > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("la sesión debe caducar");

    client.send_to(&dg, relay_addr).await.unwrap();
    assert_silent(&client).await;
    assert_eq!(relay.session_count().await, 0);
    let stats = relay.stats().await;
    assert_eq!((stats.probes, stats.rejected), (1, 1));
}

#[tokio::test]
async fn two_source_ports_to_same_destination_do_not_clash() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;
    // Se reciben los dos antes de responder: así se notaría un flujo pisado.
    let mut seen = Vec::new();
    for (seq, port) in [(1, 40001u16), (2, 40002)] {
        let dg = data_datagram(seq, port, server_addr, &port.to_be_bytes());
        client.send_to(&dg, relay_addr).await.unwrap();
        seen.push(server_recv(&server).await);
    }
    assert_ne!(seen[0].1, seen[1].1);
    for (body, nat) in &seen {
        server.send_to(body, nat).await.unwrap();
        let opened = open(&psk(), &recv(&client).await).unwrap();
        let inner = parse_ipv4_udp(&opened.payload).unwrap();
        assert_eq!(&inner.payload, body);
        assert_eq!(inner.dst_port.to_be_bytes().as_slice(), body);
    }
    assert_eq!(relay.nat_flow_count().await, 2);
}

#[tokio::test]
async fn limits_on_size_sessions_and_flows() {
    let server = echo_server().await;
    let mut cfg = config(AllowList::LoopbackOnly);
    cfg.max_sessions = 1;
    cfg.max_flows_per_session = 1;
    let (relay, relay_addr) = start_relay_with(cfg).await;
    let client = client_socket().await;

    // Datagrama auténtico, pero mayor de lo que cabe en un enlace de 1500.
    send_data(&client, relay_addr, 1, server, &[0u8; 1500]).await;
    assert_silent(&client).await;
    assert_eq!(relay.stats().await.rejected, 1);
    assert_eq!(relay.session_count().await, 0);

    // Segundo flujo de la misma sesión.
    send_data(&client, relay_addr, 2, server, b"ok").await;
    recv(&client).await;
    let dg = data_datagram(3, 40001, server, b"no");
    client.send_to(&dg, relay_addr).await.unwrap();
    assert_silent(&client).await;
    assert_eq!(relay.stats().await.denied, 1);
    assert_eq!(relay.nat_flow_count().await, 1);

    // Segunda sesión.
    let other = Header::new(PacketType::Keepalive, Flags::uplink(), SESSION + 1, 0, 0, 0);
    let dg = seal(&psk(), &other, &[]).unwrap();
    client.send_to(&dg, relay_addr).await.unwrap();
    assert_silent(&client).await;
    assert_eq!(relay.stats().await.rejected, 2);
    assert_eq!(relay.session_count().await, 1);
}

#[tokio::test]
async fn data_round_trip_through_relay_with_stable_nat_port() {
    let server = echo_server().await;
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;

    let mut seen_ports = Vec::new();
    for seq in 1..=3u32 {
        let body = format!("tick-{seq}");
        send_data(&client, relay_addr, seq, server, body.as_bytes()).await;
        let resp = recv(&client).await;
        let opened = open(&psk(), &resp).unwrap();
        assert_eq!(opened.header.packet_type, PacketType::Data);
        assert!(opened.header.flags.down);
        let inner = parse_ipv4_udp(&opened.payload).unwrap();
        assert_eq!(inner.src, Ipv4Addr::LOCALHOST);
        assert_eq!(inner.dst, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(inner.dst_port, 40000);
        let nat_port = u16::from_be_bytes([inner.payload[0], inner.payload[1]]);
        // En bajada el origen es el servidor de juego; el puerto NAT solo viaja
        // dentro del payload del eco, que indica que puerto de origen vio el servidor.
        let SocketAddr::V4(server_v4) = server else {
            panic!()
        };
        assert_eq!(inner.src_port, server_v4.port());
        assert_eq!(&inner.payload[2..], body.as_bytes());
        seen_ports.push(nat_port);
    }
    assert!(
        seen_ports.iter().all(|p| *p == seen_ports[0]),
        "el servidor debe ver siempre el mismo puerto de origen: {seen_ports:?}"
    );
    let stats = relay.stats().await;
    assert_eq!(stats.forwarded, 3);
    assert_eq!(stats.returned, 3);
}

#[tokio::test]
async fn duplicate_uplink_is_forwarded_once() {
    let server = echo_server().await;
    let (relay, relay_addr) = start_relay(AllowList::LoopbackOnly).await;
    let client = client_socket().await;
    send_data(&client, relay_addr, 10, server, b"dup").await;
    send_data(&client, relay_addr, 10, server, b"dup").await;
    let _ = recv(&client).await;
    let mut buf = [0u8; 1500];
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buf))
            .await
            .is_err()
    );
    let stats = relay.stats().await;
    assert_eq!(stats.forwarded, 1);
    assert_eq!(stats.duplicates, 1);
}

#[tokio::test]
async fn destination_outside_allowlist_is_dropped() {
    let server = echo_server().await;
    let dir = std::env::temp_dir().join(format!("exitlag-relay-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let games = dir.join("games.toml");
    std::fs::write(
        &games,
        "[games.cs2]\nudp_ports = [\"27015-27140\"]\ncidrs = [\"155.133.246.0/24\"]\n",
    )
    .unwrap();
    let allow = AllowList::from_games_file(&games, false).unwrap();
    let (relay, relay_addr) = start_relay(allow).await;
    let client = client_socket().await;
    send_data(&client, relay_addr, 1, server, b"no").await;
    let mut buf = [0u8; 1500];
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buf))
            .await
            .is_err()
    );
    assert_eq!(relay.stats().await.denied, 1);
    std::fs::remove_dir_all(&dir).ok();
}
