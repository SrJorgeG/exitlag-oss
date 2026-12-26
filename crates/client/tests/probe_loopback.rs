//! Tests de integración de las sondas del cliente por loopback.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use exitlag_client::probe::{run_probes, ProbeOptions};
use exitlag_proto::crypto::{open, seal};
use exitlag_proto::frame::{Flags, Header, PacketType, ProbeAck};
use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::{Relay, RelayConfig};
use tokio::net::UdpSocket;

fn psk() -> Psk {
    Psk::from_bytes([9u8; 32])
}

async fn start_relay() -> SocketAddr {
    let cfg = RelayConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![psk()],
        AllowList::LoopbackOnly,
    );
    let relay = Arc::new(Relay::bind(cfg).await.unwrap());
    let addr = relay.local_addr().unwrap();
    tokio::spawn(relay.run());
    addr
}

fn fast(relay: SocketAddr, psk: Psk, count: u32) -> ProbeOptions {
    let mut o = ProbeOptions::new(relay, psk);
    o.count = count;
    o.interval = Duration::from_millis(20);
    o.timeout = Duration::from_millis(300);
    o
}

#[tokio::test]
async fn probes_against_real_relay_on_loopback() {
    let relay = start_relay().await;
    let report = run_probes(&fast(relay, psk(), 10)).await.unwrap();
    assert_eq!(report.sent, 10);
    assert_eq!(report.received, 10);
    assert_eq!(report.loss_percent(), 0.0);
    assert_eq!(report.stats.samples(), 10);
    let min = report.stats.min_rtt_us().unwrap();
    let max = report.stats.max_rtt_us().unwrap();
    assert!(min <= max);
    assert!(
        max < 1_000_000,
        "RTT de loopback absurdamente alto: {max} us"
    );
}

#[tokio::test]
async fn wrong_psk_counts_as_total_loss() {
    let relay = start_relay().await;
    let report = run_probes(&fast(relay, Psk::from_bytes([1u8; 32]), 3))
        .await
        .unwrap();
    assert_eq!(report.sent, 3);
    assert_eq!(report.received, 0);
    assert_eq!(report.loss_percent(), 100.0);
    assert_eq!(report.stats.samples(), 0);
}

/// Relay simulado que responde a las sondas salvo a las de `drop` y duplica los ecos.
async fn simulated_relay(drop: Vec<u32>) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Ok(opened) = open(&psk(), &buf[..n]) else {
                continue;
            };
            if opened.header.packet_type != PacketType::Probe {
                continue;
            }
            let probe_id = u32::from_be_bytes(opened.payload[..4].try_into().unwrap());
            if drop.contains(&probe_id) {
                continue;
            }
            let ack = ProbeAck {
                probe_id,
                t1_echo: opened.header.timestamp_us,
                t_recv: 0,
                t_send: 0,
            };
            let h = Header::new(
                PacketType::ProbeAck,
                Flags::downlink(),
                opened.header.session_id,
                probe_id,
                opened.header.path_id,
                0,
            );
            let dg = seal(&psk(), &h, &ack.encode()).unwrap();
            let _ = sock.send_to(&dg, from).await;
            let _ = sock.send_to(&dg, from).await; // eco duplicado: no debe contar dos veces
        }
    });
    addr
}

#[tokio::test]
async fn simulated_relay_with_loss_and_duplicate_acks() {
    let relay = simulated_relay(vec![1, 4]).await;
    let report = run_probes(&fast(relay, psk(), 6)).await.unwrap();
    assert_eq!(report.sent, 6);
    assert_eq!(
        report.received, 4,
        "los ecos duplicados no cuentan dos veces"
    );
    assert!((report.loss_percent() - 100.0 / 3.0).abs() < 1e-9);
    assert_eq!(report.stats.samples(), 4);
}

#[tokio::test]
async fn unreachable_relay_finishes_within_timeout() {
    // Puerto cerrado en loopback: nadie responde.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    drop(sock);
    let started = std::time::Instant::now();
    let report = run_probes(&fast(addr, psk(), 3)).await.unwrap();
    assert_eq!(report.received, 0);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn extreme_durations_are_an_error_not_a_panic() {
    let relay: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let mut o = fast(relay, psk(), u32::MAX);
    o.interval = Duration::MAX;
    assert!(run_probes(&o).await.is_err());
    let mut o = fast(relay, psk(), 1);
    o.timeout = Duration::MAX;
    assert!(run_probes(&o).await.is_err());
}
