//! `exitlag-client bench --json` con el binario real contra un relay local.

use std::net::SocketAddr;
use std::sync::Arc;

use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::{Relay, RelayConfig};
use serde_json::Value;
use tokio::net::UdpSocket;

const PSK_HEX: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

async fn start_relay() -> SocketAddr {
    let cfg = RelayConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![Psk::from_hex(PSK_HEX).unwrap()],
        AllowList::LoopbackOnly,
    );
    let relay = Arc::new(Relay::bind(cfg).await.unwrap());
    let addr = relay.local_addr().unwrap();
    tokio::spawn(relay.run());
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn bench_writes_the_json_file() {
    let relay = start_relay().await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });
    // Recibe y no contesta: todo son pérdidas.
    let mute = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mute_addr = mute.local_addr().unwrap();

    let dir = std::env::temp_dir().join(format!("exitlag-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("medida.json");
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_exitlag-client"));
    cmd.env_remove("EXITLAG_PSK_FILE")
        .env("EXITLAG_PSK_HEX", PSK_HEX)
        .args(["bench", "--count", "8", "--interval-ms", "20"])
        .args(["--timeout-ms", "400", "--relay", &relay.to_string()])
        .args(["--target", &echo_addr.to_string()])
        .args(["--target", &mute_addr.to_string()])
        .arg("--json")
        .arg(&path);
    let out = cmd.output().await.unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("diferencia"), "la tabla sigue: {stdout}");
    assert!(!stdout.contains("JSON") && stderr.contains("medida.json"));

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(!text.contains(PSK_HEX), "la PSK no puede aparecer");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["relay"], relay.to_string());
    assert_eq!(v["parameters"]["count"], 8);
    assert_eq!(v["probe"]["stats"]["received"], 8);
    assert_eq!(v["targets"].as_array().unwrap().len(), 2);

    let check = |path: &Value, answered: bool| {
        let samples = path["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 8);
        assert_eq!(path["stats"]["sent"], 8);
        assert_eq!(path["stats"]["lost"], if answered { 0 } else { 8 });
        let mut last = -1.0;
        for (i, s) in samples.iter().enumerate() {
            assert_eq!(s["seq"], i);
            let offset = s["sent_offset_ms"].as_f64().unwrap();
            assert!(offset > last, "por orden de envío");
            last = offset;
            assert_eq!(s["rtt_ms"].is_f64(), answered, "{s}");
            assert_eq!(s["rtt_ms"].is_null(), !answered, "{s}");
        }
    };
    check(&v["probe"], true);
    for (target, addr, answered) in [
        (&v["targets"][0], echo_addr, true),
        (&v["targets"][1], mute_addr, false),
    ] {
        assert_eq!(target["target"], addr.to_string());
        assert_eq!(target["protocol"], "echo");
        assert_eq!(target["probe"], v["probe"]["stats"]);
        check(&target["direct"], answered);
        check(&target["relay"], answered);
        assert_eq!(target["delta"]["avg_ms"].is_f64(), answered);
    }
}
