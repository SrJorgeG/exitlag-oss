//! Prueba del binario `up` con interfaz TUN, rutas y tráfico reales.
//!
//! Se ejecuta en espacios de nombres de red propios, sin tocar la red del equipo y
//! sin root. Si el sistema no los permite, se salta con un aviso.
//!
//! ```text
//! [equipo] vcli 192.0.2.1 ── vsrv 192.0.2.2 (relay) [internet] 198.51.100.10 (juego y web)
//!          exitlag0 10.99.0.2
//! ```
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use exitlag_proto::Psk;
use exitlag_relay::allowlist::AllowList;
use exitlag_relay::{Relay, RelayConfig};

const INNER: &str = "EXITLAG_NETNS_INNER";
const SERVER: &str = "198.51.100.10";
const RELAY: &str = "192.0.2.2";
const CLIENT: &str = "192.0.2.1";
/// Origen que ve el servidor cuando el tráfico sale del relay: comparten equipo, así
/// que el sistema usa la propia IP del servidor.
const VIA_RELAY: &str = SERVER;
/// Incluye la red del relay y del propio equipo: deben excluirse solas.
const CONFIG: &str = "[games.x]\nudp_ports = [\"30000-31000\"]\n\
                      cidrs = [\"198.51.100.0/24\", \"192.0.2.0/24\"]\n";
const BLOB: usize = 20 << 20;

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").args(["-ec", cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn up_with_real_interface_and_routes() {
    let unshare = |args: &[&str]| {
        let mut c = Command::new("unshare");
        // Con espacio de PID propio, si la prueba muere no quedan procesos sueltos.
        c.args(["-Urnp", "--mount-proc", "--kill-child"]).args(args);
        c
    };
    let probe = "ip tuntap add dev t0 mode tun && ip link add vt0 type veth peer name vt1";
    let supported = unshare(&["sh", "-c", probe])
        .output()
        .is_ok_and(|o| o.status.success());
    if !supported {
        eprintln!("SALTADO: sin espacios de nombres de red o sin /dev/net/tun");
        return;
    }
    let me = std::env::current_exe().unwrap();
    let status = unshare(&[me.to_str().unwrap(), "--exact", "inner", "--nocapture"])
        .env(INNER, "1")
        .status()
        .unwrap();
    assert!(status.success());
}

/// Patrón que delata pérdidas, repeticiones y desorden.
fn blob() -> Vec<u8> {
    (0..BLOB as u32 / 4)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B1).to_be_bytes())
        .collect()
}

/// Lado "internet": relay, ecos UDP y servidor TCP, en otro espacio de red.
fn internet(ready: mpsc::Sender<i32>, go: mpsc::Receiver<()>, psk: Psk, cfg: String) {
    // SAFETY: solo cambia el espacio de red de este hilo.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    // SAFETY: sin parámetros.
    ready.send(unsafe { libc::gettid() }).unwrap();
    go.recv().unwrap();
    sh(&format!(
        "ip addr add {RELAY}/24 dev vsrv; ip link set vsrv up; ip link set lo up; \
         ip addr add {SERVER}/32 dev lo"
    ));
    for port in [30_100u16, 5000] {
        let s = UdpSocket::bind((SERVER, port)).unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0; 65_535];
            while let Ok((n, from)) = s.recv_from(&mut buf) {
                let mut reply = format!("{}|", from.ip()).into_bytes();
                reply.extend_from_slice(&buf[..n]);
                let _ = s.send_to(&reply, from);
            }
        });
    }
    let web = TcpListener::bind((SERVER, 443)).unwrap();
    std::thread::spawn(move || {
        for c in web.incoming() {
            std::thread::spawn(move || serve(c.unwrap()));
        }
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let allow = AllowList::from_games_file(cfg.as_ref(), false).unwrap();
    let listen: SocketAddr = format!("{RELAY}:51821").parse().unwrap();
    rt.block_on(async {
        let relay = Relay::bind(RelayConfig::new(listen, vec![psk], allow));
        let relay = Arc::new(relay.await.unwrap());
        ready.send(0).unwrap();
        relay.run().await.unwrap();
    });
}

/// `d`: envía el bloque. `u`: recibe hasta el cierre a medias, espera más que
/// cualquier temporizador corto y contesta con lo recibido.
fn serve(mut c: TcpStream) {
    let mut op = [0];
    c.read_exact(&mut op).unwrap();
    if op[0] == b'd' {
        c.write_all(&blob()).unwrap();
    } else {
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let ok = got == blob();
        write!(c, "{} {ok} {}", got.len(), c.peer_addr().unwrap().ip()).unwrap();
    }
}

fn ask(sock: &UdpSocket, port: u16, body: &[u8]) -> Option<(String, Vec<u8>)> {
    sock.send_to(body, (SERVER, port)).unwrap();
    let mut buf = vec![0; 65_535];
    let (n, from) = sock.recv_from(&mut buf).ok()?;
    assert_eq!(from, format!("{SERVER}:{port}").parse().unwrap());
    let cut = buf.iter().position(|b| *b == b'|').unwrap();
    let who = String::from_utf8(buf[..cut].to_vec()).unwrap();
    Some((who, buf[cut + 1..n].to_vec()))
}

fn udp() -> UdpSocket {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s
}

#[test]
fn inner() {
    if std::env::var_os(INNER).is_none() {
        return; // solo tiene sentido dentro del espacio de nombres
    }
    let dir = std::env::temp_dir().join(format!("exitlag-netns-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cfg, key) = (dir.join("games.toml"), dir.join("test.psk"));
    std::fs::write(&cfg, CONFIG).unwrap();
    std::fs::write(&key, "ab".repeat(32)).unwrap();

    sh("ip link set lo up; ip link add vcli type veth peer name vsrv");
    let (ready_tx, ready) = mpsc::channel();
    let (go_tx, go) = mpsc::channel();
    let (psk, path) = (Psk::from_bytes([0xab; 32]), cfg.display().to_string());
    std::thread::spawn(move || internet(ready_tx, go, psk, path));
    let tid = ready.recv().unwrap();
    sh(&format!(
        "ip link set vsrv netns {tid}; ip addr add {CLIENT}/24 dev vcli; ip link set vcli up; \
         ip route add default via {RELAY}"
    ));
    go_tx.send(()).unwrap();
    ready.recv().unwrap();
    let routes_before = sh("ip route");
    assert_eq!(
        ask(&udp(), 30_100, b"x").unwrap().0,
        CLIENT,
        "sin túnel, directo"
    );

    let start = |extra: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_exitlag-client"))
            .args([
                "up",
                "--game",
                "x",
                "--relay",
                "192.0.2.2:51821",
                "--psk-file",
            ])
            .arg(&key)
            .arg("--config")
            .arg(&cfg)
            .args(extra)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut log = String::new();
        while !log.contains("Túnel activo") {
            assert_ne!(out.read_line(&mut log).unwrap(), 0, "no arranca:\n{log}");
        }
        (child, out, log)
    };
    let (mut child, mut out, _) = start(&[]);
    let routes = sh("ip route");
    assert!(routes.contains("198.51.100.0/24 dev exitlag0"), "{routes}");
    assert!(sh(&format!("ip route get {RELAY}")).contains("dev vcli"));

    // Juego: el tráfico sale del relay.
    let game = udp();
    for i in 0..200u8 {
        let (who, body) = ask(&game, 30_100, &[i; 100]).expect("respuesta del juego");
        assert_eq!((who.as_str(), body), (VIA_RELAY, vec![i; 100]));
    }
    // Paquete del juego que el sistema fragmenta en el adaptador (MTU 1380).
    let (who, body) = ask(&game, 30_100, &[7; 1400]).expect("juego fragmentado");
    assert_eq!((who.as_str(), body.len()), (VIA_RELAY, 1400));

    // Resto de UDP: directo, también con fragmentos en los dos sentidos.
    let other = udp();
    for size in [0, 10, 1300, 8000, 40_000] {
        let body = vec![3; size];
        let (who, got) = ask(&other, 5000, &body).expect("UDP de passthrough");
        assert_eq!((who.as_str(), got == body), (CLIENT, true), "{size} bytes");
    }

    // Ping.
    sh(&format!(
        "ping -c 2 -i 0.2 -W 2 {SERVER} >&2 || python3 -c '{PING}' {SERVER}"
    ));

    // TCP: rechazo inmediato, descarga, subida con cierre a medias y concurrencia.
    let t = Instant::now();
    let e = TcpStream::connect((SERVER, 81)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(t.elapsed() < Duration::from_secs(2));
    let t = Instant::now();
    let jobs: Vec<_> = (0..4)
        .map(|i| {
            std::thread::spawn(move || {
                let mut c = TcpStream::connect((SERVER, 443)).unwrap();
                c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
                if i % 2 == 0 {
                    c.write_all(b"d").unwrap();
                    let mut got = Vec::new();
                    c.read_to_end(&mut got).unwrap();
                    assert!(got == blob(), "descarga corrupta: {} bytes", got.len());
                } else {
                    c.write_all(b"u").unwrap();
                    c.write_all(&blob()).unwrap();
                    c.shutdown(Shutdown::Write).unwrap();
                    let mut got = String::new();
                    c.read_to_string(&mut got).unwrap();
                    assert_eq!(got, format!("{BLOB} true {CLIENT}"));
                }
            })
        })
        .collect();
    // El juego no se queda sin turno durante las descargas.
    let mut worst = Duration::ZERO;
    let mut lost = 0;
    while jobs.iter().any(|j| !j.is_finished()) {
        let t = Instant::now();
        lost += usize::from(ask(&game, 30_100, b"tick").is_none());
        worst = worst.max(t.elapsed());
        std::thread::sleep(Duration::from_millis(5));
    }
    for j in jobs {
        j.join().unwrap();
    }
    let mbps = (4 * BLOB * 8) as f64 / t.elapsed().as_secs_f64() / 1e6;
    eprintln!("TCP: {mbps:.0} Mbit/s; juego a la vez: peor RTT {worst:?}, perdidos {lost}");
    assert_eq!(lost, 0);

    // Ctrl+C: sale bien, sin rutas ni interfaz, y la red queda como estaba.
    sh(&format!("kill -INT {}", child.id()));
    let mut log = String::new();
    out.read_to_string(&mut log).unwrap();
    assert!(child.wait().unwrap().success(), "{log}");
    assert!(
        log.contains("Rutas borradas.") && log.contains("198.51.100.10:30100"),
        "{log}"
    );
    assert_eq!(sh("ip route"), routes_before);
    assert!(!sh("ip link").contains("exitlag0"));
    assert_eq!(ask(&udp(), 30_100, b"x").unwrap().0, CLIENT);

    // Muerte a la fuerza: sin limpieza propia, el sistema la hace al caer la interfaz.
    let (mut child, _out, _) = start(&[]);
    child.kill().unwrap();
    child.wait().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(sh("ip route"), routes_before);
    // Y se puede volver a arrancar.
    let (mut child, mut out, _) = start(&[]);
    assert_eq!(ask(&udp(), 30_100, b"x").unwrap().0, VIA_RELAY);
    sh(&format!("kill -TERM {}", child.id()));
    out.read_to_string(&mut String::new()).unwrap();
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Eco ICMP mínimo para equipos sin `ping`.
const PING: &str = r#"
import os,socket,struct,sys
s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); s.settimeout(3)
def ck(b):
    t=sum(struct.unpack("!%dH"%(len(b)//2),b))
    while t>>16: t=(t&0xffff)+(t>>16)
    return ~t&0xffff
m=struct.pack("!BBHHH",8,0,0,4242,1)+b"exitlag!"
m=m[:2]+struct.pack("!H",ck(m))+m[4:]
s.sendto(m,(sys.argv[1],0))
while True:
    p,a=s.recvfrom(2000)
    if p[20]==0 and p[24:26]==m[4:6] and a[0]==sys.argv[1]: break
"#;
