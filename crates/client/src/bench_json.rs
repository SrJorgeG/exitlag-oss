//! Exportación de `bench` a JSON. El formato está descrito en
//! `docs/03-formato-json-bench.md`: si cambia de forma incompatible hay que subir
//! [`SCHEMA_VERSION`].
//!
//! Se genera solo a partir de [`BenchReport`], que no contiene la PSK.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::Serialize;
use tokio::time::Instant;

use crate::bench::{target_name, BenchReport, PathResult, Summary};
use crate::probe::Sample;

/// Versión del formato.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
struct Document {
    schema_version: u32,
    tool: &'static str,
    tool_version: &'static str,
    timestamp: String,
    relay: String,
    parameters: Parameters,
    probe: Probe,
    targets: Vec<Target>,
}

#[derive(Serialize)]
struct Parameters {
    count: u16,
    interval_ms: u64,
    timeout_ms: u64,
}

#[derive(Serialize)]
struct Probe {
    stats: Stats,
    /// El jitter que muestra la tabla para PROBE usa otra fórmula.
    jitter_rfc3550_ms: Option<f64>,
    samples: Vec<SampleRow>,
}

#[derive(Serialize)]
struct Target {
    target: String,
    name: Option<&'static str>,
    protocol: &'static str,
    probe: Stats,
    direct: PathRow,
    relay: PathRow,
    delta: Delta,
}

#[derive(Serialize)]
struct PathRow {
    stats: Stats,
    samples: Vec<SampleRow>,
}

#[derive(Serialize, Clone)]
struct Stats {
    sent: usize,
    received: usize,
    lost: usize,
    loss_pct: f64,
    min_ms: Option<f64>,
    avg_ms: Option<f64>,
    median_ms: Option<f64>,
    p95_ms: Option<f64>,
    max_ms: Option<f64>,
    jitter_ms: Option<f64>,
}

#[derive(Serialize)]
struct Delta {
    avg_ms: Option<f64>,
    p95_ms: Option<f64>,
    jitter_ms: Option<f64>,
}

#[derive(Serialize)]
struct SampleRow {
    seq: usize,
    sent_offset_ms: Option<f64>,
    rtt_ms: Option<f64>,
}

/// Tres decimales: resolución de microsegundos.
fn round(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

impl Stats {
    fn new(s: &Summary) -> Self {
        // Sin muestras no hay valor: un 0 parecería una latencia perfecta.
        let given = |min: usize, v: f64| (s.received >= min).then(|| round(v));
        Self {
            sent: s.sent,
            received: s.received,
            lost: s.sent - s.received,
            loss_pct: round(s.loss()),
            min_ms: given(1, s.min),
            avg_ms: given(1, s.avg),
            median_ms: given(1, s.median),
            p95_ms: given(1, s.p95),
            max_ms: given(1, s.max),
            jitter_ms: given(2, s.jitter),
        }
    }
}

impl Delta {
    fn new(direct: &Summary, relay: &Summary) -> Self {
        let received = direct.received.min(relay.received);
        let diff = |min: usize, r: f64, d: f64| (received >= min).then(|| round(r - d));
        Self {
            avg_ms: diff(1, relay.avg, direct.avg),
            p95_ms: diff(1, relay.p95, direct.p95),
            jitter_ms: diff(2, relay.jitter, direct.jitter),
        }
    }
}

fn rows(samples: &[Sample], origin: Instant) -> Vec<SampleRow> {
    let offset = |at: Instant| round(at.duration_since(origin).as_secs_f64() * 1000.0);
    samples
        .iter()
        .enumerate()
        .map(|(seq, s)| SampleRow {
            seq,
            sent_offset_ms: s.sent_at.map(offset),
            rtt_ms: s.rtt_ms.map(round),
        })
        .collect()
}

/// `2026-12-26T17:20:31.123Z`, en UTC.
fn iso8601(t: SystemTime) -> String {
    let since = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (since.as_secs(), since.subsec_millis());
    // Fecha civil a partir de los días desde 1970, con el año empezando en marzo
    // para que el día bisiesto quede al final.
    let days = secs / 86_400 + 719_468;
    let era = days / 146_097;
    let doe = days % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (h, m, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

/// Informe en JSON con sangría.
pub fn to_json(report: &BenchReport) -> anyhow::Result<String> {
    let path = |p: &PathResult| PathRow {
        stats: Stats::new(&p.summary),
        samples: rows(&p.samples, report.origin),
    };
    let probe = PathResult::new(report.probe.samples.clone());
    let probe_stats = Stats::new(&probe.summary);
    let doc = Document {
        schema_version: SCHEMA_VERSION,
        tool: env!("CARGO_PKG_NAME"),
        tool_version: env!("CARGO_PKG_VERSION"),
        timestamp: iso8601(report.started_at),
        relay: report.relay.to_string(),
        parameters: Parameters {
            count: report.count,
            interval_ms: report.interval.as_millis() as u64,
            timeout_ms: report.timeout.as_millis() as u64,
        },
        targets: report
            .results
            .iter()
            .map(|r| Target {
                target: r.target.to_string(),
                name: target_name(r.target),
                protocol: r.protocol,
                probe: probe_stats.clone(),
                direct: path(&r.direct),
                relay: path(&r.relay),
                delta: Delta::new(&r.direct.summary, &r.relay.summary),
            })
            .collect(),
        probe: Probe {
            jitter_rfc3550_ms: (probe.summary.received >= 2)
                .then(|| round(report.probe.stats.jitter_us() / 1000.0)),
            samples: rows(&probe.samples, report.origin),
            stats: probe_stats,
        },
    };
    Ok(serde_json::to_string_pretty(&doc)? + "\n")
}

/// Comprueba, sin crear nada, que la carpeta de destino existe.
pub fn check_path(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        !path.is_dir(),
        "--json necesita un fichero y {} es una carpeta",
        path.display()
    );
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        anyhow::ensure!(dir.is_dir(), "no existe la carpeta {}", dir.display());
    }
    Ok(())
}

/// Escribe el informe en `path` (UTF-8 sin BOM). Si el fichero existe, lo sustituye.
pub fn write(report: &BenchReport, path: &Path) -> anyhow::Result<()> {
    std::fs::write(path, to_json(report)?)
        .with_context(|| format!("no se pudo guardar el JSON en {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use exitlag_proto::stats::PathStats;
    use serde_json::{json, Value};

    use super::*;
    use crate::bench::TargetResult;
    use crate::probe::ProbeReport;

    fn samples(origin: Instant, rtt: &[Option<f64>]) -> Vec<Sample> {
        (0u64..)
            .zip(rtt)
            .map(|(i, &rtt_ms)| Sample {
                sent_at: Some(origin + Duration::from_millis(500 * i)),
                rtt_ms,
            })
            .collect()
    }

    fn report(direct: &[Option<f64>], relay: &[Option<f64>]) -> Value {
        let origin = Instant::now();
        let probe = samples(origin, &[Some(9.0), None, Some(11.0)]);
        let mut stats = PathStats::new();
        stats.add_rtt_sample(9_000);
        stats.add_rtt_sample(11_000);
        let r = BenchReport {
            relay: "192.0.2.1:51821".parse().unwrap(),
            started_at: UNIX_EPOCH + Duration::from_millis(1_798_305_631_123),
            origin,
            count: 3,
            interval: Duration::from_millis(500),
            timeout: Duration::from_secs(1),
            probe: ProbeReport {
                session_id: 1,
                sent: 3,
                received: 2,
                stats,
                samples: probe,
            },
            results: vec![TargetResult {
                target: "8.8.8.8:53".parse().unwrap(),
                protocol: "dns",
                direct: PathResult::new(samples(origin, direct)),
                relay: PathResult::new(samples(origin, relay)),
            }],
        };
        let text = to_json(&r).unwrap();
        assert!(text.starts_with("{\n  \"schema_version\": 1,"), "{text}");
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn header_and_parameters() {
        let v = report(&[Some(1.0)], &[Some(1.0)]);
        assert_eq!(v["tool_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["timestamp"], "2026-12-26T17:20:31.123Z");
        assert_eq!(v["relay"], "192.0.2.1:51821");
        assert_eq!(
            v["parameters"],
            json!({"count": 3, "interval_ms": 500, "timeout_ms": 1000})
        );
        assert_eq!(v["targets"][0]["name"], "DNS de Google");
        assert_eq!(v["targets"][0]["protocol"], "dns");
    }

    #[test]
    fn lost_samples_are_null_and_keep_their_place() {
        let v = report(
            &[Some(10.0), None, Some(14.000_4)],
            &[Some(8.0), Some(9.0), None],
        );
        let t = &v["targets"][0];
        assert_eq!(
            t["direct"]["samples"],
            json!([
                {"seq": 0, "sent_offset_ms": 0.0, "rtt_ms": 10.0},
                {"seq": 1, "sent_offset_ms": 500.0, "rtt_ms": null},
                {"seq": 2, "sent_offset_ms": 1000.0, "rtt_ms": 14.0},
            ])
        );
        assert_eq!(
            t["direct"]["stats"],
            json!({
                "sent": 3, "received": 2, "lost": 1, "loss_pct": 33.333, "min_ms": 10.0,
                "avg_ms": 12.0, "median_ms": 12.0, "p95_ms": 14.0, "max_ms": 14.0,
                "jitter_ms": 4.0
            })
        );
        assert_eq!(
            t["delta"],
            json!({"avg_ms": -3.5, "p95_ms": -5.0, "jitter_ms": -3.0})
        );
        // Las sondas van una vez con muestras y resumidas en cada destino.
        assert_eq!(v["probe"]["samples"][1]["rtt_ms"], Value::Null);
        assert_eq!(v["probe"]["stats"]["avg_ms"], 10.0);
        assert_eq!(v["probe"]["jitter_rfc3550_ms"], 0.125);
        assert_eq!(t["probe"], v["probe"]["stats"]);
    }

    #[test]
    fn missing_statistics_are_null_not_zero() {
        let v = report(&[Some(5.0), None], &[None, None]);
        let t = &v["targets"][0];
        assert_eq!(t["relay"]["stats"]["loss_pct"], 100.0);
        for k in ["min_ms", "avg_ms", "median_ms", "p95_ms", "max_ms"] {
            assert!(t["relay"]["stats"][k].is_null(), "{k}");
            assert_eq!(t["direct"]["stats"][k], 5.0, "{k}");
        }
        assert!(
            t["direct"]["stats"]["jitter_ms"].is_null(),
            "con una sola muestra no hay jitter"
        );
        for k in ["avg_ms", "p95_ms", "jitter_ms"] {
            assert!(t["delta"][k].is_null(), "{k}");
        }
    }

    #[test]
    fn iso8601_dates() {
        let at = |s| iso8601(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_399), "2000-02-28T23:59:59.000Z");
        assert_eq!(at(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(at(1_709_251_200), "2024-03-01T00:00:00.000Z");
        assert_eq!(at(1_798_761_599), "2026-12-31T23:59:59.000Z");
    }

    #[test]
    fn output_path_is_checked_before_measuring() {
        let dir = std::env::temp_dir();
        assert!(check_path(Path::new("salida.json")).is_ok());
        assert!(check_path(&dir.join("salida.json")).is_ok());
        assert!(check_path(&dir).is_err());
        assert!(check_path(&dir.join("no-existe-exitlag/x.json")).is_err());
    }
}
