//! Telemetría de ruta a partir de sondas PROBE / PROBE_ACK.
//!
//! - RTT de una muestra: tiempo local de recepción menos el `timestamp_us`
//!   enviado en el PROBE y devuelto en `t1_echo`.
//! - RTT suavizado con EWMA: `srtt += (muestra - srtt) / 8`.
//! - Jitter RFC 3550: `J += (|D| - J) / 16`, con `D` la diferencia entre los
//!   retardos de dos muestras consecutivas.
//! - Pérdida: proporción de sondas sin PROBE_ACK.

/// Estadísticas de una ruta.
#[derive(Debug, Clone, Default)]
pub struct PathStats {
    samples: u64,
    min_rtt_us: Option<u64>,
    max_rtt_us: Option<u64>,
    sum_rtt_us: u128,
    srtt_us: Option<f64>,
    jitter_us: f64,
    prev_rtt_us: Option<u64>,
}

impl PathStats {
    /// Sin muestras.
    pub fn new() -> Self {
        Self::default()
    }

    /// Añade una muestra de RTT en microsegundos.
    pub fn add_rtt_sample(&mut self, rtt_us: u64) {
        self.samples += 1;
        self.sum_rtt_us += u128::from(rtt_us);
        self.min_rtt_us = Some(self.min_rtt_us.map_or(rtt_us, |m| m.min(rtt_us)));
        self.max_rtt_us = Some(self.max_rtt_us.map_or(rtt_us, |m| m.max(rtt_us)));
        let sample = rtt_us as f64;
        self.srtt_us = Some(match self.srtt_us {
            Some(srtt) => srtt + (sample - srtt) / 8.0,
            None => sample,
        });
        if let Some(prev) = self.prev_rtt_us {
            let d = (rtt_us as f64 - prev as f64).abs();
            self.jitter_us += (d - self.jitter_us) / 16.0;
        }
        self.prev_rtt_us = Some(rtt_us);
    }

    /// Número de muestras.
    pub fn samples(&self) -> u64 {
        self.samples
    }
    /// RTT mínimo.
    pub fn min_rtt_us(&self) -> Option<u64> {
        self.min_rtt_us
    }
    /// RTT máximo.
    pub fn max_rtt_us(&self) -> Option<u64> {
        self.max_rtt_us
    }
    /// RTT medio.
    pub fn avg_rtt_us(&self) -> Option<f64> {
        (self.samples > 0).then(|| self.sum_rtt_us as f64 / self.samples as f64)
    }
    /// RTT suavizado (EWMA, ganancia 1/8).
    pub fn srtt_us(&self) -> Option<f64> {
        self.srtt_us
    }
    /// Jitter RFC 3550 en microsegundos.
    pub fn jitter_us(&self) -> f64 {
        self.jitter_us
    }
}

/// Porcentaje de pérdida (0-100).
pub fn loss_percent(sent: u64, received: u64) -> f64 {
    if sent == 0 {
        return 0.0;
    }
    let lost = sent.saturating_sub(received);
    lost as f64 * 100.0 / sent as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_min_avg_max() {
        let mut s = PathStats::new();
        for r in [100, 300, 200] {
            s.add_rtt_sample(r);
        }
        assert_eq!(s.min_rtt_us(), Some(100));
        assert_eq!(s.max_rtt_us(), Some(300));
        assert_eq!(s.avg_rtt_us(), Some(200.0));
        assert_eq!(s.samples(), 3);
    }

    #[test]
    fn rfc3550_jitter() {
        let mut s = PathStats::new();
        s.add_rtt_sample(1000);
        assert_eq!(s.jitter_us(), 0.0);
        s.add_rtt_sample(1160); // D = 160, J = 160/16 = 10
        assert!((s.jitter_us() - 10.0).abs() < 1e-9);
        s.add_rtt_sample(1160); // D = 0, J = 10 - 10/16 = 9.375
        assert!((s.jitter_us() - 9.375).abs() < 1e-9);
    }

    #[test]
    fn ewma_srtt() {
        let mut s = PathStats::new();
        s.add_rtt_sample(800);
        s.add_rtt_sample(1600); // 800 + (1600-800)/8 = 900
        assert!((s.srtt_us().unwrap() - 900.0).abs() < 1e-9);
    }

    #[test]
    fn loss() {
        assert_eq!(loss_percent(0, 0), 0.0);
        assert_eq!(loss_percent(100, 98), 2.0);
        assert_eq!(loss_percent(10, 10), 0.0);
    }
}
