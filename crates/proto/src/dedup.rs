//! Ventana deslizante de deduplicación de 128 bits, O(1), *first-packet-wins*.
//!
//! Cada receptor mantiene por sesión y sentido el `seq_num` más alto aceptado
//! y un bitset de 128 bits donde el bit `i` indica si se recibió `max_seq - i`.
//! El primer ejemplar que llega y autentica se entrega al momento: no hay buffer
//! de reordenación (0 ms añadidos).
//!
//! Las comparaciones usan aritmética modular de números de serie (RFC 1982),
//! así que el paso de `u32::MAX` a 0 se trata como un avance normal.

/// Tamaño de la ventana en bits.
pub const DEDUPE_WINDOW_BITS: u32 = 128;

/// Resultado de pasar un `seq_num` por la ventana.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupeResult {
    /// Primera vez que se ve: entregar.
    Accept,
    /// Ya se había visto dentro de la ventana: descartar como duplicado.
    Duplicate,
    /// Anterior a la ventana: descartar como fuera de ventana (o replay).
    TooOld,
}

impl DedupeResult {
    /// `true` si el paquete debe entregarse.
    pub fn is_accepted(self) -> bool {
        matches!(self, Self::Accept)
    }
}

/// Ventana de deduplicación.
#[derive(Debug, Clone, Default)]
pub struct DedupeWindow {
    initialized: bool,
    max_seq: u32,
    bits: u128,
    accepted: u64,
    duplicates: u64,
    too_old: u64,
}

/// `true` si `a` va por delante de `b` en aritmética modular de 32 bits.
fn seq_after(a: u32, b: u32) -> bool {
    let d = a.wrapping_sub(b);
    d != 0 && d < (1 << 31)
}

impl DedupeWindow {
    /// Ventana vacía.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registra `seq` y decide si se entrega.
    pub fn check(&mut self, seq: u32) -> DedupeResult {
        let result = self.check_inner(seq);
        match result {
            DedupeResult::Accept => self.accepted += 1,
            DedupeResult::Duplicate => self.duplicates += 1,
            DedupeResult::TooOld => self.too_old += 1,
        }
        result
    }

    fn check_inner(&mut self, seq: u32) -> DedupeResult {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bits = 1;
            return DedupeResult::Accept;
        }
        if seq == self.max_seq {
            return if self.bits & 1 == 1 {
                DedupeResult::Duplicate
            } else {
                self.bits |= 1;
                DedupeResult::Accept
            };
        }
        if seq_after(seq, self.max_seq) {
            // Paquete nuevo: desplazar el bitset.
            let shift = seq.wrapping_sub(self.max_seq);
            self.bits = if shift >= DEDUPE_WINDOW_BITS {
                0
            } else {
                self.bits << shift
            };
            self.bits |= 1;
            self.max_seq = seq;
            return DedupeResult::Accept;
        }
        // seq va por detrás de max_seq.
        let behind = self.max_seq.wrapping_sub(seq);
        if behind >= DEDUPE_WINDOW_BITS {
            return DedupeResult::TooOld;
        }
        let mask = 1u128 << behind;
        if self.bits & mask != 0 {
            DedupeResult::Duplicate
        } else {
            self.bits |= mask;
            DedupeResult::Accept
        }
    }

    /// Mayor `seq_num` aceptado hasta ahora, si hay alguno.
    pub fn max_seq(&self) -> Option<u32> {
        self.initialized.then_some(self.max_seq)
    }

    /// Paquetes aceptados.
    pub fn accepted(&self) -> u64 {
        self.accepted
    }

    /// Duplicados descartados.
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Paquetes descartados por estar fuera de la ventana.
    pub fn too_old(&self) -> u64 {
        self.too_old
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DedupeResult::*;

    #[test]
    fn first_packet_and_in_order() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.max_seq(), None);
        for s in 0..1000 {
            assert_eq!(w.check(s), Accept);
        }
        assert_eq!(w.max_seq(), Some(999));
        assert_eq!(w.accepted(), 1000);
    }

    #[test]
    fn duplicates_are_dropped_first_packet_wins() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(10), Accept);
        assert_eq!(w.check(10), Duplicate);
        assert_eq!(w.check(11), Accept);
        assert_eq!(w.check(10), Duplicate);
        assert_eq!(w.check(11), Duplicate);
        assert_eq!(w.duplicates(), 3);
    }

    #[test]
    fn out_of_order_within_window_is_accepted_once() {
        let mut w = DedupeWindow::new();
        for s in [1, 2, 3, 6, 7] {
            assert_eq!(w.check(s), Accept);
        }
        // 5 y 4 llegan tarde por otra ruta: se entregan igualmente.
        assert_eq!(w.check(5), Accept);
        assert_eq!(w.check(4), Accept);
        // Sus copias, no.
        assert_eq!(w.check(5), Duplicate);
        assert_eq!(w.check(4), Duplicate);
    }

    #[test]
    fn window_edges() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(1000), Accept);
        // max - 127 sigue dentro; max - 128 ya está fuera.
        assert_eq!(w.check(1000 - 127), Accept);
        assert_eq!(w.check(1000 - 127), Duplicate);
        assert_eq!(w.check(1000 - 128), TooOld);
        assert_eq!(w.check(0), TooOld);
        assert_eq!(w.too_old(), 2);
    }

    #[test]
    fn large_forward_jump_resets_window() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(5), Accept);
        assert_eq!(w.check(10_000), Accept);
        // Todo lo anterior queda fuera de la ventana.
        assert_eq!(w.check(5), TooOld);
        assert_eq!(w.check(10_000 - 127), Accept);
        assert_eq!(w.check(10_000 - 128), TooOld);
        assert_eq!(w.check(10_000), Duplicate);
        // Salto exactamente de 128.
        assert_eq!(w.check(10_128), Accept);
        assert_eq!(w.check(10_000), TooOld);
        assert_eq!(w.check(10_001), Accept);
    }

    #[test]
    fn wrap_around() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(u32::MAX - 2), Accept);
        assert_eq!(w.check(u32::MAX), Accept);
        assert_eq!(w.check(u32::MAX - 1), Accept);
        assert_eq!(w.check(0), Accept);
        assert_eq!(w.check(1), Accept);
        // Duplicados a ambos lados del paso por cero.
        assert_eq!(w.check(u32::MAX), Duplicate);
        assert_eq!(w.check(u32::MAX - 1), Duplicate);
        assert_eq!(w.check(0), Duplicate);
        // Hueco dentro de la ventana cruzando el cero.
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(u32::MAX - 1), Accept);
        assert_eq!(w.check(1), Accept);
        assert_eq!(w.check(u32::MAX), Accept);
        assert_eq!(w.check(0), Accept);
        assert_eq!(w.check(u32::MAX), Duplicate);
        // Antiguo cruzando el cero.
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(10), Accept);
        assert_eq!(w.check(u32::MAX - 200), TooOld);
    }

    #[test]
    fn starts_at_arbitrary_seq() {
        let mut w = DedupeWindow::new();
        assert_eq!(w.check(0x8000_0000), Accept);
        assert_eq!(w.check(0x7fff_ffff), Accept);
        assert_eq!(w.check(0x7fff_ffff), Duplicate);
    }
}
