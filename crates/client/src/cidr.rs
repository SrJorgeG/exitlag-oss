//! Prefijos IPv4: lectura, pertenencia y resta de direcciones.
//!
//! La resta es lo que garantiza que la IP del relay (y la del propio equipo)
//! nunca acabe enrutada dentro del túnel: en vez de añadir rutas de excepción
//! por la tarjeta física, que habría que limpiar después, se parte el prefijo.

use std::fmt;
use std::net::Ipv4Addr;

use anyhow::{bail, Context};

/// Prefijo IPv4 normalizado (los bits de host van a 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    network: u32,
    prefix: u8,
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

impl Cidr {
    /// Prefijo que contiene a `ip` con la longitud dada (máximo 32).
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Self {
        let prefix = prefix.min(32);
        Self {
            network: u32::from(ip) & mask(prefix),
            prefix,
        }
    }

    /// Interpreta `"a.b.c.d/len"`.
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (ip, len) = s
            .trim()
            .split_once('/')
            .with_context(|| format!("CIDR sin máscara: {s:?}"))?;
        let ip = ip
            .parse::<Ipv4Addr>()
            .with_context(|| format!("IP inválida en {s:?}"))?;
        let prefix: u8 = len
            .parse()
            .with_context(|| format!("máscara inválida en {s:?}"))?;
        if prefix > 32 {
            bail!("máscara mayor que 32 en {s:?}");
        }
        Ok(Self::new(ip, prefix))
    }

    /// Dirección de red.
    pub fn network(&self) -> Ipv4Addr {
        self.network.into()
    }

    /// Longitud del prefijo.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// `true` si la IP pertenece al prefijo.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == self.network
    }

    /// `true` si los dos prefijos comparten alguna dirección.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        let m = mask(self.prefix.min(other.prefix));
        self.network & m == other.network & m
    }

    /// El prefijo sin la dirección `ip`: hasta 32 prefijos, o él mismo si no la contiene.
    pub fn without(self, ip: Ipv4Addr) -> Vec<Cidr> {
        if !self.contains(ip) {
            return vec![self];
        }
        // En cada nivel se conserva la mitad que no contiene a `ip`.
        (self.prefix..32)
            .map(|p| {
                let sibling = u32::from(ip) ^ (1 << (31 - p));
                Cidr::new(sibling.into(), p + 1)
            })
            .collect()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

/// Rutas que hay que crear: los prefijos sin las direcciones excluidas, sin repetir.
pub fn tunnel_routes(cidrs: &[Cidr], exclude: &[Ipv4Addr]) -> Vec<Cidr> {
    let mut routes = cidrs.to_vec();
    for &ip in exclude {
        routes = routes.into_iter().flat_map(|c| c.without(ip)).collect();
    }
    routes.sort();
    routes.dedup();
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        Cidr::parse(s).unwrap()
    }

    #[test]
    fn parse_normalizes_and_rejects() {
        assert_eq!(c("20.50.1.7/16").to_string(), "20.50.0.0/16");
        for bad in ["1.2.3.4", "1.2.3.4/33", "1.2.3/8", "x/8", "1.2.3.4/"] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
        assert!(c("0.0.0.0/0").contains(Ipv4Addr::new(9, 9, 9, 9)));
    }

    #[test]
    fn overlap() {
        assert!(c("10.0.0.0/8").overlaps(&c("10.99.0.0/24")));
        assert!(c("10.99.0.0/24").overlaps(&c("10.0.0.0/8")));
        assert!(!c("10.99.0.0/24").overlaps(&c("10.99.1.0/24")));
    }

    #[test]
    fn excluding_an_address_keeps_every_other_one() {
        let relay = Ipv4Addr::new(51, 170, 63, 198);
        let routes = tunnel_routes(&[c("51.170.63.0/24"), c("20.0.0.0/8")], &[relay]);
        assert!(routes.iter().all(|r| !r.contains(relay)));
        for host in 0..=255u8 {
            let ip = Ipv4Addr::new(51, 170, 63, host);
            let hits = routes.iter().filter(|r| r.contains(ip)).count();
            assert_eq!(hits, usize::from(ip != relay), "{ip}");
        }
        assert!(routes.contains(&c("20.0.0.0/8")), "los demás no se tocan");
        assert!(tunnel_routes(&[c("51.170.63.198/32")], &[relay]).is_empty());
    }
}
