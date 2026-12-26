//! Linux: orden `ip` de iproute2.

use std::process::Command;

use anyhow::{bail, Context};

use super::RouteTable;
use crate::cidr::Cidr;
use crate::tun::{TUNNEL_IP, TUNNEL_PREFIX};

fn ip(args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .context("no se pudo ejecutar 'ip' (iproute2)")?;
    if !out.status.success() {
        bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Asigna IP y MTU y activa la interfaz.
pub fn configure(name: &str, mtu: u16) -> anyhow::Result<()> {
    let addr = format!("{TUNNEL_IP}/{TUNNEL_PREFIX}");
    ip(&["addr", "replace", &addr, "dev", name])?;
    ip(&["link", "set", "dev", name, "mtu", &mtu.to_string(), "up"])
}

/// Rutas de una interfaz. No hay restos que limpiar al arrancar: el núcleo borra la
/// interfaz TUN y sus rutas cuando muere el proceso.
pub struct Routes {
    name: String,
}

impl Routes {
    /// Sobre la interfaz indicada.
    pub fn new(name: &str) -> Self {
        Self { name: name.into() }
    }
}

impl RouteTable for Routes {
    fn add(&mut self, r: &Cidr) -> anyhow::Result<()> {
        ip(&["route", "replace", &r.to_string(), "dev", &self.name])
    }

    fn remove(&mut self, r: &Cidr) -> anyhow::Result<()> {
        ip(&["route", "del", &r.to_string(), "dev", &self.name])
    }
}
