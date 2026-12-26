//! Configuración de red del sistema: IP, MTU y rutas de la interfaz del túnel.
//!
//! La limpieza no depende de un único mecanismo:
//!
//! 1. [`RouteGuard`] borra las rutas al soltarse: salida normal, error o panic.
//! 2. Las rutas cuelgan del adaptador del túnel y no son persistentes. Cuando el
//!    proceso muere, aunque sea a la fuerza, el sistema elimina el adaptador y con
//!    él sus rutas.
//! 3. Al arrancar se borran las que pudieran quedar de un cierre anterior.
//!
//! Nunca se toca una ruta de otra interfaz: la IP del relay se excluye partiendo
//! los prefijos ([`crate::cidr::tunnel_routes`]), sin rutas de excepción.

use crate::cidr::Cidr;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;

/// Operaciones de rutas sobre la interfaz del túnel.
pub trait RouteTable: Send {
    /// Añade una ruta. Que ya exista en nuestra interfaz no es un error.
    fn add(&mut self, route: &Cidr) -> anyhow::Result<()>;
    /// Borra una ruta. Que ya no exista no es un error.
    fn remove(&mut self, route: &Cidr) -> anyhow::Result<()>;
}

/// Rutas instaladas, que se borran al soltarlo.
pub struct RouteGuard<T: RouteTable> {
    table: T,
    installed: Vec<Cidr>,
}

impl<T: RouteTable> RouteGuard<T> {
    /// Instala todas las rutas. Si una falla, deshace las anteriores.
    pub fn install(table: T, routes: &[Cidr]) -> anyhow::Result<Self> {
        let mut guard = Self {
            table,
            installed: Vec::with_capacity(routes.len()),
        };
        for r in routes {
            guard
                .table
                .add(r)
                .map_err(|e| e.context(format!("no se pudo añadir la ruta {r}")))?;
            guard.installed.push(*r);
        }
        Ok(guard)
    }

    /// Borra las rutas y devuelve cuántas no se han podido borrar.
    pub fn remove_all(&mut self) -> usize {
        let mut failed = 0;
        while let Some(r) = self.installed.pop() {
            if let Err(e) = self.table.remove(&r) {
                failed += 1;
                tracing::warn!("no se pudo borrar la ruta {r}: {e:#}");
            }
        }
        failed
    }
}

impl<T: RouteTable> Drop for RouteGuard<T> {
    fn drop(&mut self) {
        self.remove_all();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Tabla de rutas simulada, con fallos a petición.
    #[derive(Clone, Default)]
    struct Fake {
        routes: Arc<Mutex<BTreeSet<Cidr>>>,
        fail_add: Option<Cidr>,
        fail_remove: Option<Cidr>,
    }

    impl RouteTable for Fake {
        fn add(&mut self, r: &Cidr) -> anyhow::Result<()> {
            anyhow::ensure!(self.fail_add != Some(*r), "fallo simulado");
            self.routes.lock().unwrap().insert(*r);
            Ok(())
        }
        fn remove(&mut self, r: &Cidr) -> anyhow::Result<()> {
            anyhow::ensure!(self.fail_remove != Some(*r), "fallo simulado");
            self.routes.lock().unwrap().remove(r);
            Ok(())
        }
    }

    fn routes() -> Vec<Cidr> {
        ["20.1.0.0/16", "20.2.0.0/16", "20.3.0.0/16"]
            .map(|s| Cidr::parse(s).unwrap())
            .to_vec()
    }

    #[test]
    fn removed_on_drop_error_and_panic() {
        let t = Fake::default();
        let guard = RouteGuard::install(t.clone(), &routes()).unwrap();
        assert_eq!(t.routes.lock().unwrap().len(), 3);
        drop(guard);
        assert!(t.routes.lock().unwrap().is_empty());

        let shared = t.clone();
        let r = std::panic::catch_unwind(move || {
            let _guard = RouteGuard::install(shared, &routes()).unwrap();
            panic!("fallo simulado");
        });
        assert!(r.is_err());
        assert!(t.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn partial_install_is_rolled_back() {
        let t = Fake {
            fail_add: Some(routes()[2]),
            ..Fake::default()
        };
        let e = RouteGuard::install(t.clone(), &routes()).err().unwrap();
        assert!(format!("{e:#}").contains("20.3.0.0/16"));
        assert!(t.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn one_failed_removal_does_not_stop_the_rest() {
        let t = Fake {
            fail_remove: Some(routes()[1]),
            ..Fake::default()
        };
        let mut guard = RouteGuard::install(t.clone(), &routes()).unwrap();
        assert_eq!(guard.remove_all(), 1);
        assert_eq!(t.routes.lock().unwrap().len(), 1);
        assert_eq!(guard.remove_all(), 0, "no se reintenta");
    }
}
