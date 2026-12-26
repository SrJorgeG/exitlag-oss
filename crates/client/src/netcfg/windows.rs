//! Windows: API de IP Helper.
//!
//! Se usa la API en vez de `netsh` o `route.exe` porque el perfil de R6S tiene
//! cientos de prefijos y lanzar un proceso por ruta tardaría demasiado, y porque
//! devuelve códigos de error que no dependen del idioma del sistema.

use std::io;
use std::net::Ipv4Addr;

use anyhow::{bail, Context};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, SOCKADDR_INET};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

use super::RouteTable;
use crate::cidr::Cidr;
use crate::tun::{TUNNEL_IP, TUNNEL_PREFIX};

/// Métrica de la interfaz, peor que la de cualquier tarjeta real. A los prefijos del
/// juego no les afecta, porque ganan por ser más específicos. Con una métrica baja,
/// Windows enviaría por el túnel el broadcast y el multicast de la red local.
const METRIC: u32 = 5000;

/// Dirección IPv4 en el formato de la API.
pub fn to_sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut s = SOCKADDR_INET::default();
    // La variante IPv4 de la unión queda completa con la familia y la dirección, que
    // va en orden de red.
    s.Ipv4.sin_family = AF_INET;
    s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    s
}

/// Dirección IPv4 desde el formato de la API.
pub fn from_sockaddr(s: &SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: solo se llama con direcciones pedidas a la API como IPv4, y cualquier
    // patrón de 32 bits es una dirección válida.
    unsafe { s.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes().into()
}

fn check(rc: u32, what: &str) -> anyhow::Result<()> {
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32)).context(what.to_string());
    }
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// `true` si el proceso tiene permisos de administrador.
pub fn is_admin() -> bool {
    // SAFETY: función sin parámetros.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Impide dos clientes a la vez: el segundo borraría las rutas del primero.
pub struct SingleInstance(HANDLE);

impl SingleInstance {
    /// Falla si ya hay otro cliente en marcha en el equipo.
    pub fn acquire() -> anyhow::Result<Self> {
        let name = wide("Global\\ExitLagOSS");
        // SAFETY: nombre terminado en cero y atributos nulos.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        // SAFETY: lee el error de la llamada anterior.
        let error = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32))
                .context("no se pudo comprobar si hay otra instancia");
        }
        let guard = Self(handle);
        if error == ERROR_ALREADY_EXISTS {
            bail!("ya hay otro exitlag-client en marcha: ciérralo antes con Ctrl+C");
        }
        Ok(guard)
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        // SAFETY: identificador propio, cerrado una sola vez.
        unsafe { CloseHandle(self.0) };
    }
}

/// Asigna IP, MTU y métrica a la interfaz.
pub fn configure(luid: u64, mtu: u16) -> anyhow::Result<()> {
    let luid = NET_LUID_LH { Value: luid };
    let mut addr = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: estructura local que la API rellena con valores por defecto.
    unsafe { InitializeUnicastIpAddressEntry(&mut addr) };
    addr.InterfaceLuid = luid;
    addr.Address = to_sockaddr(TUNNEL_IP);
    addr.OnLinkPrefixLength = TUNNEL_PREFIX;
    // Disponible ya, sin detección de duplicados.
    addr.DadState = IpDadStatePreferred;
    // SAFETY: estructura completa y válida durante la llamada.
    let rc = unsafe { CreateUnicastIpAddressEntry(&addr) };
    if rc != ERROR_OBJECT_ALREADY_EXISTS {
        check(rc, "no se pudo asignar la IP del túnel")?;
    }

    let mut row = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: luid,
        ..Default::default()
    };
    // SAFETY: familia y LUID identifican la fila; el resto lo rellena la API.
    check(
        unsafe { GetIpInterfaceEntry(&mut row) },
        "no se pudo leer la interfaz",
    )?;
    row.SitePrefixLength = 0; // la API lo exige en IPv4
    row.NlMtu = u32::from(mtu);
    row.UseAutomaticMetric = false;
    row.Metric = METRIC;
    // SAFETY: fila obtenida de la propia API.
    check(
        unsafe { SetIpInterfaceEntry(&mut row) },
        "no se pudo fijar la MTU",
    )
}

/// Rutas de una interfaz, identificada por su LUID.
pub struct Routes {
    luid: u64,
}

impl Routes {
    /// Sobre la interfaz indicada.
    pub fn new(luid: u64) -> Self {
        Self { luid }
    }

    fn row(&self, r: &Cidr) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: estructura local que la API rellena con valores por defecto.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH { Value: self.luid };
        row.DestinationPrefix.Prefix = to_sockaddr(r.network());
        row.DestinationPrefix.PrefixLength = r.prefix();
        row.NextHop = to_sockaddr(Ipv4Addr::UNSPECIFIED); // en el propio enlace
        row.Metric = 0;
        row
    }
}

impl RouteTable for Routes {
    fn add(&mut self, r: &Cidr) -> anyhow::Result<()> {
        // SAFETY: fila completa y válida durante la llamada.
        match unsafe { CreateIpForwardEntry2(&self.row(r)) } {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            rc => check(rc, "CreateIpForwardEntry2"),
        }
    }

    fn remove(&mut self, r: &Cidr) -> anyhow::Result<()> {
        // SAFETY: la fila identifica la ruta por interfaz, prefijo y siguiente salto.
        match unsafe { DeleteIpForwardEntry2(&self.row(r)) } {
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
            rc => check(rc, "DeleteIpForwardEntry2"),
        }
    }
}

/// Borra las rutas IPv4 que queden en un adaptador `name` de un cierre anterior.
/// Devuelve cuántas; 0 si el adaptador no existe, que es lo normal.
pub fn remove_stale_routes(name: &str) -> anyhow::Result<usize> {
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: nombre terminado en cero y salida local.
    if unsafe { ConvertInterfaceAliasToLuid(wide(name).as_ptr(), &mut luid) } != 0 {
        return Ok(0);
    }
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: la API reserva la tabla y se libera más abajo.
    check(
        unsafe { GetIpForwardTable2(AF_INET, &mut table) },
        "no se pudieron leer las rutas",
    )?;
    // SAFETY: `Table` es un array de `NumEntries` filas contiguas, válido hasta
    // `FreeMibTable`; `Value` siempre es una lectura válida de la unión.
    let removed = unsafe {
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let ours = rows
            .iter()
            .filter(|r| r.InterfaceLuid.Value == luid.Value)
            .filter(|r| DeleteIpForwardEntry2(*r) == 0)
            .count();
        FreeMibTable(table.cast());
        ours
    };
    Ok(removed)
}
