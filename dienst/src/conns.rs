//! Offene Verbindungen aller Programme (IP-Hilfsfunktionen, TCP/UDP, IPv4/IPv6).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use torwacht_core::model::{Connection, Protocol};
use windows::Win32::NetworkManagement::IpHelper::*;

use crate::win;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;

fn port(p: u32) -> u16 {
    u16::from_be((p & 0xFFFF) as u16)
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "Geschlossen",
        2 => "Lauscht",
        3 => "Verbindet",
        4 => "Verbindet",
        5 => "Verbunden",
        6 | 7 | 9 | 10 => "Wird beendet",
        8 => "Wartet auf Schließen",
        11 => "Beendet",
        _ => "",
    }
}

fn table(f: impl Fn(Option<*mut core::ffi::c_void>, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size = 0u32;
    let _ = f(None, &mut size);
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize + 4096];
        size = buf.len() as u32;
        let r = f(Some(buf.as_mut_ptr() as _), &mut size);
        if r == 0 {
            return Some(buf);
        }
        if r != 122 {
            // ERROR_INSUFFICIENT_BUFFER = 122, alles andere ist ein echter Fehler
            return None;
        }
    }
    None
}

unsafe fn rows<T>(buf: &[u8]) -> &[T] {
    let n = unsafe { *(buf.as_ptr() as *const u32) } as usize;
    // Die Zeilen beginnen nach dwNumEntries, ausgerichtet auf die Zeilenausrichtung.
    let align = std::mem::align_of::<T>().max(4);
    let offset = 4usize.div_ceil(align) * align;
    unsafe { std::slice::from_raw_parts(buf.as_ptr().add(offset) as *const T, n) }
}

/// Prozess-ID → Programmpfad, kurz zwischengespeichert.
pub struct PidNames {
    map: Mutex<Option<(i64, HashMap<u32, String>)>>,
}

impl PidNames {
    pub const fn new() -> Self {
        PidNames { map: Mutex::new(None) }
    }
    pub fn get(&self, pid: u32) -> String {
        let mut guard = self.map.lock().unwrap();
        let g = guard.get_or_insert_with(|| (0, HashMap::new()));
        let now = win::now_s();
        if now - g.0 > 30 {
            g.1.clear();
            g.0 = now;
        }
        if let Some(p) = g.1.get(&pid) {
            return p.clone();
        }
        let p = win::process_path(pid).unwrap_or_else(|| format!("PID {pid}"));
        g.1.insert(pid, p.clone());
        p
    }
}

pub static PIDS: PidNames = PidNames::new();

pub fn list() -> Vec<Connection> {
    let mut out = Vec::new();
    unsafe {
        if let Some(buf) = table(|b, s| GetExtendedTcpTable(b, s, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
            for r in rows::<MIB_TCPROW_OWNER_PID>(&buf) {
                out.push(Connection {
                    pid: r.dwOwningPid,
                    app: PIDS.get(r.dwOwningPid),
                    protocol: Protocol::Tcp,
                    local_addr: Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: tcp_state(r.dwState).into(),
                    host: None,
                    listed: None,
                    country: None,
                });
            }
        }
        if let Some(buf) = table(|b, s| GetExtendedTcpTable(b, s, false, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)) {
            for r in rows::<MIB_TCP6ROW_OWNER_PID>(&buf) {
                out.push(Connection {
                    pid: r.dwOwningPid,
                    app: PIDS.get(r.dwOwningPid),
                    protocol: Protocol::Tcp,
                    local_addr: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    remote_addr: Ipv6Addr::from(r.ucRemoteAddr).to_string(),
                    remote_port: port(r.dwRemotePort),
                    state: tcp_state(r.dwState).into(),
                    host: None,
                    listed: None,
                    country: None,
                });
            }
        }
        if let Some(buf) = table(|b, s| GetExtendedUdpTable(b, s, false, AF_INET, UDP_TABLE_OWNER_PID, 0)) {
            for r in rows::<MIB_UDPROW_OWNER_PID>(&buf) {
                out.push(Connection {
                    pid: r.dwOwningPid,
                    app: PIDS.get(r.dwOwningPid),
                    protocol: Protocol::Udp,
                    local_addr: Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).to_string(),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                });
            }
        }
        if let Some(buf) = table(|b, s| GetExtendedUdpTable(b, s, false, AF_INET6, UDP_TABLE_OWNER_PID, 0)) {
            for r in rows::<MIB_UDP6ROW_OWNER_PID>(&buf) {
                out.push(Connection {
                    pid: r.dwOwningPid,
                    app: PIDS.get(r.dwOwningPid),
                    protocol: Protocol::Udp,
                    local_addr: Ipv6Addr::from(r.ucLocalAddr).to_string(),
                    local_port: port(r.dwLocalPort),
                    ..Default::default()
                });
            }
        }
    }
    out
}

/// Bestehende TCP-Verbindungen (IPv4) eines Prozesses kappen – eine neue Block-Regel greift sonst erst bei der
/// nächsten Verbindung. Für IPv6 bietet Windows dafür keine Funktion; diese laufen aus, sobald sie neu aufgebaut werden.
pub fn kill_tcp(pid: u32) -> usize {
    let mut n = 0;
    unsafe {
        if let Some(buf) = table(|b, s| GetExtendedTcpTable(b, s, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
            for r in rows::<MIB_TCPROW_OWNER_PID>(&buf).iter().filter(|r| r.dwOwningPid == pid && r.dwState == 5) {
                let row = MIB_TCPROW_LH {
                    Anonymous: MIB_TCPROW_LH_0 { dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32 },
                    dwLocalAddr: r.dwLocalAddr,
                    dwLocalPort: r.dwLocalPort,
                    dwRemoteAddr: r.dwRemoteAddr,
                    dwRemotePort: r.dwRemotePort,
                };
                if SetTcpEntry(&row) == 0 {
                    n += 1;
                }
            }
        }
    }
    n
}

/// Eine einzelne TCP-Verbindung (IPv4) kappen. Liefert `false` bei IPv6 oder wenn Windows ablehnt.
pub fn kill_one(c: &Connection) -> bool {
    let (Ok(local), Ok(remote)) = (c.local_addr.parse::<Ipv4Addr>(), c.remote_addr.parse::<Ipv4Addr>()) else { return false };
    let row = MIB_TCPROW_LH {
        Anonymous: MIB_TCPROW_LH_0 { dwState: MIB_TCP_STATE_DELETE_TCB.0 as u32 },
        dwLocalAddr: u32::from(local).to_be(),
        dwLocalPort: c.local_port.to_be() as u32,
        dwRemoteAddr: u32::from(remote).to_be(),
        dwRemotePort: c.remote_port.to_be() as u32,
    };
    unsafe { SetTcpEntry(&row) == 0 }
}

/// Ist die Gegenstelle lokal (Loopback, unspezifiziert)? Solche Verbindungen sind für den Lernmodus uninteressant.
pub fn is_local(addr: &str) -> bool {
    addr.is_empty() || addr == "0.0.0.0" || addr == "::" || addr.starts_with("127.") || addr == "::1"
}
