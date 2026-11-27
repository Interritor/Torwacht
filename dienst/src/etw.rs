//! Datenraten je Programm und Gegenstelle über ETW (Anbieter „Microsoft-Windows-Kernel-Network“).
//!
//! Aufbau der Nutzdaten (TCP/UDP, IPv4): PID u32, Größe u32, Ziel-Adresse (4 Byte), Quell-Adresse (4 Byte),
//! Ziel-Port u16, Quell-Port u16, … – bei IPv6 je 16 Byte Adresse. „Ziel“ ist dabei immer die Gegenstelle, auch
//! beim Empfangen. Ports stehen in Netzwerk-Reihenfolge.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use torwacht_core::model::Traffic;
use torwacht_core::paths;
use windows::core::{GUID, HSTRING, PWSTR};
use windows::Win32::System::Diagnostics::Etw::*;

use crate::conns::PIDS;

const SESSION: &str = "Torwacht-Datenraten";
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// Schlüsselwörter IPv4 (0x10) und IPv6 (0x20).
const KEYWORDS: u64 = 0x10 | 0x20;
const HISTORY: usize = 60;
/// Höchstzahl gemerkter Verbindungsaufbauten je Sekunde.
const MAX_CONNECTS: usize = 2000;

/// Gesammeltes der laufenden Sekunde.
#[derive(Default)]
struct Current {
    /// PID → (empfangen, gesendet, davon ins Internet empfangen, davon ins Internet gesendet)
    pids: HashMap<u32, [u64; 4]>,
    /// Gegenstelle → (empfangen, gesendet)
    remotes: HashMap<IpAddr, (u64, u64)>,
    /// Neue TCP-Verbindungen: (PID, Gegenstelle, Port)
    connects: Vec<(u32, IpAddr, u16)>,
}

static CURRENT: Mutex<Option<Current>> = Mutex::new(None);

const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// Ereignis „DNS-Abfrage abgeschlossen“.
const DNS_QUERY_COMPLETED: u16 = 3008;
static DNS_PROBE: Mutex<u32> = Mutex::new(0);

/// DNS-Ereignis: angefragten Namen mit den gelieferten Adressen und dem anfragenden Programm merken.
fn on_dns(r: &EVENT_RECORD) {
    if r.EventHeader.EventDescriptor.Id != DNS_QUERY_COMPLETED || r.UserData.is_null() || r.UserDataLength < 8 {
        return;
    }
    let data = unsafe { std::slice::from_raw_parts(r.UserData as *const u8, r.UserDataLength as usize) };
    let Some(q) = torwacht_core::dns::parse_query_completed(data) else { return };
    if q.status != 0 {
        return;
    }
    let ips = torwacht_core::dns::result_addrs(&q.results);
    if ips.is_empty() {
        return;
    }
    let pid = r.EventHeader.ProcessId;
    let app = PIDS.get(pid);
    {
        let mut p = DNS_PROBE.lock().unwrap();
        if *p < 3 && ips.iter().any(is_public) {
            *p += 1;
            crate::win::log(&format!("ETW-DNS-Probe: PID {pid} ({app}) fragte {} → {}", q.name, ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")));
        }
    }
    crate::net::record_name(&app, &q.name, &ips);
}

/// Ergebnis einer Sekunde für den Dienst.
#[derive(Default)]
pub struct Tick {
    /// Programmpfad → (empfangen, gesendet, ins Internet empfangen, ins Internet gesendet)
    pub apps: Vec<(String, [u64; 4])>,
    pub remotes: Vec<(IpAddr, u64, u64)>,
    /// (Programmpfad, PID, Gegenstelle, Port)
    pub connects: Vec<(String, u32, IpAddr, u16)>,
}

/// Öffentliche Adresse (nicht Heimnetz, Loopback, Link-Local, Multicast)?
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified() || a.octets()[0] == 100 && (a.octets()[1] & 0xC0) == 64),
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s & 0xFE00) == 0xFC00 || (s & 0xFFC0) == 0xFE80)
                && a.to_ipv4_mapped().is_none_or(|v4| is_public(&IpAddr::V4(v4)))
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Probe {
    logged: u32,
}
static PROBE: Mutex<Probe> = Mutex::new(Probe { logged: 0 });

unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
    let r = unsafe { &*rec };
    if r.EventHeader.ProviderId == DNS_CLIENT {
        on_dns(r);
        return;
    }
    let id = r.EventHeader.EventDescriptor.Id;
    // 10/26 TCP senden, 11/27 TCP empfangen, 12/28 TCP verbunden, 42/58 UDP senden, 43/59 UDP empfangen
    let send = matches!(id, 10 | 26 | 42 | 58);
    let recv = matches!(id, 11 | 27 | 43 | 59);
    let connect = matches!(id, 12 | 28);
    if !(send || recv || connect) || r.UserDataLength < 8 || r.UserData.is_null() {
        return;
    }
    let len = r.UserDataLength as usize;
    let data = unsafe { std::slice::from_raw_parts(r.UserData as *const u8, len) };
    let u32_at = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let (pid, size) = (u32_at(0), u32_at(4));
    let v6 = matches!(id, 26 | 27 | 28 | 58 | 59);
    // Gegenstelle und Port (Netzwerk-Reihenfolge)
    let remote = if v6 && len >= 42 {
        let mut b = [0u8; 16];
        b.copy_from_slice(&data[8..24]);
        Some((IpAddr::V6(Ipv6Addr::from(b)), u16::from_be_bytes([data[40], data[41]])))
    } else if !v6 && len >= 20 {
        Some((IpAddr::V4(Ipv4Addr::new(data[8], data[9], data[10], data[11])), u16::from_be_bytes([data[16], data[17]])))
    } else {
        None
    };
    let mut g = CURRENT.lock().unwrap();
    let cur = g.get_or_insert_with(Current::default);
    if connect {
        if let Some((ip, port)) = remote {
            if cur.connects.len() < MAX_CONNECTS {
                cur.connects.push((pid, ip, port));
            }
            let mut p = PROBE.lock().unwrap();
            if p.logged < 3 && is_public(&ip) {
                p.logged += 1;
                crate::win::log(&format!("ETW-Probe: Verbindung PID {pid} → {ip}:{port}"));
            }
        }
        return;
    }
    let public = remote.is_some_and(|(ip, _)| is_public(&ip));
    let e = cur.pids.entry(pid).or_insert([0; 4]);
    let s = size as u64;
    if recv {
        e[0] += s;
        if public {
            e[2] += s;
        }
    } else {
        e[1] += s;
        if public {
            e[3] += s;
        }
    }
    if let Some((ip, _)) = remote.filter(|_| public) {
        let r = cur.remotes.entry(ip).or_insert((0, 0));
        if recv {
            r.0 += s;
        } else {
            r.1 += s;
        }
    }
}

fn properties() -> Vec<u8> {
    let name_bytes = (SESSION.len() + 1) * 2;
    let size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes + 2048;
    let mut buf = vec![0u8; size];
    let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*p).Wnode.BufferSize = size as u32;
        (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).Wnode.ClientContext = 1;
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*p).FlushTimer = 1;
        (*p).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    buf
}

/// Sitzung beenden (auch eine liegengebliebene aus einem früheren Lauf).
pub fn stop() {
    let mut buf = properties();
    unsafe {
        let _ = ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, &HSTRING::from(SESSION), buf.as_mut_ptr() as _, EVENT_TRACE_CONTROL_STOP);
    }
}

/// Sitzung starten und im eigenen Thread verarbeiten. Läuft bis [`stop`].
pub fn start() -> Result<(), String> {
    stop();
    let mut buf = properties();
    let mut handle = CONTROLTRACE_HANDLE::default();
    unsafe {
        let r = StartTraceW(&mut handle, &HSTRING::from(SESSION), buf.as_mut_ptr() as _);
        if r.0 != 0 {
            return Err(format!("ETW-Sitzung ließ sich nicht starten (Fehler {})", r.0));
        }
        let r = EnableTraceEx2(handle, &KERNEL_NETWORK, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 4, KEYWORDS, 0, 0, None);
        if r.0 != 0 {
            stop();
            return Err(format!("Netzwerk-Ereignisse ließen sich nicht abonnieren (Fehler {})", r.0));
        }
        // DNS-Anfragen der Programme (für echte Hostnamen). Fehlt das, bleibt die Rückwärtsauflösung.
        let r = EnableTraceEx2(handle, &DNS_CLIENT, EVENT_CONTROL_CODE_ENABLE_PROVIDER.0, 4, u64::MAX, 0, 0, None);
        if r.0 != 0 {
            crate::win::log(&format!("ETW: DNS-Ereignisse ließen sich nicht abonnieren (Fehler {}), Hostnamen nur per Rückwärtsauflösung", r.0));
        }
    }
    std::thread::Builder::new()
        .name("etw".into())
        .spawn(|| unsafe {
            let mut name: Vec<u16> = crate::win::wide(SESSION);
            let mut log = EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_mut_ptr()), ..Default::default() };
            log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            log.Anonymous2.EventRecordCallback = Some(on_event);
            let h = OpenTraceW(&mut log);
            if h.Value == u64::MAX {
                crate::win::log("ETW: OpenTrace fehlgeschlagen");
                return;
            }
            let _ = ProcessTrace(&[h], None, None);
            let _ = CloseTrace(h);
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Default)]
struct AppStat {
    rx: u64,
    tx: u64,
    rx_total: u64,
    tx_total: u64,
    history: std::collections::VecDeque<u64>,
    display: String,
    idle: u32,
}

static STATS: Mutex<Option<HashMap<String, AppStat>>> = Mutex::new(None);

/// Einmal pro Sekunde aufrufen: Sekundenwerte übernehmen, Verlauf weiterschieben. Liefert die Werte der Sekunde
/// für Statistik und Verhaltens-Erkennung.
pub fn tick() -> Tick {
    let current = CURRENT.lock().unwrap().take().unwrap_or_default();
    let mut per_app: HashMap<String, ([u64; 4], String)> = HashMap::new();
    for (pid, v) in current.pids {
        let path = PIDS.get(pid);
        let e = per_app.entry(paths::normalize(&path)).or_insert(([0; 4], path));
        for i in 0..4 {
            e.0[i] += v[i];
        }
    }
    let mut out = Tick {
        remotes: current.remotes.into_iter().map(|(ip, (rx, tx))| (ip, rx, tx)).collect(),
        connects: current.connects.into_iter().map(|(pid, ip, port)| (PIDS.get(pid), pid, ip, port)).collect(),
        ..Default::default()
    };
    let mut g = STATS.lock().unwrap();
    let stats = g.get_or_insert_with(HashMap::new);
    for s in stats.values_mut() {
        s.rx = 0;
        s.tx = 0;
    }
    for (key, (v, display)) in per_app {
        let s = stats.entry(key).or_default();
        s.rx = v[0];
        s.tx = v[1];
        s.rx_total += v[0];
        s.tx_total += v[1];
        s.display = display.clone();
        out.apps.push((display, v));
    }
    stats.retain(|_, s| {
        s.history.push_back(s.rx + s.tx);
        while s.history.len() > HISTORY {
            s.history.pop_front();
        }
        s.idle = if s.rx + s.tx == 0 { s.idle + 1 } else { 0 };
        // Nach 10 Minuten ohne Verkehr vergessen
        s.idle < 600
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for a in ["8.8.8.8", "2a00:1450::1", "::ffff:8.8.8.8"] {
            assert!(is_public(&a.parse().unwrap()), "{a}");
        }
        for a in ["192.168.2.1", "10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.251", "255.255.255.255", "fe80::1", "fd00::1", "::1", "ff02::fb", "::ffff:192.168.0.1"] {
            assert!(!is_public(&a.parse().unwrap()), "{a}");
        }
    }
}

pub fn snapshot() -> Vec<Traffic> {
    let g = STATS.lock().unwrap();
    let Some(stats) = g.as_ref() else { return Vec::new() };
    let mut v: Vec<Traffic> = stats
        .values()
        .map(|s| {
            let mut history: Vec<u64> = vec![0; HISTORY.saturating_sub(s.history.len())];
            history.extend(s.history.iter().copied());
            Traffic { app: s.display.clone(), rx: s.rx, tx: s.tx, rx_total: s.rx_total, tx_total: s.tx_total, history }
        })
        .collect();
    v.sort_by(|a, b| (b.rx + b.tx).cmp(&(a.rx + a.tx)).then((b.rx_total + b.tx_total).cmp(&(a.rx_total + a.tx_total))));
    v
}
