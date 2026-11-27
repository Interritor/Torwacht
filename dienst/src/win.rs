//! Kleine Windows-Helfer: Pfade, Prozesse, Dienste, Zeit.

use std::collections::HashMap;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn now_s() -> i64 {
    now_ms() / 1000
}

/// Startzeitpunkt von Windows (Unix-Sekunden, auf 10 s gerundet) – kennzeichnet „bis zum Neustart“-Regeln.
pub fn boot_id() -> i64 {
    let up = unsafe { GetTickCount64() } as i64 / 1000;
    ((now_s() - up) / 10) * 10
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// `%VAR%` mit den echten Werten des Dienstes auflösen.
pub fn expand_env(p: &str) -> String {
    if !p.contains('%') {
        return p.to_string();
    }
    let src = HSTRING::from(p);
    let mut buf = vec![0u16; 2048];
    let n = unsafe { ExpandEnvironmentStringsW(&src, Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return p.to_string();
    }
    from_wide(&buf)
}

pub fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// Existiert die Programmdatei (Umgebungsvariablen aufgelöst)?
pub fn file_exists(p: &str) -> bool {
    std::path::Path::new(&expand_env(p)).is_file()
}

/// Zuordnung Gerät → Laufwerk (`\Device\HarddiskVolume3` → `C:`).
pub fn volumes() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut buf = vec![0u16; 512];
    let n = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    for drive in String::from_utf16_lossy(&buf[..n.min(buf.len())]).split('\0').filter(|d| !d.is_empty()) {
        let letter = drive.trim_end_matches('\\').to_string();
        let mut target = vec![0u16; 1024];
        let len = unsafe { QueryDosDeviceW(&HSTRING::from(letter.as_str()), Some(&mut target)) };
        if len > 0 {
            out.push((from_wide(&target), letter));
        }
    }
    // Längere Gerätenamen zuerst, damit Volume30 nicht als Volume3 erkannt wird
    out.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    out
}

/// Programmpfad eines Prozesses.
pub fn process_path(pid: u32) -> Option<String> {
    match pid {
        0 => return Some("Leerlauf".into()),
        4 => return Some("System".into()),
        _ => {}
    }
    unsafe {
        let h: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = CloseHandle(h);
        r.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Laufende Dienste je Prozess-ID (für svchost).
pub fn services_by_pid() -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else {
            return map;
        };
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let _ = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, None, &mut needed, &mut count, Some(&mut resume), PCWSTR::null());
        let mut buf = vec![0u8; needed as usize + 4096];
        resume = 0;
        if EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, Some(&mut buf), &mut needed, &mut count, Some(&mut resume), PCWSTR::null()).is_ok() {
            let items = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
            for it in items {
                let name = it.lpServiceName.to_string().unwrap_or_default();
                map.entry(it.ServiceStatusProcess.dwProcessId).or_default().push(name);
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    for v in map.values_mut() {
        v.sort();
    }
    map
}

/// Läuft ein Dienst?
pub fn service_running(name: &str) -> bool {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let mut running = false;
        if let Ok(svc) = OpenServiceW(scm, &HSTRING::from(name), SERVICE_QUERY_STATUS) {
            let mut st = SERVICE_STATUS::default();
            if QueryServiceStatus(svc, &mut st).is_ok() {
                running = st.dwCurrentState == SERVICE_RUNNING;
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
        running
    }
}

/// Programmdatenordner (`C:\ProgramData\Torwacht`).
pub fn data_dir() -> std::path::PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let p = std::path::Path::new(&base).join("Torwacht");
    let _ = std::fs::create_dir_all(&p);
    p
}

/// Zeile ins Dienstprotokoll (`C:\ProgramData\Torwacht\dienst.log`, wird bei 2 MB gekürzt).
pub fn log(msg: &str) {
    use std::io::Write;
    let path = data_dir().join("dienst.log");
    if std::fs::metadata(&path).map(|m| m.len() > 2_000_000).unwrap_or(false) {
        let _ = std::fs::rename(&path, data_dir().join("dienst.old.log"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {msg}", local_stamp());
    }
    if std::env::var_os("TORWACHT_CONSOLE").is_some() {
        eprintln!("{msg}");
    }
}

fn local_stamp() -> String {
    // Für das Protokoll genügt UTC mit Kennzeichnung.
    let s = now_s();
    let days = s.div_euclid(86_400);
    let secs = s.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Versatz der Ortszeit gegenüber UTC in Sekunden (inkl. Sommerzeit).
pub fn utc_offset_s() -> i64 {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz = TIME_ZONE_INFORMATION::default();
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    let bias = tz.Bias + match id {
        1 => tz.StandardBias,
        2 => tz.DaylightBias,
        _ => 0,
    };
    -(bias as i64) * 60
}

/// Laufende Tagesnummer in Ortszeit (für die Tagesstatistik).
pub fn local_day() -> i64 {
    (now_s() + utc_offset_s()).div_euclid(86_400)
}

/// Ist die Windows-Anzeigesprache des Systems Deutsch?
pub fn system_is_german() -> bool {
    unsafe { (windows::Win32::Globalization::GetSystemDefaultUILanguage() & 0x3ff) == 0x07 }
}

/// Sprache der Meldungen aus der Einstellung übernehmen (`auto` = Systemsprache).
pub fn apply_language(setting: &str) {
    torwacht_core::l10n::set_english(torwacht_core::l10n::wants_english(setting, system_is_german()));
}
