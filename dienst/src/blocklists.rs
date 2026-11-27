//! Blocklisten laden (WinHTTP, nutzt Proxy und Zertifikate von Windows) und auf der Platte zwischenspeichern.
//!
//! Zwischenspeicher: `C:\ProgramData\Torwacht\blocklists\<kennung>.txt`, Zustand in `blocklists\state.json`.
//! So stehen die Listen nach einem Neustart sofort wieder bereit, auch ohne Internet.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use torwacht_core::blocklist::{self, SOURCES};
use torwacht_core::model::{BlocklistInfo, Settings};
use torwacht_core::l10n::t;
use torwacht_core::tx;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Networking::WinHttp::*;

use crate::win;

/// Höchstgröße einer Liste (Spamhaus DROP hat ~50 KB).
const MAX_BYTES: usize = 16 * 1024 * 1024;
/// Listen werden einmal täglich erneuert.
pub const REFRESH_MS: i64 = 24 * 3600 * 1000;
/// Nach einem Fehler frühestens nach einer Stunde erneut versuchen.
pub const RETRY_MS: i64 = 3600 * 1000;

/// Eine Liste, wie der Dienst sie lädt.
#[derive(Debug, Clone)]
pub struct Wanted {
    pub id: String,
    pub name: String,
    pub about: String,
    pub urls: Vec<String>,
    pub custom: bool,
}

/// Alle Listen laut Einstellungen (eingebaute + eigene), jeweils mit „aktiv“.
pub fn wanted(s: &Settings) -> Vec<(Wanted, bool)> {
    let mut out: Vec<(Wanted, bool)> = SOURCES
        .iter()
        .map(|src| {
            (
                Wanted { id: src.id.into(), name: src.name.into(), about: t(src.about, src.about_en).into(), urls: src.urls.iter().map(|u| u.to_string()).collect(), custom: false },
                s.blocklist_sources.iter().any(|x| x == src.id),
            )
        })
        .collect();
    for url in s.blocklist_urls.iter().map(|u| u.trim()).filter(|u| !u.is_empty()) {
        out.push((
            Wanted { id: blocklist::custom_id(url), name: blocklist::custom_name(url), about: t("Eigene Liste", "Custom list").into(), urls: vec![url.to_string()], custom: true },
            true,
        ));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ListState {
    pub updated: Option<i64>,
    pub attempt: i64,
    pub entries: usize,
    pub skipped: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct State {
    pub lists: HashMap<String, ListState>,
}

fn dir() -> PathBuf {
    win::data_dir().join("blocklists")
}

fn cache_path(id: &str) -> PathBuf {
    dir().join(format!("{}.txt", id.replace(':', "-")))
}

pub fn load_state() -> State {
    std::fs::read(dir().join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_state(s: &State) {
    let _ = std::fs::create_dir_all(dir());
    if let Ok(b) = serde_json::to_vec_pretty(s) {
        let tmp = dir().join("state.tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(&tmp, dir().join("state.json"));
        }
    }
}

pub fn read_cache(id: &str) -> Option<String> {
    std::fs::read_to_string(cache_path(id)).ok()
}

pub fn write_cache(id: &str, text: &str) {
    let _ = std::fs::create_dir_all(dir());
    let tmp = cache_path(id).with_extension("tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, cache_path(id));
    }
}

/// Zwischengespeicherte Listen, die nicht mehr gebraucht werden, löschen.
pub fn prune_cache(keep: &[String]) {
    let Ok(rd) = std::fs::read_dir(dir()) else { return };
    let keep: Vec<String> = keep.iter().map(|id| format!("{}.txt", id.replace(':', "-"))).collect();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.ends_with(".txt") && !keep.contains(&name) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Muss die Liste (neu) geladen werden?
pub fn due(st: Option<&ListState>, now: i64, cached: bool) -> bool {
    let Some(s) = st else { return true };
    if s.error.is_some() && now - s.attempt < RETRY_MS {
        return false; // gerade erst gescheitert
    }
    !cached || s.updated.is_none_or(|u| now - u > REFRESH_MS)
}

pub fn info(w: &Wanted, enabled: bool, st: Option<&ListState>) -> BlocklistInfo {
    BlocklistInfo {
        id: w.id.clone(),
        name: w.name.clone(),
        about: w.about.clone(),
        urls: w.urls.clone(),
        enabled,
        custom: w.custom,
        entries: st.map(|s| s.entries).unwrap_or(0),
        skipped: st.map(|s| s.skipped).unwrap_or(0),
        updated: st.and_then(|s| s.updated),
        error: st.and_then(|s| s.error.clone()),
    }
}

// ───────────────────────────── HTTP ─────────────────────────────

struct H(*mut core::ffi::c_void);
impl Drop for H {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn last_error(what: &str) -> String {
    let e = windows::core::Error::from_thread();
    let code = e.code().0 as u32 & 0xFFFF;
    let hint = match code {
        12002 => t("Zeitüberschreitung", "Timeout"),
        12007 => t("Name nicht auflösbar", "Name could not be resolved"),
        12029 => t("Verbindung fehlgeschlagen (blockiert oder offline?)", "Connection failed (blocked or offline?)"),
        12030 => t("Verbindung abgebrochen", "Connection aborted"),
        12175 | 12045 | 12057 => t("Zertifikat ungültig", "Invalid certificate"),
        _ => "",
    };
    if hint.is_empty() {
        tx!("{what}: Fehler {code}", "{what}: error {code}")
    } else {
        format!("{what}: {hint} ({code})")
    }
}

/// Datei per HTTPS (oder HTTP) als Text laden.
pub fn get(url: &str) -> Result<String, String> {
    get_bytes(url, MAX_BYTES).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Datei per HTTPS (oder HTTP) laden, höchstens `max` Bytes.
pub fn get_bytes(url: &str, max: usize) -> Result<Vec<u8>, String> {
    let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(t("Nur http:// und https:// werden unterstützt", "Only http:// and https:// are supported").into());
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !hostport.starts_with('[') => (h, p.parse::<u16>().map_err(|_| t("Ungültiger Port in der URL", "Invalid port in the URL"))?),
        _ => (hostport, if secure { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(t("URL ohne Rechnernamen", "URL without host name").into());
    }
    unsafe {
        let agent = HSTRING::from(format!("Torwacht/{}", env!("CARGO_PKG_VERSION")));
        let session = H(WinHttpOpen(&agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0));
        if session.0.is_null() {
            return Err(last_error("WinHTTP"));
        }
        let _ = WinHttpSetTimeouts(session.0, 15_000, 15_000, 20_000, 30_000);
        let conn = H(WinHttpConnect(session.0, &HSTRING::from(host), port, 0));
        if conn.0.is_null() {
            return Err(last_error(t("Verbinden", "Connect")));
        }
        let flags = if secure { WINHTTP_FLAG_SECURE } else { WINHTTP_OPEN_REQUEST_FLAGS(0) };
        let req = H(WinHttpOpenRequest(conn.0, &HSTRING::from("GET"), &HSTRING::from(path), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), flags));
        if req.0.is_null() {
            return Err(last_error(t("Anfrage", "Request")));
        }
        WinHttpSendRequest(req.0, None, None, 0, 0, 0).map_err(|_| last_error(t("Senden", "Send")))?;
        WinHttpReceiveResponse(req.0, std::ptr::null_mut()).map_err(|_| last_error(t("Antwort", "Response")))?;
        let mut status = 0u32;
        let mut len = 4u32;
        let mut index = 0u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as _),
            &mut len,
            &mut index,
        )
        .map_err(|_| last_error(t("Antwort", "Response")))?;
        if status != 200 {
            return Err(tx!("Server antwortet mit {status}", "Server responded with {status}"));
        }
        let mut body: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            WinHttpReadData(req.0, buf.as_mut_ptr() as _, buf.len() as u32, &mut read).map_err(|_| last_error(t("Lesen", "Read")))?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() > max {
                return Err(tx!("Datei ist zu groß (über {} MB)", "File is too large (over {} MB)", max / (1024 * 1024)));
            }
        }
        Ok(body)
    }
}

/// Alle URLs einer Liste laden und aneinanderhängen.
pub fn fetch(w: &Wanted) -> Result<String, String> {
    let mut text = String::new();
    for url in &w.urls {
        text.push_str(&get(url).map_err(|e| if w.urls.len() > 1 { format!("{e} ({url})") } else { e })?);
        text.push('\n');
    }
    Ok(text)
}
