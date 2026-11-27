//! Länder-Datenbank laden: DB-IP „IP to Country Lite“ (CC BY 4.0, https://db-ip.com), monatlich neu.
//!
//! Die gepackte CSV (~5 MB) wird beim Laden direkt in die kompakte Form gebracht und als
//! `C:\ProgramData\Torwacht\geo\geo.bin` zwischengespeichert – beim nächsten Start ist sie sofort da.

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::io::BufReader;
use std::path::PathBuf;
use torwacht_core::geo::GeoDb;

use crate::{blocklists, win};

/// Erneut versuchen frühestens nach 6 Stunden (Fehler oder neue Monatsdatei noch nicht da).
const RETRY_MS: i64 = 6 * 3600 * 1000;
const MAX_BYTES: usize = 48 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct State {
    /// Monat der geladenen Datenbank („2026-11“).
    pub month: Option<String>,
    pub updated: Option<i64>,
    pub attempt: i64,
    pub entries: usize,
    pub error: Option<String>,
}

fn dir() -> PathBuf {
    win::data_dir().join("geo")
}

pub fn load_state() -> State {
    std::fs::read(dir().join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_state(s: &State) {
    let _ = std::fs::create_dir_all(dir());
    if let Ok(b) = serde_json::to_vec_pretty(s) {
        let _ = std::fs::write(dir().join("state.json"), b);
    }
}

pub fn load_cached() -> Option<GeoDb> {
    let bytes = std::fs::read(dir().join("geo.bin")).ok()?;
    let db = GeoDb::from_bytes(&bytes)?;
    // Älteres, größeres Format einmalig im neuen ablegen
    if db.to_bytes().len() != bytes.len() {
        save_cached(&db);
    }
    Some(db)
}

fn save_cached(db: &GeoDb) {
    let _ = std::fs::create_dir_all(dir());
    let tmp = dir().join("geo.tmp");
    if std::fs::write(&tmp, db.to_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, dir().join("geo.bin"));
    }
}


/// Jahr und Monat (UTC) zu Unix-Tagen – Umkehrung von `days_from_civil` (H. Hinnant).
fn civil(days: i64) -> (i64, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m)
}

/// Dieser und der vorige Monat als „JJJJ-MM“ (die neue Monatsdatei erscheint erst einige Tage nach Monatsbeginn).
pub fn months(now_s: i64) -> [String; 2] {
    let (y, m) = civil(now_s.div_euclid(86_400));
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

/// Muss neu geladen werden?
pub fn due(st: &State, have_db: bool, now_ms: i64) -> bool {
    let current = &months(now_ms / 1000)[0];
    if have_db && st.month.as_deref() == Some(current.as_str()) {
        return false;
    }
    !have_db && st.attempt == 0 || now_ms - st.attempt > RETRY_MS
}

/// Aktuelle (sonst vorige) Monatsdatei laden, entpacken und einlesen.
pub fn download(now_s: i64) -> Result<(GeoDb, String), String> {
    let mut last_err = String::new();
    for month in months(now_s) {
        let url = format!("https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz");
        match blocklists::get_bytes(&url, MAX_BYTES) {
            Ok(gz) => {
                let db = GeoDb::parse_csv(BufReader::new(GzDecoder::new(&gz[..])));
                if db.len() < 1000 {
                    return Err(torwacht_core::tx!("Länder-Datenbank {month} unvollständig ({} Einträge)", "Country database {month} incomplete ({} entries)", db.len()));
                }
                save_cached(&db);
                return Ok((db, month));
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_names() {
        // 2026-11-27 12:00 UTC
        assert_eq!(months(1_795_780_800), ["2026-11".to_string(), "2026-10".to_string()]);
        // 2026-01-03 → Vormonat im alten Jahr
        assert_eq!(months(1_767_398_400), ["2026-01".to_string(), "2025-12".to_string()]);
    }

    #[test]
    fn due_rules() {
        let now = 1_795_780_800_000;
        let fresh = State { month: Some("2026-11".into()), attempt: now - 1000, ..Default::default() };
        assert!(!due(&fresh, true, now));
        let old = State { month: Some("2026-10".into()), attempt: now - 1000, ..Default::default() };
        assert!(!due(&old, true, now)); // gerade erst versucht
        assert!(due(&State { attempt: now - RETRY_MS - 1, ..old }, true, now));
        assert!(due(&State::default(), false, now));
    }
}
