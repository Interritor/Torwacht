//! Schnappschüsse der kompletten Firewall-Konfiguration über `netsh advfirewall export/import` (.wfw).

use std::path::PathBuf;
use torwacht_core::model::Snapshot;

use crate::win;

const KEEP_AUTOMATIC: usize = 30;

fn dir() -> PathBuf {
    let d = win::data_dir().join("snapshots");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn netsh(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("netsh.exe").args(args).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(if text.is_empty() { torwacht_core::l10n::t("netsh meldet einen Fehler", "netsh reported an error").into() } else { text })
    }
}

pub fn list() -> Vec<Snapshot> {
    let mut v: Vec<Snapshot> = std::fs::read_dir(dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice::<Snapshot>(&std::fs::read(e.path()).ok()?).ok())
        .filter(|s| dir().join(format!("{}.wfw", s.id)).is_file())
        .collect();
    v.sort_by(|a, b| b.time.cmp(&a.time));
    v
}

pub fn create(label: &str, automatic: bool, rules: usize) -> Result<Snapshot, String> {
    let time = win::now_ms();
    let id = format!("{time}-{}", if automatic { "auto" } else { "hand" });
    let file = dir().join(format!("{id}.wfw"));
    netsh(&["advfirewall", "export", &file.to_string_lossy()])?;
    let snap = Snapshot { id: id.clone(), time, label: label.trim().to_string(), automatic, rules };
    std::fs::write(dir().join(format!("{id}.json")), serde_json::to_vec_pretty(&snap).unwrap_or_default()).map_err(|e| e.to_string())?;
    prune();
    Ok(snap)
}

pub fn restore(id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(torwacht_core::l10n::t("Ungültiger Schnappschuss", "Invalid snapshot").into());
    }
    let file = dir().join(format!("{id}.wfw"));
    if !file.is_file() {
        return Err(torwacht_core::l10n::t("Schnappschuss nicht gefunden", "Snapshot not found").into());
    }
    netsh(&["advfirewall", "import", &file.to_string_lossy()])
}

pub fn delete(id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err(torwacht_core::l10n::t("Ungültiger Schnappschuss", "Invalid snapshot").into());
    }
    let _ = std::fs::remove_file(dir().join(format!("{id}.wfw")));
    let _ = std::fs::remove_file(dir().join(format!("{id}.json")));
    Ok(())
}

/// Nur die letzten automatischen Schnappschüsse behalten (von Hand angelegte bleiben).
fn prune() {
    let autos: Vec<Snapshot> = list().into_iter().filter(|s| s.automatic).collect();
    for s in autos.into_iter().skip(KEEP_AUTOMATIC) {
        let _ = delete(&s.id);
    }
}
