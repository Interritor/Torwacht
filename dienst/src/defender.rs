//! Einzelne Datei mit Microsoft Defender prüfen (`MpCmdRun.exe -Scan -ScanType 3`), ohne etwas zu löschen.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use torwacht_core::model::DefenderResult;
use torwacht_core::l10n::t;
use torwacht_core::tx;

use crate::win;

/// Neueste `MpCmdRun.exe`: zuerst die laufend aktualisierte Plattform, sonst die mitgelieferte.
fn mpcmdrun() -> Option<PathBuf> {
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    let platform = PathBuf::from(pd).join(r"Microsoft\Windows Defender\Platform");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&platform).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.join("MpCmdRun.exe").is_file()).collect();
    // Ordnernamen sind Versionen wie 4.18.25010.11-0 – numerisch vergleichen
    versions.sort_by_key(|p| {
        p.file_name()
            .map(|n| n.to_string_lossy().split(['.', '-']).map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>())
            .unwrap_or_default()
    });
    if let Some(v) = versions.pop() {
        return Some(v.join("MpCmdRun.exe"));
    }
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    Some(PathBuf::from(pf).join(r"Windows Defender\MpCmdRun.exe")).filter(|p| p.is_file())
}

pub fn scan(path: &str) -> Result<DefenderResult, String> {
    let full = win::expand_env(path);
    if !std::path::Path::new(&full).is_file() {
        return Err(t("Die Datei existiert nicht (mehr).", "The file no longer exists.").into());
    }
    let exe = mpcmdrun().ok_or(t("Microsoft Defender wurde nicht gefunden.", "Microsoft Defender was not found."))?;
    const NO_WINDOW: u32 = 0x0800_0000;
    // Pfad als eigenes Argument – keine Shell, also keine Einschleusung über Dateinamen möglich.
    let out = std::process::Command::new(&exe)
        .args(["-Scan", "-ScanType", "3", "-File"])
        .arg(&full)
        .arg("-DisableRemediation")
        .creation_flags(NO_WINDOW)
        .output()
        .map_err(|e| tx!("Defender ließ sich nicht starten: {e}", "Defender could not be started: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let tail: String = text.lines().map(str::trim).filter(|l| !l.is_empty()).rev().take(4).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
    win::log(&format!("Defender-Prüfung {full}: Exitcode {:?}", out.status.code()));
    Ok(match out.status.code() {
        Some(0) => DefenderResult { clean: true, threat: false, message: t("Microsoft Defender hat keine Bedrohung gefunden.", "Microsoft Defender found no threat.").into() },
        Some(2) => DefenderResult { clean: false, threat: true, message: tx!("Microsoft Defender hat eine Bedrohung gefunden.\n{tail}", "Microsoft Defender found a threat.\n{tail}") },
        code => DefenderResult {
            clean: false,
            threat: false,
            message: tx!(
                "Die Prüfung war nicht möglich (Code {}). Ist ein anderer Virenschutz aktiv, ist Defender oft abgeschaltet.\n{tail}",
                "The scan was not possible (code {}). If another antivirus is active, Defender is often turned off.\n{tail}",
                code.map(|c| c.to_string()).unwrap_or_else(|| "?".into())
            ),
        },
    })
}
