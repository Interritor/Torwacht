//! Verdachts-Hinweise: Merkmale, die bei Programmen mit Netzwerkzugriff auf Schadsoftware hindeuten.
//!
//! Bewertet wird nur, was ohne Internet und ohne Dateiinhalt feststellbar ist: Ort, Name und Signatur.
//! Ein Hinweis ist kein Beweis – deshalb entscheidet bei „Warnung“ weiterhin der Nutzer, nur „Gefahr“
//! (getarnte Systemprogramme) wird auf Wunsch sofort blockiert.

use crate::model::Signature;
use crate::paths;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    #[default]
    None,
    Warn,
    Danger,
}

/// Ein einzelnes verdächtiges Merkmal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", rename_all_fields = "camelCase")]
pub enum Flag {
    /// Trägt den Namen eines Windows-Systemprogramms, liegt aber woanders (z. B. `C:\Users\…\svchost.exe`).
    Masquerade { name: String, expected: String },
    /// Name sieht einem Systemprogramm zum Verwechseln ähnlich (z. B. `scvhost.exe`, `svch0st.exe`).
    Lookalike { like: String },
    /// Windows-Werkzeug, das Angreifer gern missbrauchen, um Schadcode nachzuladen.
    Lolbin { name: String },
    /// Nicht (gültig) signiert und an einem Ort, an den jedes Programm schreiben kann.
    UnsignedUserDir { place: String },
    /// Datei im Windows-Ordner ohne gültige Signatur.
    UnsignedSystemFile,
    /// Signatur vorhanden, aber ungültig (Datei verändert oder Zertifikat gesperrt).
    BadSignature { signer: String },
}

impl Flag {
    pub fn text(&self) -> String {
        match self {
            Flag::Masquerade { name, expected } => crate::tx!("Trägt den Namen des Windows-Programms {name}, liegt aber nicht in {expected} – typische Tarnung von Schadsoftware.", "Uses the name of the Windows program {name} but is not located in {expected} – a typical malware disguise."),
            Flag::Lookalike { like } => crate::tx!("Der Name ähnelt dem Windows-Programm {like} zum Verwechseln.", "The name is confusingly similar to the Windows program {like}."),
            Flag::Lolbin { name } => crate::tx!("{name} ist ein Windows-Werkzeug, das Angreifer oft missbrauchen, um Schadcode aus dem Internet nachzuladen.", "{name} is a Windows tool that attackers often abuse to download malicious code from the internet."),
            Flag::UnsignedUserDir { place } => {
                let place = place_label(place);
                crate::tx!("Nicht signiert und gestartet aus „{place}“ – dort landen Downloads und Schadsoftware gleichermaßen.", "Not signed and started from “{place}” – where downloads and malware alike end up.")
            },
            Flag::UnsignedSystemFile => crate::l10n::t("Liegt im Windows-Ordner, hat aber keine gültige Signatur.", "Located in the Windows folder but has no valid signature.").into(),
            Flag::BadSignature { signer } => crate::tx!("Die Signatur von „{signer}“ ist ungültig – die Datei wurde womöglich verändert.", "The signature from “{signer}” is invalid – the file may have been tampered with."),
        }
    }
}

/// Gesamturteil zu einem Programm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Assessment {
    pub level: Level,
    pub flags: Vec<Flag>,
    /// Lesbare Begründungen (für Oberfläche und Benachrichtigungen).
    pub reasons: Vec<String>,
}

impl Assessment {
    pub fn is_suspicious(&self) -> bool {
        self.level > Level::None
    }
    pub fn summary(&self) -> String {
        self.flags.first().map(Flag::text).or_else(|| self.reasons.first().cloned()).unwrap_or_default()
    }
}

/// Windows-Systemprogramme und wo sie hingehören. `root` = darf direkt im Windows-Ordner liegen.
const SYSTEM_BINARIES: &[(&str, bool)] = &[
    ("svchost.exe", false),
    ("lsass.exe", false),
    ("csrss.exe", false),
    ("winlogon.exe", false),
    ("services.exe", false),
    ("smss.exe", false),
    ("wininit.exe", false),
    ("taskhostw.exe", false),
    ("dllhost.exe", false),
    ("rundll32.exe", false),
    ("conhost.exe", false),
    ("spoolsv.exe", false),
    ("runtimebroker.exe", false),
    ("sihost.exe", false),
    ("ctfmon.exe", false),
    ("dwm.exe", false),
    ("wuauclt.exe", false),
    ("searchindexer.exe", false),
    ("searchprotocolhost.exe", false),
    ("fontdrvhost.exe", false),
    ("audiodg.exe", false),
    ("wmiprvse.exe", false),
    ("msiexec.exe", false),
    ("cmd.exe", false),
    ("powershell.exe", false),
    ("regsvr32.exe", false),
    ("mshta.exe", false),
    ("certutil.exe", false),
    ("wscript.exe", false),
    ("cscript.exe", false),
    ("taskmgr.exe", false),
    ("mmc.exe", false),
    ("consent.exe", false),
    ("userinit.exe", false),
    ("lsaiso.exe", false),
    ("explorer.exe", true),
    ("regedit.exe", true),
    ("notepad.exe", true),
    ("hh.exe", true),
    ("splwow64.exe", true),
];

/// Windows-Werkzeuge, mit denen Angreifer gern Schadcode nachladen („Living off the Land“).
const LOLBINS: &[&str] = &[
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "certutil.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "wscript.exe",
    "cscript.exe",
    "msbuild.exe",
    "installutil.exe",
    "cmstp.exe",
    "regasm.exe",
    "regsvcs.exe",
    "wmic.exe",
    "msdt.exe",
    "hh.exe",
];

/// Ist das ein Werkzeug, das nie automatisch (z. B. als „Windows-Programm“) freigegeben werden sollte?
pub fn is_lolbin(path: &str) -> bool {
    LOLBINS.contains(&paths::file_name(path).to_lowercase().as_str())
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Ziffern, die als Buchstaben getarnt werden (svch0st, 1sass).
fn deleet(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            _ => c,
        })
        .collect()
}

/// Systemprogramm, dem `name` zum Verwechseln ähnlich sieht (aber nicht gleicht).
fn lookalike(name: &str) -> Option<&'static str> {
    let stem = name.strip_suffix(".exe")?;
    // Gewöhnliche Wörter, die zufällig nah an einem Systemnamen liegen
    const COMMON: &[&str] = &["service", "server", "servers", "session", "console", "wininet"];
    if stem.len() < 5 || COMMON.contains(&stem) {
        return None;
    }
    for (sys, _) in SYSTEM_BINARIES {
        let sys_stem = sys.trim_end_matches(".exe");
        if sys_stem.len() < 5 || stem == sys_stem {
            continue;
        }
        if deleet(stem) == sys_stem {
            return Some(sys);
        }
        // Ein vertauschter, fehlender oder zusätzlicher Buchstabe – bei längeren Namen auch zwei
        let max = if sys_stem.len() >= 9 { 2 } else { 1 };
        if levenshtein(stem, sys_stem) <= max || is_swap(stem, sys_stem) {
            return Some(sys);
        }
    }
    None
}

/// Zwei benachbarte Buchstaben vertauscht (scvhost ↔ svchost).
fn is_swap(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len() != b.len() {
        return false;
    }
    let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    diff.len() == 2 && diff[1] == diff[0] + 1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]]
}

/// Orte, an die jedes Programm ohne Adminrechte schreiben kann – spezifischere zuerst.
/// Ort für Texte in der aktuellen Sprache (die Kennung selbst bleibt deutsch, die Oberfläche übersetzt sie auch).
fn place_label(place: &str) -> &str {
    if !crate::l10n::english() {
        return place;
    }
    match place {
        "Papierkorb" => "Recycle Bin",
        "Temp-Ordner" => "Temp folder",
        "Öffentlicher Benutzerordner" => "Public user folder",
        other => other,
    }
}

fn user_place(norm: &str) -> Option<(&'static str, bool)> {
    const PLACES: &[(&str, &str, bool)] = &[
        (r"\$recycle.bin\", "Papierkorb", true),
        (r"\appdata\local\temp\", "Temp-Ordner", false),
        (r"\windows\temp\", "Temp-Ordner", false),
        (r"\downloads\", "Downloads", false),
        (r"\users\public\", "Öffentlicher Benutzerordner", false),
        (r"\appdata\", "AppData", false),
        (r"c:\programdata\", "ProgramData", false),
    ];
    PLACES.iter().find(|(p, _, _)| norm.contains(p) || norm.starts_with(p)).map(|(_, l, d)| (*l, *d))
}

fn is_microsoft(sig: &Signature) -> bool {
    sig.valid && sig.signer.as_deref().is_some_and(crate::prompt::is_microsoft_signer)
}

/// WinVerifyTrust-Codes, die auf eine veränderte oder bewusst gesperrte Datei hindeuten.
pub const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
pub const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
pub const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;

/// Signatur nachweislich manipuliert oder gesperrt?
fn tampered(sig: &Signature) -> bool {
    sig.signer.is_some() && matches!(sig.status, TRUST_E_BAD_DIGEST | CERT_E_REVOKED | TRUST_E_EXPLICIT_DISTRUST)
}

/// Signiert – auch wenn Windows die Zertifikatskette gerade nicht prüfen konnte (offline, abgelaufenes Zwischenzertifikat).
/// Solche Dateien gelten nicht als „unsigniert“; nur nachweislich veränderte schon.
fn signed(sig: &Signature) -> bool {
    sig.valid || (sig.signer.is_some() && !tampered(sig))
}

/// Programm bewerten. `system_root` = `%SystemRoot%` (z. B. `C:\Windows`).
pub fn assess(path: &str, sig: &Signature, system_root: &str) -> Assessment {
    let mut a = Assessment::default();
    if paths::is_pseudo(path) {
        return a;
    }
    let norm = paths::normalize(path);
    let root = paths::normalize(system_root).trim_end_matches('\\').to_string();
    let name = paths::file_name(&norm).to_string();
    let add = |a: &mut Assessment, f: Flag, level: Level| {
        a.reasons.push(f.text());
        a.flags.push(f);
        a.level = a.level.max(level);
    };

    // 1. Getarnte Systemprogramme
    if let Some((sys, root_ok)) = SYSTEM_BINARIES.iter().find(|(n, _)| *n == name) {
        let in_sys = [r"\system32\", r"\syswow64\", r"\winsxs\", r"\systemapps\"]
            .iter()
            .any(|d| norm.starts_with(&format!("{root}{d}")));
        let in_root = norm.rsplit_once('\\').map(|(dir, _)| dir) == Some(root.as_str());
        if !(in_sys || (*root_ok && in_root)) {
            let expected = if *root_ok { format!("{system_root} oder System32") } else { format!(r"{system_root}\System32") };
            let level = if is_microsoft(sig) { Level::Warn } else { Level::Danger };
            add(&mut a, Flag::Masquerade { name: sys.to_string(), expected }, level);
        }
    } else if let Some(like) = lookalike(&name) {
        // 2. Zum Verwechseln ähnliche Namen
        add(&mut a, Flag::Lookalike { like: like.to_string() }, if sig.valid { Level::Warn } else { Level::Danger });
    }

    // 3. Missbrauchte Windows-Werkzeuge
    if LOLBINS.contains(&name.as_str()) {
        add(&mut a, Flag::Lolbin { name: name.clone() }, Level::Warn);
    }

    // 4. Unsigniert aus Benutzerordnern
    if !signed(sig) {
        if let Some((place, danger)) = user_place(&norm) {
            add(&mut a, Flag::UnsignedUserDir { place: place.into() }, if danger { Level::Danger } else { Level::Warn });
        } else if paths::in_windows_dir(path, system_root) && name.ends_with(".exe") && !a.flags.iter().any(|f| matches!(f, Flag::Masquerade { .. })) {
            add(&mut a, Flag::UnsignedSystemFile, Level::Warn);
        }
    }
    // 5. Nachweislich veränderte oder gesperrte Signatur
    if tampered(sig) {
        add(&mut a, Flag::BadSignature { signer: sig.signer.clone().unwrap_or_default() }, Level::Warn);
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\Windows";

    fn signed(by: &str) -> Signature {
        Signature { valid: true, signer: Some(by.into()), catalog: false, status: 0 }
    }
    fn unsigned() -> Signature {
        Signature::default()
    }

    #[test]
    fn real_system_programs_are_fine() {
        for p in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\SysWOW64\rundll32.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\WinSxS\amd64_x\notepad.exe",
        ] {
            let a = assess(p, &signed("Microsoft Windows"), ROOT);
            assert!(!a.flags.iter().any(|f| matches!(f, Flag::Masquerade { .. })), "{p}: {:?}", a.flags);
        }
        let a = assess(r"C:\Windows\System32\svchost.exe", &signed("Microsoft Windows Publisher"), ROOT);
        assert_eq!(a.level, Level::None);
    }

    #[test]
    fn detects_masquerade() {
        let a = assess(r"C:\Users\Max\AppData\Roaming\svchost.exe", &unsigned(), ROOT);
        assert_eq!(a.level, Level::Danger);
        assert!(matches!(&a.flags[0], Flag::Masquerade { name, .. } if name == "svchost.exe"));
        // Klassiker: direkt im Windows-Ordner statt in System32
        assert_eq!(assess(r"C:\Windows\svchost.exe", &unsigned(), ROOT).level, Level::Danger);
        // Echte Microsoft-Signatur an falschem Ort: nur Warnung (z. B. Kopie in einem Installationsmedium)
        assert_eq!(assess(r"D:\WinPE\svchost.exe", &signed("Microsoft Windows"), ROOT).level, Level::Warn);
        // explorer.exe gehört nach C:\Windows, nicht nach Downloads
        assert_eq!(assess(r"C:\Users\A\Downloads\explorer.exe", &unsigned(), ROOT).level, Level::Danger);
    }

    #[test]
    fn detects_lookalikes() {
        for (p, like) in [
            (r"C:\Users\A\AppData\Local\scvhost.exe", "svchost.exe"),
            (r"C:\ProgramData\svch0st.exe", "svchost.exe"),
            (r"C:\Temp\svhost.exe", "svchost.exe"),
            (r"C:\x\expl0rer.exe", "explorer.exe"),
            (r"C:\x\winlogin.exe", "winlogon.exe"),
        ] {
            let a = assess(p, &unsigned(), ROOT);
            assert!(a.flags.iter().any(|f| matches!(f, Flag::Lookalike { like: l } if l == like)), "{p}: {:?}", a.flags);
            assert_eq!(a.level, Level::Danger, "{p}");
        }
        // Gewöhnliche Namen bleiben unauffällig
        for p in [r"C:\Program Files\App\firefox.exe", r"C:\Program Files\Steam\steam.exe", r"C:\x\service.exe", r"C:\x\setup.exe", r"C:\x\host.exe"] {
            let a = assess(p, &signed("Irgendwer"), ROOT);
            assert_eq!(a.level, Level::None, "{p}: {:?}", a.flags);
        }
    }

    #[test]
    fn flags_lolbins() {
        let a = assess(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", &signed("Microsoft Windows"), ROOT);
        assert_eq!(a.level, Level::Warn);
        assert!(matches!(&a.flags[0], Flag::Lolbin { .. }));
        assert!(is_lolbin(r"C:\Windows\System32\certutil.exe"));
        assert!(!is_lolbin(r"C:\Windows\System32\svchost.exe"));
    }

    #[test]
    fn unsigned_in_user_dirs() {
        let a = assess(r"C:\Users\Max\Downloads\setup_helper.exe", &unsigned(), ROOT);
        assert_eq!(a.level, Level::Warn);
        assert!(matches!(&a.flags[0], Flag::UnsignedUserDir { place } if place == "Downloads"));
        let a = assess(r"C:\Users\Max\AppData\Local\Temp\abc\x.exe", &unsigned(), ROOT);
        assert!(matches!(&a.flags[0], Flag::UnsignedUserDir { place } if place == "Temp-Ordner"));
        assert_eq!(assess(r"C:\$Recycle.Bin\S-1-5\x.exe", &unsigned(), ROOT).level, Level::Danger);
        // Signiert aus Downloads: in Ordnung
        assert_eq!(assess(r"C:\Users\Max\Downloads\setup.exe", &signed("Valve Corp."), ROOT).level, Level::None);
        // Unsigniert, aber normal installiert: kein Hinweis (eigene Tools, Spiele)
        assert_eq!(assess(r"D:\Eigene Projekte\Torwacht\dist\Torwacht\Torwacht.exe", &unsigned(), ROOT).level, Level::None);
    }

    #[test]
    fn broken_signature_and_unsigned_system_file() {
        let bad = Signature { valid: false, signer: Some("Discord Inc.".into()), catalog: false, status: TRUST_E_BAD_DIGEST };
        let a = assess(r"C:\Users\A\AppData\Local\Discord\Discord.exe", &bad, ROOT);
        assert!(a.flags.iter().any(|f| matches!(f, Flag::BadSignature { .. })));
        // Kette offline nicht prüfbar (z. B. CERT_E_CHAINING): kein Fehlalarm, gilt weiter als signiert
        let offline = Signature { valid: false, signer: Some("Adobe Inc.".into()), catalog: false, status: 0x800B_010A_u32 as i32 };
        assert_eq!(assess(r"C:\Program Files\Adobe\Photoshop.exe", &offline, ROOT).level, Level::None);
        assert_eq!(assess(r"C:\Users\A\AppData\Local\Adobe\x.exe", &offline, ROOT).level, Level::None);
        let a = assess(r"C:\Windows\System32\irgendwas.exe", &unsigned(), ROOT);
        assert_eq!(a.flags, vec![Flag::UnsignedSystemFile]);
    }

    #[test]
    fn pseudo_paths_are_ignored() {
        assert_eq!(assess("System", &unsigned(), ROOT), Assessment::default());
    }
}
