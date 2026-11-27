//! Programmpfade vereinheitlichen: Gerätepfade aus dem Ereignisprotokoll, Umgebungsvariablen in Regeln,
//! Groß/Kleinschreibung.

/// Vergleichsform eines Pfads: Kleinbuchstaben, Backslashes, ohne `\\?\`-Präfix, typische Variablen aufgelöst.
pub fn normalize(p: &str) -> String {
    let mut s = p.trim().trim_matches('"').replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    let lower = s.to_lowercase();
    expand_common(&lower)
}

/// Häufige Umgebungsvariablen in Firewall-Regeln auf die üblichen Werte abbilden (für den Vergleich genügt das;
/// zum Prüfen, ob die Datei existiert, nutzt der Dienst die echten Werte über [`expand_with`]).
fn expand_common(lower: &str) -> String {
    const MAP: [(&str, &str); 6] = [
        ("%systemroot%", r"c:\windows"),
        ("%windir%", r"c:\windows"),
        ("%systemdrive%", "c:"),
        ("%programfiles%", r"c:\program files"),
        ("%programfiles(x86)%", r"c:\program files (x86)"),
        ("%programdata%", r"c:\programdata"),
    ];
    for (k, v) in MAP {
        if let Some(rest) = lower.strip_prefix(k) {
            return format!("{v}{rest}");
        }
    }
    lower.to_string()
}

/// `%VAR%`-Platzhalter mit einer Nachschlagefunktion auflösen (unbekannte bleiben stehen).
pub fn expand_with(p: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(p.len());
    let mut rest = p;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match lookup(name) {
                    Some(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Gerätepfad (`\device\harddiskvolume3\…`) in einen Laufwerkspfad umwandeln.
/// `volumes` enthält Paare (Gerät, Laufwerk), z. B. (`\Device\HarddiskVolume3`, `C:`).
pub fn device_to_dos(p: &str, volumes: &[(String, String)]) -> String {
    let lower = p.to_lowercase();
    for (dev, drive) in volumes {
        let d = dev.to_lowercase();
        if lower.starts_with(&d) {
            let rest = &p[d.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{drive}{rest}");
            }
        }
    }
    p.to_string()
}

/// Dateiname ohne Verzeichnis.
pub fn file_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// Liegt der Pfad im Windows-Verzeichnis?
pub fn in_windows_dir(p: &str, system_root: &str) -> bool {
    let n = normalize(p);
    let root = normalize(system_root);
    let root = root.trim_end_matches('\\');
    n.starts_with(&format!("{root}\\"))
}

/// Ist der Eintrag kein echter Dateipfad (z. B. `System` für den Kernel)?
pub fn is_pseudo(p: &str) -> bool {
    let n = p.trim().to_lowercase();
    n.is_empty() || n == "system" || n == "any" || n == "*" || !n.contains('\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_variants() {
        assert_eq!(normalize(r#""C:/Program Files/App/App.exe""#), r"c:\program files\app\app.exe");
        assert_eq!(normalize(r"\\?\C:\Windows\System32\svchost.exe"), r"c:\windows\system32\svchost.exe");
        assert_eq!(normalize(r"%SystemRoot%\system32\svchost.exe"), r"c:\windows\system32\svchost.exe");
        assert_eq!(normalize(r"%ProgramFiles(x86)%\x\y.exe"), r"c:\program files (x86)\x\y.exe");
    }

    #[test]
    fn expands_variables() {
        let f = |n: &str| match n.to_lowercase().as_str() {
            "systemroot" => Some(r"D:\Win".to_string()),
            _ => None,
        };
        assert_eq!(expand_with(r"%SystemRoot%\a.exe", f), r"D:\Win\a.exe");
        assert_eq!(expand_with(r"%Unbekannt%\a.exe", f), r"%Unbekannt%\a.exe");
        assert_eq!(expand_with("100%", f), "100%");
    }

    #[test]
    fn maps_device_paths() {
        let vols = vec![
            (r"\Device\HarddiskVolume3".to_string(), "C:".to_string()),
            (r"\Device\HarddiskVolume30".to_string(), "D:".to_string()),
        ];
        assert_eq!(
            device_to_dos(r"\device\harddiskvolume3\program files\app\app.exe", &vols),
            r"C:\program files\app\app.exe"
        );
        // Volume30 darf nicht als Volume3 erkannt werden
        assert_eq!(device_to_dos(r"\device\harddiskvolume30\x.exe", &vols), r"D:\x.exe");
        assert_eq!(device_to_dos("System", &vols), "System");
    }

    #[test]
    fn helpers() {
        assert_eq!(file_name(r"C:\a\b\c.exe"), "c.exe");
        assert!(in_windows_dir(r"C:\WINDOWS\system32\svchost.exe", r"C:\Windows"));
        assert!(!in_windows_dir(r"C:\WindowsApps\x.exe", r"C:\Windows"));
        assert!(is_pseudo("System"));
        assert!(!is_pseudo(r"C:\x.exe"));
    }
}
