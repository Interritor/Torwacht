//! Spielmodus: erkennt Vollbildprogramme (Spiele, Präsentationen, Videos im Vollbild) und das Programm im Vordergrund.
//!
//! Die Erkennung läuft in der Oberfläche, nicht im Dienst: Der Dienst sitzt in Sitzung 0 und sieht den Bildschirm
//! des Nutzers nicht.

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

/// Läuft gerade ein Programm im Vollbild (oder der Präsentationsmodus)? Dieselbe Abfrage nutzt Windows, um eigene
/// Benachrichtigungen zurückzuhalten.
pub fn fullscreen() -> bool {
    match unsafe { SHQueryUserNotificationState() } {
        Ok(s) => s == QUNS_BUSY || s == QUNS_RUNNING_D3D_FULL_SCREEN || s == QUNS_PRESENTATION_MODE,
        Err(_) => false,
    }
}

/// Programmpfad des Fensters im Vordergrund.
pub fn foreground_exe() -> Option<String> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return None;
        }
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Gleicher Programmpfad (ohne Groß/Klein, `\\?\`-Präfix egal)?
pub fn same_path(a: &str, b: &str) -> bool {
    let n = |s: &str| s.trim_start_matches(r"\\?\").replace('/', "\\").to_lowercase();
    n(a) == n(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_do_not_fail() {
        // Ohne Vollbild im Testlauf: Abfrage muss einfach funktionieren; Vordergrund ist meist das Terminal.
        let _ = fullscreen();
        if let Some(p) = foreground_exe() {
            assert!(p.to_lowercase().ends_with(".exe"), "{p}");
        }
    }

    #[test]
    fn path_compare() {
        assert!(same_path(r"D:\Spiele\Anno\Anno117.exe", r"d:\spiele\anno\ANNO117.EXE"));
        assert!(same_path(r"\\?\C:\a\b.exe", r"C:\a\b.exe"));
        assert!(!same_path(r"C:\a\b.exe", r"C:\a\c.exe"));
    }
}
