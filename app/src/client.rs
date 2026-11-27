//! Pipe-Client: eine Anfrage, eine Antwort.

use serde_json::Value;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use torwacht_core::ipc::Response;
use windows::core::HSTRING;
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use windows::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, OPEN_EXISTING};
use windows::Win32::System::Pipes::WaitNamedPipeW;

/// Fehlertext, wenn der Dienst fehlt – die Oberfläche erkennt ihn am Präfix.
pub const OFFLINE: &str = "offline:";

fn open(pipe: &str) -> Result<std::fs::File, String> {
    let name = HSTRING::from(pipe);
    for attempt in 0..3 {
        let r = unsafe { CreateFileW(&name, (GENERIC_READ | GENERIC_WRITE).0, FILE_SHARE_NONE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) };
        match r {
            Ok(h) => return Ok(unsafe { std::fs::File::from_raw_handle(h.0 as _) }),
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                match code {
                    // ERROR_PIPE_BUSY: kurz warten
                    231 if attempt < 2 => unsafe {
                        let _ = WaitNamedPipeW(&name, 2000);
                    },
                    2 => return Err(torwacht_core::tx!("{OFFLINE}Der Torwacht-Dienst läuft nicht.", "{OFFLINE}The Torwacht service is not running.")),
                    5 => return Err(torwacht_core::tx!("{OFFLINE}Kein Zugriff auf den Dienst – Torwacht braucht Administratorrechte.", "{OFFLINE}No access to the service – Torwacht needs administrator rights.")),
                    _ => return Err(torwacht_core::tx!("{OFFLINE}Dienst nicht erreichbar ({}).", "{OFFLINE}Service not reachable ({}).", e.message())),
                }
            }
        }
    }
    Err(torwacht_core::tx!("{OFFLINE}Der Dienst ist ausgelastet.", "{OFFLINE}The service is busy."))
}

pub fn call(req: &Value) -> Result<Value, String> {
    call_on(torwacht_core::PIPE_NAME, req)
}

fn call_on(pipe: &str, req: &Value) -> Result<Value, String> {
    let mut f = open(pipe)?;
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    f.write_all(&line).map_err(|e| format!("{OFFLINE}{e}"))?;
    // Bis zum Zeilenende lesen – nicht bis „Dateiende“: Der Dienst trennt nach der Antwort per
    // DisconnectNamedPipe, das meldet Windows als Fehler 233 (ERROR_PIPE_NOT_CONNECTED) statt als Ende.
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    while !buf.contains(&b'\n') {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.raw_os_error(), Some(109) | Some(233)) => break,
            Err(e) => return Err(format!("{OFFLINE}{e}")),
        }
        if buf.len() > torwacht_core::ipc::MAX_MESSAGE {
            return Err(torwacht_core::l10n::t("Antwort des Dienstes zu groß", "Response from the service too large").into());
        }
    }
    if buf.is_empty() {
        return Err(torwacht_core::tx!("{OFFLINE}Der Dienst hat nicht geantwortet.", "{OFFLINE}The service did not respond."));
    }
    let resp: Response = serde_json::from_slice(buf.split(|b| *b == b'\n').next().unwrap_or(&[]))
        .map_err(|e| torwacht_core::tx!("Antwort des Dienstes unlesbar: {e}", "Response from the service unreadable: {e}"))?;
    if resp.ok {
        Ok(resp.data)
    } else {
        Err(resp.error.unwrap_or_else(|| torwacht_core::l10n::t("Unbekannter Fehler", "Unknown error").into()))
    }
}

pub fn cmd(name: &str) -> Value {
    serde_json::json!({ "cmd": name })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::*;

    /// Verhält sich wie der Dienst (dienst/src/pipe.rs): Zeile lesen, antworten, leeren, trennen, schließen.
    fn serve_once(name: String, payload: String) -> std::thread::JoinHandle<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || unsafe {
            let h = CreateNamedPipeW(&HSTRING::from(name.as_str()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0, None);
            tx.send(()).unwrap();
            let _ = ConnectNamedPipe(h, None);
            let mut buf = vec![0u8; 4096];
            let mut n = 0u32;
            ReadFile(h, Some(&mut buf), Some(&mut n), None).unwrap();
            let req = String::from_utf8_lossy(&buf[..n as usize]).to_string();
            let out = format!("{{\"ok\":true,\"data\":\"{payload}\"}}\n");
            let mut off = 0;
            while off < out.len() {
                let mut w = 0u32;
                WriteFile(h, Some(&out.as_bytes()[off..]), Some(&mut w), None).unwrap();
                off += w as usize;
            }
            let _ = FlushFileBuffers(h);
            let _ = DisconnectNamedPipe(h);
            let _ = CloseHandle(h);
            req
        });
        rx.recv().unwrap();
        t
    }

    #[test]
    fn reads_reply_although_server_disconnects() {
        let name = format!(r"\\.\pipe\Torwacht-Test-{}", std::process::id());
        let server = serve_once(name.clone(), "hallo".into());
        let v = call_on(&name, &cmd("status")).expect("Antwort trotz Trennung");
        assert_eq!(v, Value::String("hallo".into()));
        assert!(server.join().unwrap().contains("\"cmd\":\"status\""));
    }

    #[test]
    fn reads_large_reply_in_chunks() {
        let name = format!(r"\\.\pipe\Torwacht-Test-gross-{}", std::process::id());
        let big = "x".repeat(300_000);
        let server = serve_once(name.clone(), big.clone());
        let v = call_on(&name, &cmd("rules")).expect("große Antwort");
        assert_eq!(v.as_str().map(|s| s.len()), Some(big.len()));
        server.join().unwrap();
    }
}
