//! Named-Pipe-Server `\\.\pipe\Torwacht`.
//!
//! Zugriff nur für SYSTEM und Administratoren mit erhöhten Rechten: Ein nicht erhöhter Prozess (z. B. Schadsoftware
//! im Benutzerkonto) kann sich so nicht selbst freischalten. Die Oberfläche läuft deshalb über eine Aufgabe mit
//! höchsten Rechten.

use std::sync::Arc;
use torwacht_core::ipc::{self, Request, Response};
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::*;

use crate::engine::Engine;
use crate::win;

/// SYSTEM und (erhöhte) Administratoren dürfen lesen und schreiben, sonst niemand.
const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

struct Handle(HANDLE);
unsafe impl Send for Handle {}

pub fn serve(engine: Arc<Engine>) {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    if let Err(e) = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(SDDL), SDDL_REVISION_1, &mut sd, None) } {
        win::log(&format!("Pipe: Sicherheitsbeschreibung ungültig: {e}"));
        return;
    }
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
    let name = HSTRING::from(torwacht_core::PIPE_NAME);
    while !engine.stop.load(std::sync::atomic::Ordering::Relaxed) {
        let h = unsafe {
            CreateNamedPipeW(
                &name,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_invalid() {
            win::log("Pipe: CreateNamedPipe fehlgeschlagen");
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        let connected = unsafe { ConnectNamedPipe(h, None) };
        // ERROR_PIPE_CONNECTED (535): Client war schneller – trotzdem verbunden
        let ok = connected.is_ok() || connected.as_ref().err().map(|e| e.code().0 as u32 & 0xFFFF) == Some(535);
        if !ok {
            unsafe {
                let _ = CloseHandle(h);
            }
            continue;
        }
        if engine.stop.load(std::sync::atomic::Ordering::Relaxed) {
            unsafe {
                let _ = DisconnectNamedPipe(h);
                let _ = CloseHandle(h);
            }
            break;
        }
        let e = engine.clone();
        let handle = Handle(h);
        let _ = std::thread::Builder::new().name("pipe-client".into()).spawn(move || {
            let h = handle;
            client(&e, h.0);
            unsafe {
                let _ = FlushFileBuffers(h.0);
                let _ = DisconnectNamedPipe(h.0);
                let _ = CloseHandle(h.0);
            }
        });
    }
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
}

fn client(engine: &Engine, h: HANDLE) {
    let mut data = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut n = 0u32;
        let r = unsafe { ReadFile(h, Some(&mut buf), Some(&mut n), None) };
        if r.is_err() && n == 0 {
            // ERROR_MORE_DATA ist bei Byte-Pipes nicht zu erwarten – alles andere heißt: Gegenseite weg
            return;
        }
        data.extend_from_slice(&buf[..n as usize]);
        if data.contains(&b'\n') || n == 0 {
            break;
        }
        if data.len() > ipc::MAX_MESSAGE {
            return;
        }
    }
    let line = data.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let resp = match serde_json::from_slice::<Request>(line) {
        Ok(req) => engine.handle(req),
        Err(e) => Response::err(torwacht_core::tx!("Unbekannte Anfrage: {e}", "Unknown request: {e}")),
    };
    let out = ipc::encode(&resp);
    let mut off = 0;
    while off < out.len() {
        let mut written = 0u32;
        if unsafe { WriteFile(h, Some(&out[off..]), Some(&mut written), None) }.is_err() || written == 0 {
            return;
        }
        off += written as usize;
    }
}

/// Wartenden `ConnectNamedPipe` beim Beenden aufwecken.
pub fn poke() {
    unsafe {
        if let Ok(h) = CreateFileW(
            &HSTRING::from(torwacht_core::PIPE_NAME),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) {
            let _ = CloseHandle(h);
        }
    }
    let _ = PCWSTR::null();
}
