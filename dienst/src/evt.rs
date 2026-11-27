//! Ereignisprotokoll: blockierte Verbindungen (Sicherheitsprotokoll, 5157) und Regeländerungen
//! (Firewall-Protokoll) live mitlesen. Außerdem die nötige Überwachungsrichtlinie.

use std::sync::mpsc::Sender;
use windows::core::{GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::*;
use windows::Win32::Security::{AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY};
use windows::Win32::System::EventLog::*;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Herkunft eines Ereignisses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Security,
    Firewall,
}

pub const FIREWALL_CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";

/// Unterkategorie „Filterplattformverbindung“ (sprachunabhängig über die GUID).
const SUB_WFP_CONNECTION: GUID = GUID::from_u128(0x0cce9226_69ae_11d9_bed3_505054503030);

struct Ctx {
    source: Source,
    tx: Sender<(Source, String)>,
}

unsafe extern "system" fn callback(action: EVT_SUBSCRIBE_NOTIFY_ACTION, ctx: *const core::ffi::c_void, event: EVT_HANDLE) -> u32 {
    if action != EvtSubscribeActionDeliver || ctx.is_null() {
        return 0;
    }
    let ctx = unsafe { &*(ctx as *const Ctx) };
    if let Some(xml) = unsafe { render(event) } {
        let _ = ctx.tx.send((ctx.source, xml));
    }
    0
}

unsafe fn render(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut props = 0u32;
    let _ = unsafe { EvtRender(None, event, EvtRenderEventXml.0, 0, None, &mut used, &mut props) };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u16; used as usize / 2 + 1];
    unsafe { EvtRender(None, event, EvtRenderEventXml.0, (buf.len() * 2) as u32, Some(buf.as_mut_ptr() as _), &mut used, &mut props) }.ok()?;
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// Laufendes Abonnement; beim Verwerfen wird es beendet.
pub struct Subscription {
    handle: EVT_HANDLE,
    _ctx: Box<Ctx>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe {
            let _ = EvtClose(self.handle);
        }
    }
}

// Die Rückruffunktion läuft in Threads des Ereignisdienstes; der Sender ist dafür geeignet.
unsafe impl Send for Subscription {}

pub fn subscribe(source: Source, tx: Sender<(Source, String)>) -> Result<Subscription, String> {
    let (channel, query) = match source {
        Source::Security => ("Security", "*[System[(EventID=5157)]]"),
        Source::Firewall => (FIREWALL_CHANNEL, "*"),
    };
    let ctx = Box::new(Ctx { source, tx });
    let handle = unsafe {
        EvtSubscribe(
            None,
            None,
            &HSTRING::from(channel),
            &HSTRING::from(query),
            None,
            Some(&*ctx as *const Ctx as *const core::ffi::c_void),
            Some(callback),
            EvtSubscribeToFutureEvents.0,
        )
    }
    .map_err(|e| format!("Ereignisprotokoll „{channel}“: {}", e.message()))?;
    Ok(Subscription { handle, _ctx: ctx })
}

fn enable_privilege(name: &str) -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut luid = LUID::default();
        let ok = LookupPrivilegeValueW(PCWSTR::null(), &HSTRING::from(name), &mut luid).is_ok() && {
            let mut tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok()
        };
        let _ = CloseHandle(token);
        ok
    }
}

/// Wird das Fehlschlagen von Filterplattform-Verbindungen überwacht (Ereignis 5157)?
pub fn audit_enabled() -> Option<bool> {
    enable_privilege("SeSecurityPrivilege");
    unsafe {
        let mut p: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if !AuditQuerySystemPolicy(&[SUB_WFP_CONNECTION], &mut p) || p.is_null() {
            return None;
        }
        let on = (*p).AuditingInformation & POLICY_AUDIT_EVENT_FAILURE as u32 != 0;
        AuditFree(p as _);
        Some(on)
    }
}

/// Überwachung der blockierten Verbindungen einschalten (erfolgreiche bleiben aus, sonst wird das Protokoll geflutet).
pub fn enable_audit() -> Result<(), String> {
    enable_privilege("SeSecurityPrivilege");
    let info = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: SUB_WFP_CONNECTION,
        AuditingInformation: POLICY_AUDIT_EVENT_FAILURE as u32,
        AuditCategoryGuid: GUID::zeroed(),
    };
    if unsafe { AuditSetSystemPolicy(&[info]) } {
        return Ok(());
    }
    // Ersatzweg über auditpol (kümmert sich selbst um Rechte)
    let out = std::process::Command::new("auditpol.exe")
        .args(["/set", "/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}", "/success:disable", "/failure:enable"])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("Überwachung ließ sich nicht einschalten: {}", String::from_utf8_lossy(&out.stdout).trim()))
    }
}
