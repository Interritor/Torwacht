//! Programm-Details: Anzeigename, Signatur (eingebettet oder über Windows-Katalog), SHA-256.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::sync::Mutex;
use torwacht_core::model::{AppInfo, Fingerprint, Signature};
use torwacht_core::paths;
use windows::core::{GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::*;
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Storage::FileSystem::*;

use crate::win;

#[derive(Clone)]
struct Cached {
    size: u64,
    modified: i64,
    info: AppInfo,
}

static CACHE: Mutex<Option<HashMap<String, Cached>>> = Mutex::new(None);

/// Größe und Änderungszeit (Unix-Sekunden).
pub fn stat(path: &str) -> Option<(u64, i64)> {
    let m = std::fs::metadata(win::expand_env(path)).ok()?;
    // FILETIME (100 ns seit 1601) → Unix-Sekunden
    let ft = m.last_write_time() as i64;
    Some((m.len(), ft / 10_000_000 - 11_644_473_600))
}

/// Programm-Details (zwischengespeichert, solange sich die Datei nicht ändert).
pub fn info(path: &str) -> AppInfo {
    let key = paths::normalize(path);
    let st = stat(path);
    if let Some((size, modified)) = st {
        if let Some(c) = CACHE.lock().unwrap().get_or_insert_with(HashMap::new).get(&key) {
            if c.size == size && c.modified == modified {
                return c.info.clone();
            }
        }
    }
    let full = win::expand_env(path);
    let exists = st.is_some();
    let signature = if exists { signature(&full) } else { Signature::default() };
    let info = AppInfo {
        path: path.to_string(),
        title: if exists { description(&full).unwrap_or_else(|| paths::file_name(path).to_string()) } else { paths::file_name(path).to_string() },
        suspicion: if exists { torwacht_core::suspicion::assess(&full, &signature, &win::system_root()) } else { Default::default() },
        signature,
        exists,
        services: Vec::new(),
    };
    if let Some((size, modified)) = st {
        CACHE.lock().unwrap().get_or_insert_with(HashMap::new).insert(key, Cached { size, modified, info: info.clone() });
    }
    info
}

/// Fingerabdruck für den Hash-Schutz.
pub fn fingerprint(path: &str) -> Option<Fingerprint> {
    let full = win::expand_env(path);
    let (size, modified) = stat(path)?;
    let mut f = std::fs::File::open(&full).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let sha256 = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Some(Fingerprint { sha256, size, modified, signature: signature(&full) })
}

/// Dateibeschreibung aus den Versionsinformationen.
fn description(path: &str) -> Option<String> {
    unsafe {
        let p = HSTRING::from(path);
        let size = GetFileVersionInfoSizeW(&p, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&p, None, size, data.as_mut_ptr() as _).ok()?;
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let mut langs: Vec<(u16, u16)> = Vec::new();
        if VerQueryValueW(data.as_ptr() as _, &HSTRING::from(r"\VarFileInfo\Translation"), &mut ptr, &mut len).as_bool() && !ptr.is_null() {
            let n = len as usize / 4;
            let pairs = std::slice::from_raw_parts(ptr as *const u16, n * 2);
            for i in 0..n {
                langs.push((pairs[i * 2], pairs[i * 2 + 1]));
            }
        }
        langs.extend([(0x0407, 0x04B0), (0x0409, 0x04B0), (0x0409, 0x04E4)]);
        for (lang, cp) in langs {
            for field in ["FileDescription", "ProductName"] {
                let q = format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}");
                if VerQueryValueW(data.as_ptr() as _, &HSTRING::from(q), &mut ptr, &mut len).as_bool() && !ptr.is_null() && len > 1 {
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr as *const u16, len as usize));
                    let s = s.trim_end_matches('\0').trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
        None
    }
}

/// Signatur prüfen: zuerst eingebettet, sonst über den Windows-Katalog (so sind die meisten Systemdateien signiert).
pub fn signature(path: &str) -> Signature {
    let (valid, signer, status) = verify_embedded(path);
    if valid || signer.is_some() {
        return Signature { valid, signer, catalog: false, status };
    }
    match verify_catalog(path) {
        Some((valid, signer, status)) => Signature { valid, signer, catalog: true, status },
        None => Signature::default(),
    }
}

fn verify_embedded(path: &str) -> (bool, Option<String>, i32) {
    let wpath = win::wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wpath.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    run_trust(&mut data)
}

fn verify_catalog(path: &str) -> Option<(bool, Option<String>, i32)> {
    unsafe {
        let mut admin: isize = 0;
        CryptCATAdminAcquireContext2(&mut admin, None, &HSTRING::from("SHA256"), None, None).ok()?;
        let result = (|| {
            let file = CreateFileW(
                &HSTRING::from(path),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .ok()?;
            let mut size = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, None, None);
            let mut hash = vec![0u8; size.max(1) as usize];
            let ok = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, Some(hash.as_mut_ptr()), None).is_ok();
            let _ = CloseHandle(file);
            if !ok {
                return None;
            }
            hash.truncate(size as usize);
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
            if cat == 0 {
                return None;
            }
            let mut ci = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, ..Default::default() };
            let res = if CryptCATCatalogInfoFromContext(cat, &mut ci, 0).is_ok() {
                let tag: Vec<u16> = win::wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
                let wpath = win::wide(path);
                let mut cinfo = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: PCWSTR(ci.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(tag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(wpath.as_ptr()),
                    hMemberFile: HANDLE::default(),
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: hash.len() as u32,
                    pcCatalogContext: std::ptr::null_mut(),
                    hCatAdmin: admin,
                };
                let mut data = WINTRUST_DATA {
                    cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                    dwUIChoice: WTD_UI_NONE,
                    fdwRevocationChecks: WTD_REVOKE_NONE,
                    dwUnionChoice: WTD_CHOICE_CATALOG,
                    dwStateAction: WTD_STATEACTION_VERIFY,
                    dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                    ..Default::default()
                };
                data.Anonymous.pCatalog = &mut cinfo;
                Some(run_trust(&mut data))
            } else {
                None
            };
            let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            res
        })();
        let _ = CryptCATAdminReleaseContext(admin, 0);
        result
    }
}

/// WinVerifyTrust ausführen, Herausgeber auslesen, Zustand wieder freigeben.
fn run_trust(data: &mut WINTRUST_DATA) -> (bool, Option<String>, i32) {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(HWND(-1isize as _), &mut action, data as *mut _ as _);
        let mut signer = None;
        if !data.hWVTStateData.is_invalid() {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !prov.is_null() {
                let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                if !sgnr.is_null() && (*sgnr).csCertChain > 0 && !(*sgnr).pasCertChain.is_null() {
                    let cert = (*(*sgnr).pasCertChain).pCert;
                    if !cert.is_null() {
                        let mut buf = [0u16; 256];
                        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
                        if n > 1 {
                            signer = Some(String::from_utf16_lossy(&buf[..n as usize - 1]));
                        }
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(HWND(-1isize as _), &mut action, data as *mut _ as _);
        (status == 0, signer, status)
    }
}
