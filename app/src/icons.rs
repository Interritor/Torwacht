//! Programmsymbole als PNG-Daten-URL für die Oberfläche.

use base64::Engine as _;
use std::collections::HashMap;
use std::sync::Mutex;
use windows::core::HSTRING;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

static CACHE: Mutex<Option<HashMap<String, Option<String>>>> = Mutex::new(None);

pub fn data_url(path: &str) -> Option<String> {
    let key = path.to_lowercase();
    if let Some(v) = CACHE.lock().unwrap().get_or_insert_with(HashMap::new).get(&key) {
        return v.clone();
    }
    let v = extract(path);
    CACHE.lock().unwrap().get_or_insert_with(HashMap::new).insert(key, v.clone());
    v
}

fn expand(p: &str) -> String {
    let mut out = p.to_string();
    for (k, v) in std::env::vars() {
        let pat = format!("%{k}%");
        if out.to_lowercase().contains(&pat.to_lowercase()) {
            let i = out.to_lowercase().find(&pat.to_lowercase()).unwrap();
            out.replace_range(i..i + pat.len(), &v);
        }
    }
    out
}

fn extract(path: &str) -> Option<String> {
    let full = expand(path);
    if !std::path::Path::new(&full).is_file() {
        return None;
    }
    unsafe {
        let mut large = [HICON::default()];
        let n = ExtractIconExW(&HSTRING::from(full.as_str()), 0, Some(large.as_mut_ptr()), None, 1);
        if n == 0 || large[0].is_invalid() {
            return None;
        }
        let png = icon_to_png(large[0]);
        let _ = DestroyIcon(large[0]);
        png.map(|b| format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(b)))
    }
}

unsafe fn icon_to_png(icon: HICON) -> Option<Vec<u8>> {
    unsafe {
        let mut info = ICONINFO::default();
        GetIconInfo(icon, &mut info).ok()?;
        let color = info.hbmColor;
        let mask = info.hbmMask;
        let result = (|| {
            if color.is_invalid() {
                return None;
            }
            let mut bm = BITMAP::default();
            if GetObjectW(color.into(), std::mem::size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as _)) == 0 {
                return None;
            }
            let (w, h) = (bm.bmWidth, bm.bmHeight);
            let dc = GetDC(None);
            let mut bi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut px = vec![0u8; (w * h * 4) as usize];
            let lines = GetDIBits(dc, color, 0, h as u32, Some(px.as_mut_ptr() as _), &mut bi, DIB_RGB_COLORS);
            // Ohne Alphakanal: Maske verwenden
            let has_alpha = px.chunks(4).any(|p| p[3] != 0);
            if !has_alpha && !mask.is_invalid() {
                let mut m = vec![0u8; (w * h * 4) as usize];
                let mut mi = bi;
                GetDIBits(dc, mask, 0, h as u32, Some(m.as_mut_ptr() as _), &mut mi, DIB_RGB_COLORS);
                for (p, mk) in px.chunks_mut(4).zip(m.chunks(4)) {
                    p[3] = if mk[0] == 0 { 255 } else { 0 };
                }
            }
            ReleaseDC(None, dc);
            if lines == 0 {
                return None;
            }
            for p in px.chunks_mut(4) {
                p.swap(0, 2); // BGRA → RGBA
            }
            let mut out = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut out, w as u32, h as u32);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                let mut wr = enc.write_header().ok()?;
                wr.write_image_data(&px).ok()?;
            }
            Some(out)
        })();
        if !color.is_invalid() {
            let _ = DeleteObject(color.into());
        }
        if !mask.is_invalid() {
            let _ = DeleteObject(mask.into());
        }
        result
    }
}
