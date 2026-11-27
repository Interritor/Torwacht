#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod client;
mod icons;
mod quiet;
mod trayicon;

use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_notification::NotificationExt;
use torwacht_core::l10n::t;
use torwacht_core::{tx, Mode, Status};

static QUITTING: AtomicBool = AtomicBool::new(false);
static LAST_NOTICE: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_PENDING: Mutex<usize> = Mutex::new(0);
/// Spielmodus von Hand: aktiv bis (Unix-Millisekunden), 0 = aus.
static QUIET_UNTIL: AtomicI64 = AtomicI64::new(0);
static QUIET: Mutex<Quiet> = Mutex::new(Quiet { active: false, fullscreen: false, held: false, held_notices: 0, focus_app: None });

/// Zustand des Spielmodus.
struct Quiet {
    active: bool,
    /// Ausgelöst durch ein Vollbildprogramm (sonst von Hand).
    fullscreen: bool,
    /// Nachfragen wurden zurückgehalten – nach dem Spielmodus zeigen.
    held: bool,
    /// Zurückgehaltene Warnungen.
    held_notices: usize,
    /// Nachfrage des Programms im Vordergrund (des Spiels), die trotzdem gezeigt wird.
    focus_app: Option<String>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

const MODES: [Mode; 5] = [Mode::Ask, Mode::AllowMost, Mode::Learn, Mode::Lockdown, Mode::Off];

/// Menütext eines Modus.
fn mode_menu_label(m: Mode) -> String {
    match m {
        Mode::Lockdown => t("Alles blockieren (Not-Aus)", "Block everything (emergency stop)").into(),
        m => m.label().into(),
    }
}

/// Sprache übernehmen (`auto` = Anzeigesprache des angemeldeten Benutzers).
fn apply_language(setting: &str) {
    let german = unsafe { (windows::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff) == 0x07 };
    torwacht_core::l10n::set_english(torwacht_core::l10n::wants_english(setting, german));
}

/// Sprache aus den Einstellungen des Dienstes; ohne Dienst gilt die Benutzersprache.
fn language_from_service() {
    let lang = client::call(&client::cmd("settings")).ok().and_then(|v| v.get("language").and_then(|l| l.as_str()).map(String::from));
    apply_language(lang.as_deref().unwrap_or("auto"));
}

/// Die Oberfläche hat die Sprache geändert: Infobereich-Menü und Tooltip neu beschriften.
#[tauri::command]
fn set_language(app: AppHandle, lang: String) {
    apply_language(&lang);
    if let Some(t) = app.state::<Mutex<Option<Tray>>>().lock().unwrap().as_ref() {
        t.retitle();
    }
    *TRAY_SHOWN.lock().unwrap() = None;
    std::thread::spawn(move || poll(&app));
}

// ───────────────────────────── Befehle ─────────────────────────────

/// Anfrage an den Dienst weiterreichen (Format siehe `torwacht_core::ipc::Request`).
#[tauri::command]
async fn call(req: Value) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || client::call(&req)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn app_icon(path: String) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || icons::data_url(&path)).await.ok().flatten()
}

// Befehle, die Fenster anlegen oder schließen, sind bewusst `async`: Synchrone Befehle laufen im Hauptthread, und
// Fenster dort anzulegen oder zu zerstören, kann unter Windows hängen oder ein halb zerstörtes Fenster hinterlassen.

#[tauri::command]
async fn show_main(app: AppHandle, page: Option<String>) {
    open_main(&app, page.as_deref());
}

#[tauri::command]
async fn open_prompts(app: AppHandle) {
    show_prompt(&app);
}

/// Nachfrage-Fenster schließen. Es wird dabei ganz beendet (nicht nur versteckt), damit seine WebView keinen
/// Speicher belegt; bei der nächsten Nachfrage entsteht es neu.
#[tauri::command]
async fn hide_prompt(app: AppHandle) {
    close_prompt(&app);
}

fn close_prompt(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("prompt") {
        // Erst verstecken (wirkt sofort), dann schließen – `close` räumt sauber auf, auch die Registrierung des
        // Fensters, sodass das nächste `show_prompt` ein frisches Fenster anlegt.
        let _ = w.hide();
        if w.close().is_err() {
            let _ = w.destroy();
        }
    }
}

#[tauri::command]
async fn export_file(name: String, text: String) -> Result<bool, String> {
    let file = rfd::AsyncFileDialog::new().set_file_name(&name).add_filter(t("Torwacht-Regeln", "Torwacht rules"), &["json"]).save_file().await;
    match file {
        Some(f) => std::fs::write(f.path(), text).map(|_| true).map_err(|e| e.to_string()),
        None => Ok(false),
    }
}

#[tauri::command]
async fn import_file() -> Result<Option<String>, String> {
    let file = rfd::AsyncFileDialog::new().add_filter(t("Torwacht-Regeln", "Torwacht rules"), &["json"]).pick_file().await;
    match file {
        Some(f) => std::fs::read_to_string(f.path()).map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

#[tauri::command]
async fn pick_program() -> Option<String> {
    rfd::AsyncFileDialog::new()
        .add_filter(t("Programme", "Programs"), &["exe"])
        .add_filter(t("Alle Dateien", "All files"), &["*"])
        .pick_file()
        .await
        .map(|f| f.path().to_string_lossy().into_owned())
}

/// Programmdatei im Explorer markieren.
#[tauri::command]
fn reveal(path: String) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    if !std::path::Path::new(&path).exists() {
        return Err(t("Die Datei gibt es nicht (mehr).", "The file no longer exists.").into());
    }
    // Explorer liest „/select,“ selbst aus der Befehlszeile – deshalb roh übergeben, mit Anführungszeichen um den Pfad.
    std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{path}\"")).spawn().map(|_| ()).map_err(|e| e.to_string())
}

/// Zustand des Spielmodus für Hauptfenster und Nachfrage-Fenster.
#[tauri::command]
fn quiet_state() -> Value {
    let q = QUIET.lock().unwrap();
    let until = QUIET_UNTIL.load(Ordering::Relaxed);
    json!({
        "active": q.active,
        "fullscreen": q.fullscreen,
        "manualUntil": if until > now_ms() { Some(until) } else { None },
        "held": q.held,
        "heldNotices": q.held_notices,
        "focusApp": q.focus_app,
    })
}

/// Spielmodus von Hand ein (für `minutes` Minuten) oder aus (0).
#[tauri::command]
fn set_quiet(app: AppHandle, minutes: u32) {
    QUIET_UNTIL.store(if minutes == 0 { 0 } else { now_ms() + minutes as i64 * 60_000 }, Ordering::Relaxed);
    std::thread::spawn(move || poll(&app));
}

#[tauri::command]
fn quit(app: AppHandle) {
    QUITTING.store(true, Ordering::Relaxed);
    app.exit(0);
}

// ───────────────────────────── Fenster ─────────────────────────────

/// Hauptfenster zeigen – oder neu anlegen. Beim Schließen wird es ganz beendet (siehe `main`), damit Torwacht im
/// Infobereich nur ein paar MB belegt statt einer laufenden WebView mit mehreren hundert MB.
fn open_main(app: &AppHandle, page: Option<&str>) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        if let Some(p) = page {
            let _ = w.emit("navigate", p);
        }
        return;
    }
    let url = match page {
        Some(p) => format!("index.html#{p}"),
        None => "index.html".to_string(),
    };
    let built = WebviewWindowBuilder::new(app, "main", WebviewUrl::App(url.into()))
        .title("Torwacht")
        .inner_size(1240.0, 800.0)
        .min_inner_size(960.0, 620.0)
        .decorations(false)
        .center()
        .focused(true)
        .background_color(tauri::window::Color(10, 12, 17, 255))
        .build();
    if let Err(e) = built {
        eprintln!("Hauptfenster: {e}");
    }
}

fn build_prompt(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    match WebviewWindowBuilder::new(app, "prompt", WebviewUrl::App("prompt.html".into()))
        .title(t("Torwacht – Nachfrage", "Torwacht – Prompt"))
        .inner_size(480.0, 700.0)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .focused(true)
        .visible(false)
        .background_color(tauri::window::Color(11, 13, 18, 255))
        .build()
    {
        Ok(w) => Some(w),
        Err(e) => {
            eprintln!("Nachfrage-Fenster: {e}");
            None
        }
    }
}

/// Fenster unten rechts platzieren und zeigen. `false`, wenn das Fenster nicht mehr reagiert.
fn place_and_show(w: &tauri::WebviewWindow) -> bool {
    if let Ok(Some(m)) = w.primary_monitor() {
        let scale = m.scale_factor();
        let area = m.work_area();
        let size = w.outer_size().unwrap_or(tauri::PhysicalSize::new((480.0 * scale) as u32, (700.0 * scale) as u32));
        let margin = (12.0 * scale) as i32;
        let x = area.position.x + area.size.width as i32 - size.width as i32 - margin;
        let y = area.position.y + area.size.height as i32 - size.height as i32 - margin;
        if w.set_position(tauri::PhysicalPosition::new(x, y)).is_err() {
            return false;
        }
    }
    let _ = w.emit("prompts-changed", ());
    if w.show().is_err() {
        return false;
    }
    let _ = w.set_focus();
    w.is_visible().unwrap_or(false)
}

/// Nachfrage-Fenster unten rechts über allen anderen. Ein vorhandenes, aber nicht mehr bedienbares Fenster (z. B.
/// nach einem gescheiterten Schließen) wird verworfen und neu angelegt.
fn show_prompt(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("prompt") {
        if place_and_show(&w) {
            return;
        }
        let _ = w.destroy();
        // Kurz warten, bis Tauri das alte Fenster abgemeldet hat
        for _ in 0..20 {
            if app.get_webview_window("prompt").is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        if app.get_webview_window("prompt").is_some() {
            eprintln!("Nachfrage-Fenster hängt und lässt sich nicht ersetzen");
            return;
        }
    }
    if let Some(w) = build_prompt(app) {
        place_and_show(&w);
    }
}

// ───────────────────────────── Infobereich ─────────────────────────────

struct Tray {
    icon: tauri::tray::TrayIcon,
    items: Vec<(Mode, CheckMenuItem<tauri::Wry>)>,
    quiet: CheckMenuItem<tauri::Wry>,
    open: MenuItem<tauri::Wry>,
    prompts: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

fn tray_open_text() -> &'static str {
    t("Torwacht öffnen", "Open Torwacht")
}
fn tray_prompts_text() -> &'static str {
    t("Offene Nachfragen", "Open prompts")
}
fn tray_quiet_text() -> &'static str {
    t("Spielmodus für 1 Stunde (keine Nachfragen)", "Game mode for 1 hour (no prompts)")
}
fn tray_quit_text() -> &'static str {
    t("Oberfläche beenden (Schutz bleibt aktiv)", "Quit UI (protection stays active)")
}

impl Tray {
    /// Menütexte in der aktuellen Sprache setzen.
    fn retitle(&self) {
        let _ = self.open.set_text(tray_open_text());
        let _ = self.prompts.set_text(tray_prompts_text());
        let _ = self.quiet.set_text(tray_quiet_text());
        let _ = self.quit.set_text(tray_quit_text());
        for (m, item) in &self.items {
            let _ = item.set_text(mode_menu_label(*m));
        }
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<Tray> {
    let open = MenuItem::with_id(app, "open", tray_open_text(), true, None::<&str>)?;
    let prompts = MenuItem::with_id(app, "prompts", tray_prompts_text(), true, None::<&str>)?;
    let quiet = CheckMenuItem::with_id(app, "quiet", tray_quiet_text(), true, false, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let mut items = Vec::new();
    for m in MODES {
        let id = format!("mode:{}", serde_json::to_value(m).unwrap().as_str().unwrap_or(""));
        items.push((m, CheckMenuItem::with_id(app, id, mode_menu_label(m), true, false, None::<&str>)?));
    }
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", tray_quit_text(), true, None::<&str>)?;
    let mut refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = vec![&open, &prompts, &quiet, &sep1];
    for (_, i) in &items {
        refs.push(i);
    }
    refs.push(&sep2);
    refs.push(&quit);
    let menu = Menu::with_items(app, &refs)?;
    let icon = TrayIconBuilder::with_id("main")
        .icon(Image::new_owned(trayicon::render(None, false), trayicon::SIZE, trayicon::SIZE))
        .tooltip("Torwacht")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| {
            let id = ev.id().as_ref().to_string();
            match id.as_str() {
                "open" => open_main(app, None),
                "prompts" => {
                    // Nicht im Hauptthread: show_prompt wartet ggf. auf das Abmelden eines hängenden Fensters
                    let app = app.clone();
                    std::thread::spawn(move || show_prompt(&app));
                }
                "quiet" => {
                    let on = QUIET_UNTIL.load(Ordering::Relaxed) > now_ms();
                    QUIET_UNTIL.store(if on { 0 } else { now_ms() + 3_600_000 }, Ordering::Relaxed);
                    let app = app.clone();
                    std::thread::spawn(move || poll(&app));
                }
                "quit" => {
                    QUITTING.store(true, Ordering::Relaxed);
                    app.exit(0);
                }
                m if m.starts_with("mode:") => {
                    let mode = m.trim_start_matches("mode:").to_string();
                    let app = app.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = client::call(&json!({ "cmd": "setMode", "mode": mode })) {
                            let _ = app.notification().builder().title("Torwacht").body(e.trim_start_matches(client::OFFLINE)).show();
                        }
                        poll(&app);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                open_main(tray.app_handle(), None);
            }
        })
        .build(app)?;
    Ok(Tray { icon, items, quiet, open, prompts, quit })
}

/// Was das Infobereich-Symbol gerade zeigt – nur bei Änderungen neu setzen (Symbol neu zeichnen kostet GDI-Arbeit).
#[derive(PartialEq, Clone)]
struct TrayShown {
    mode: Option<Mode>,
    pending: bool,
    tip: String,
    /// Spielmodus von Hand eingeschaltet (Häkchen im Menü).
    quiet_manual: bool,
}
static TRAY_SHOWN: Mutex<Option<TrayShown>> = Mutex::new(None);

fn update_tray(app: &AppHandle, shown: TrayShown) {
    let mut last = TRAY_SHOWN.lock().unwrap();
    let prev = last.clone();
    if prev.as_ref() == Some(&shown) {
        return;
    }
    let tray = app.state::<Mutex<Option<Tray>>>();
    if let Some(t) = tray.lock().unwrap().as_ref() {
        if prev.as_ref().map(|p| (p.mode, p.pending)) != Some((shown.mode, shown.pending)) {
            let _ = t.icon.set_icon(Some(Image::new_owned(trayicon::render(shown.mode, shown.pending), trayicon::SIZE, trayicon::SIZE)));
        }
        if prev.as_ref().map(|p| &p.tip) != Some(&shown.tip) {
            let _ = t.icon.set_tooltip(Some(shown.tip.clone()));
        }
        if prev.as_ref().map(|p| p.mode) != Some(shown.mode) {
            for (m, item) in &t.items {
                let _ = item.set_checked(Some(*m) == shown.mode);
            }
        }
        if prev.as_ref().map(|p| p.quiet_manual) != Some(shown.quiet_manual) {
            let _ = t.quiet.set_checked(shown.quiet_manual);
        }
    }
    *last = Some(shown);
}

/// Zustand abfragen, Infobereich aktualisieren, Nachfragen und Hinweise weiterreichen.
fn poll(app: &AppHandle) {
    let status = client::call(&client::cmd("status")).and_then(|v| serde_json::from_value::<Status>(v).map_err(|e| e.to_string()));
    match &status {
        Ok(s) => {
            // Spielmodus: von Hand oder weil gerade ein Programm im Vollbild läuft
            let manual = QUIET_UNTIL.load(Ordering::Relaxed) > now_ms();
            let fullscreen = s.quiet_fullscreen && quiet::fullscreen();
            let quiet_now = manual || fullscreen;

            let mut tip = format!("Torwacht – {}", s.mode.label());
            if s.pending == 1 {
                tip.push_str(t("\n1 offene Nachfrage", "\n1 open prompt"));
            } else if s.pending > 1 {
                tip.push_str(&tx!("\n{} offene Nachfragen", "\n{} open prompts", s.pending));
            }
            if quiet_now {
                tip.push_str(t("\nSpielmodus: Nachfragen werden gesammelt", "\nGame mode: prompts are held back"));
            }
            update_tray(app, TrayShown { mode: Some(s.mode), pending: s.pending > 0, tip, quiet_manual: manual });

            enum Act {
                Nothing,
                Show,
                Close,
                Hide,
                Refresh,
            }
            let mut act = Act::Nothing;
            let mut summary: Option<(usize, usize)> = None;
            {
                let mut last = LAST_PENDING.lock().unwrap();
                let mut q = QUIET.lock().unwrap();
                let was_quiet = q.active;
                q.active = quiet_now;
                q.fullscreen = fullscreen;
                if quiet_now {
                    let prompt_visible = app.get_webview_window("prompt").and_then(|w| w.is_visible().ok()).unwrap_or(false);
                    if !was_quiet && prompt_visible {
                        // Spielmodus beginnt: offenes Nachfrage-Fenster aus dem Weg nehmen
                        act = Act::Hide;
                        q.held = true;
                    }
                    if s.pending > *last {
                        // Ausnahme: Will das Programm im Vordergrund – das Spiel selbst – ins Netz, trotzdem fragen.
                        // Sonst käme es nie online.
                        let game = if fullscreen { quiet::foreground_exe() } else { None };
                        let hit = game.and_then(|g| {
                            let list = client::call(&client::cmd("prompts")).ok()?;
                            let list: Vec<torwacht_core::Prompt> = serde_json::from_value(list).ok()?;
                            list.iter().find(|p| quiet::same_path(&p.event.app, &g)).map(|p| p.event.app.clone())
                        });
                        q.held = true;
                        if let Some(path) = hit {
                            q.focus_app = Some(path);
                            act = Act::Show;
                        }
                    } else if s.pending == 0 && *last > 0 {
                        act = Act::Close;
                        q.held = false;
                    } else if s.pending != *last {
                        act = Act::Refresh;
                    }
                } else {
                    q.focus_app = None;
                    if was_quiet && (q.held || q.held_notices > 0) {
                        if s.pending > 0 {
                            act = Act::Show;
                        }
                        if s.pending > 0 || q.held_notices > 0 {
                            summary = Some((s.pending, q.held_notices));
                        }
                        q.held = false;
                        q.held_notices = 0;
                    } else if s.pending > *last {
                        act = Act::Show;
                    } else if s.pending == 0 && *last > 0 {
                        act = Act::Close;
                    } else if s.pending != *last {
                        act = Act::Refresh;
                    }
                }
                *last = s.pending;
            }
            match act {
                Act::Nothing => {}
                Act::Show => show_prompt(app),
                Act::Close => close_prompt(app),
                Act::Hide => {
                    if let Some(w) = app.get_webview_window("prompt") {
                        let _ = w.hide();
                    }
                }
                Act::Refresh => {
                    if let Some(w) = app.get_webview_window("prompt") {
                        let _ = w.emit("prompts-changed", ());
                    }
                }
            }
            if let Some((p, n)) = summary {
                let mut parts = Vec::new();
                if p > 0 {
                    parts.push(if p == 1 { t("1 Nachfrage wartet", "1 prompt is waiting").to_string() } else { tx!("{p} Nachfragen warten", "{p} prompts are waiting") });
                }
                if n > 0 {
                    parts.push(if n == 1 { t("1 Warnung kam dazu", "1 new warning").to_string() } else { tx!("{n} Warnungen kamen dazu", "{n} new warnings") });
                }
                let _ = app.notification().builder().title(t("Spielmodus beendet", "Game mode ended")).body(parts.join(", ")).show();
            }
            // Hinweise des Dienstes
            let since = LAST_NOTICE.load(Ordering::Relaxed);
            if since == u64::MAX {
                LAST_NOTICE.store(s.notice_seq, Ordering::Relaxed);
            } else if s.notice_seq > since {
                if let Ok(v) = client::call(&json!({ "cmd": "notices", "since": since })) {
                    if let Ok(list) = serde_json::from_value::<Vec<torwacht_core::Notice>>(v) {
                        for n in &list {
                            let _ = app.emit("notice", n);
                            if n.level == "warn" {
                                if quiet_now {
                                    QUIET.lock().unwrap().held_notices += 1;
                                } else {
                                    let _ = app.notification().builder().title(&n.title).body(&n.text).show();
                                }
                            }
                        }
                    }
                }
                LAST_NOTICE.store(s.notice_seq, Ordering::Relaxed);
            }
        }
        Err(e) => {
            update_tray(app, TrayShown { mode: None, pending: false, tip: format!("Torwacht – {}", e.trim_start_matches(client::OFFLINE)), quiet_manual: QUIET_UNTIL.load(Ordering::Relaxed) > now_ms() });
        }
    }
}
// ───────────────────────────── Rechte ─────────────────────────────

fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut el = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, Some(&mut el as *mut _ as _), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len).is_ok();
        let _ = CloseHandle(token);
        ok && el.TokenIsElevated != 0
    }
}

/// Ohne erhöhte Rechte: über die Aufgabe „Torwacht“ (höchste Rechte, kein UAC-Dialog) neu starten,
/// sonst klassisch per UAC. Liefert `true`, wenn ein neuer Prozess gestartet wurde.
fn relaunch_elevated(args: &[String]) -> bool {
    use std::os::windows::process::CommandExt;
    const NO_WINDOW: u32 = 0x0800_0000;
    let via_task = std::process::Command::new("schtasks.exe")
        .args(["/run", "/tn", "Torwacht"])
        .creation_flags(NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if via_task {
        return true;
    }
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let exe = std::env::current_exe().unwrap_or_default();
    let params = args.join(" ");
    let r = unsafe {
        ShellExecuteW(None, &HSTRING::from("runas"), &HSTRING::from(exe.as_os_str()), &HSTRING::from(params), PCWSTR::null(), SW_SHOWNORMAL)
    };
    r.0 as isize > 32
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let tray_only = args.iter().any(|a| a == "--tray");
    // Entwicklung: `--ohne-rechte` startet trotzdem (Oberfläche zeigt dann „Dienst nicht erreichbar“).
    if !is_elevated() && !args.iter().any(|a| a == "--ohne-rechte") && relaunch_elevated(&args) {
        return;
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| open_main(app, None)))
        .plugin(tauri_plugin_notification::init())
        .manage(Mutex::new(None::<Tray>))
        .invoke_handler(tauri::generate_handler![call, app_icon, show_main, open_prompts, hide_prompt, export_file, import_file, pick_program, quiet_state, set_quiet, reveal, quit, set_language])
        .setup(move |app| {
            let handle = app.handle().clone();
            language_from_service();
            let tray = build_tray(&handle)?;
            *app.state::<Mutex<Option<Tray>>>().lock().unwrap() = Some(tray);
            if !tray_only {
                open_main(&handle, None);
            }
            let h = handle.clone();
            std::thread::spawn(move || loop {
                poll(&h);
                std::thread::sleep(std::time::Duration::from_millis(2000));
            });
            Ok(())
        })
        // Schließen beendet das Fenster samt WebView wirklich – die App selbst läuft im Infobereich weiter.
        .build(tauri::generate_context!())
        .expect("Torwacht konnte nicht starten")
        .run(|_app, ev| {
            if let tauri::RunEvent::ExitRequested { code: None, api, .. } = ev {
                // Letztes Fenster zu → nicht beenden (nur „Beenden“ im Infobereich beendet die Oberfläche)
                if !QUITTING.load(Ordering::Relaxed) {
                    api.prevent_exit();
                }
            }
        });
}
