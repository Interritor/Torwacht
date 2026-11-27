//! Torwacht-Dienst.
//!
//! * ohne Argument: wird vom Dienststeuerungs-Manager als Windows-Dienst gestartet
//! * `konsole`: läuft im Vordergrund (zum Testen, braucht Administratorrechte), Strg+C beendet
//! * `pruefen`: liest nur (Regeln, Netzwerke, Verbindungen, Signatur) – ändert nichts

#![cfg_attr(not(debug_assertions), windows_subsystem = "console")]

mod apps;
mod blocklists;
mod conns;
mod defender;
mod engine;
mod geo;
mod etw;
mod evt;
mod fw;
mod net;
mod pipe;
mod snapshots;
mod win;

use std::ffi::OsString;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

define_windows_service!(ffi_service_main, service_main);

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "konsole" => {
            std::env::set_var("TORWACHT_CONSOLE", "1");
            let engine = Arc::new(engine::Engine::new());
            let e = engine.clone();
            let _ = std::thread::spawn(move || {
                let mut line = String::new();
                println!("Torwacht läuft. Eingabetaste beendet.");
                let _ = std::io::stdin().read_line(&mut line);
                e.stop.store(true, Ordering::Relaxed);
                pipe::poke();
            });
            run(engine);
        }
        "pruefen" => probe(),
        "blocklisten" => probe_blocklists(),
        _ => {
            if let Err(e) = service_dispatcher::start(torwacht_core::SERVICE_NAME, ffi_service_main) {
                eprintln!("Torwacht-Dienst: Dieses Programm wird als Windows-Dienst gestartet ({e}).");
                eprintln!("Zum Testen: torwacht-dienst.exe konsole   |   nur lesen: torwacht-dienst.exe pruefen");
                std::process::exit(1);
            }
        }
    }
}

fn service_main(_args: Vec<OsString>) {
    let engine = Arc::new(engine::Engine::new());
    let e = engine.clone();
    let handler = move |control| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                e.stop.store(true, Ordering::Relaxed);
                pipe::poke();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let Ok(status) = service_control_handler::register(torwacht_core::SERVICE_NAME, handler) else { return };
    let set = |state: ServiceState, accept: ServiceControlAccept| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN);
    run(engine);
    set(ServiceState::Stopped, ServiceControlAccept::empty());
}

fn run(engine: Arc<engine::Engine>) {
    fw::com_init();
    let (tx, rx) = mpsc::channel();
    let mut subs = Vec::new();
    for source in [evt::Source::Security, evt::Source::Firewall] {
        match evt::subscribe(source, tx.clone()) {
            Ok(s) => subs.push(s),
            Err(e) => win::log(&e),
        }
    }
    if let Err(e) = etw::start() {
        win::log(&e);
    }
    net::RESOLVER.start();
    let pe = engine.clone();
    let pipe_thread = std::thread::Builder::new().name("pipe".into()).spawn(move || pipe::serve(pe)).ok();
    // Blocklisten im eigenen Faden (Downloads dürfen die Hauptschleife nicht aufhalten); kurz nach dem Start,
    // damit der Modus schon angewendet ist.
    let be = engine.clone();
    let _ = std::thread::Builder::new().name("blocklisten".into()).spawn(move || {
        for _ in 0..25 {
            if be.stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        be.blocklist_loop();
    });
    engine.run(rx);
    drop(subs);
    etw::stop();
    pipe::poke();
    if let Some(t) = pipe_thread {
        let _ = t.join();
    }
}

/// Nur lesen: lädt die eingebauten Blocklisten in den Speicher und prüft die offenen Verbindungen dagegen.
/// Schreibt nichts (kein Zwischenspeicher, keine Regeln).
fn probe_blocklists() {
    use torwacht_core::blocklist;
    let settings = torwacht_core::Settings::default();
    let mut lists = Vec::new();
    for (w, _) in blocklists::wanted(&settings) {
        let t = std::time::Instant::now();
        match blocklists::fetch(&w) {
            Ok(text) => {
                let p = blocklist::parse_list(&text);
                println!("{}: {} Einträge, {} unlesbar, {} verworfen ({} KB, {} ms)", w.name, p.ranges.len(), p.invalid, p.unsafe_skipped, text.len() / 1024, t.elapsed().as_millis());
                lists.push((w.name.clone(), p.ranges));
            }
            Err(e) => println!("{}: FEHLER {e}", w.name),
        }
    }
    let t = std::time::Instant::now();
    let idx = blocklist::Index::build(&lists);
    let chunks = idx.firewall_chunks();
    println!(
        "Zusammengeführt: {} Bereiche → {} Regel(n) je Richtung, Längen {:?} Zeichen ({} µs)",
        idx.len(),
        chunks.len(),
        chunks.iter().map(|c| c.len()).collect::<Vec<_>>(),
        t.elapsed().as_micros()
    );
    for a in ["1.10.16.5", "8.8.8.8", "192.168.2.1", "2001:678:254::1"] {
        println!("  {a}: {:?}", idx.lookup(a));
    }
    let t = std::time::Instant::now();
    let c = conns::list();
    let hits: Vec<_> = c.iter().filter_map(|x| idx.lookup(&x.remote_addr).map(|l| (x.app.clone(), x.remote_addr.clone(), l.to_string()))).collect();
    println!("Offene Verbindungen: {}, davon auf einer Liste: {} ({} µs Prüfung)", c.len(), hits.len(), t.elapsed().as_micros());
    for h in hits {
        println!("  TREFFER {h:?}");
    }
}

/// Nur lesen: zeigt, was Torwacht sieht – ohne etwas zu ändern.
fn probe() {
    fw::com_init();
    match fw::Firewall::open() {
        Ok(f) => {
            let t = std::time::Instant::now();
            let rules = f.list().unwrap_or_default();
            println!("Alle Regeln lesen dauert: {} ms", t.elapsed().as_millis());
            println!("Firewall eingeschaltet: {}", f.enabled());
            println!("Ausgehend standardmäßig blockiert: {}", f.default_outbound_blocked());
            println!("Regeln: {} (davon Torwacht: {})", rules.len(), rules.iter().filter(|r| r.is_torwacht()).count());
            let rep = torwacht_core::cleanup::analyze(&rules, win::file_exists, win::now_s());
            println!("Aufräumen: {} verwaist, {} Duplikat-Gruppen", rep.orphaned.len(), rep.duplicates.len());
        }
        Err(e) => println!("Firewall nicht erreichbar: {e}"),
    }
    println!("Netzwerke: {:?}", net::networks());
    println!("Überwachung 5157 aktiv: {:?}", evt::audit_enabled());
    println!("Altes Tool läuft: {}", win::service_running("Windows10FirewallService"));
    let c = conns::list();
    println!("Verbindungen: {} (z. B. {:?})", c.len(), c.iter().find(|c| c.state == "Verbunden").map(|c| (&c.app, &c.remote_addr, c.remote_port)));
    println!("Laufwerke: {:?}", win::volumes());
    for p in [r"C:\Windows\System32\svchost.exe", r"C:\Windows\explorer.exe"] {
        let i = apps::info(p);
        println!("{p}: „{}“, Signatur gültig={} von {:?} (Katalog={})", i.title, i.signature.valid, i.signature.signer, i.signature.catalog);
    }
    if let Some(fp) = apps::fingerprint(r"C:\Windows\System32\notepad.exe") {
        println!("notepad.exe SHA-256: {}…", &fp.sha256[..16]);
    }
    // Verdachts-Hinweise für alle Programme mit Verbindungen oder Regeln (Fehlalarm-Kontrolle)
    let mut paths: Vec<String> = c.iter().map(|x| x.app.clone()).collect();
    if let Ok(f) = fw::Firewall::open() {
        paths.extend(f.list().unwrap_or_default().into_iter().filter_map(|r| r.app));
    }
    paths.retain(|p| !torwacht_core::paths::is_pseudo(p));
    paths.sort_by_key(|p| torwacht_core::paths::normalize(p));
    paths.dedup_by_key(|p| torwacht_core::paths::normalize(p));
    let t = std::time::Instant::now();
    let mut hits = 0;
    let total = paths.len();
    for p in &paths {
        let i = apps::info(p);
        if i.suspicion.is_suspicious() {
            hits += 1;
            println!("  VERDACHT {:?}: {p}\n      {} [Signatur-Code 0x{:08X}]", i.suspicion.level, i.suspicion.reasons.join(" | "), i.signature.status as u32);
        }
    }
    println!("Verdachts-Prüfung: {hits} von {total} Programmen auffällig ({} ms)", t.elapsed().as_millis());

}
