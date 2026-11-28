//! Herzstück des Dienstes: Zustand, Modus, Nachfragen, Regel-Wächter, Hash-Schutz, Lernmodus, Befristungen
//! und die Bearbeitung der Anfragen aus der Oberfläche.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Mutex;
use std::time::{Duration as StdDuration, Instant};
use torwacht_core::blocklist::{self, Index};
use torwacht_core::geo::GeoDb;
use torwacht_core::stats::{self, Stats};
use torwacht_core::behavior;
use torwacht_core::ipc::{Request, Response};
use torwacht_core::model::*;
use torwacht_core::prompt::{self, LogBook, PromptBook, Reaction};
use torwacht_core::{changes, cleanup, events, netprofile, paths, trust};
use torwacht_core::l10n::t;
use torwacht_core::tx;

use crate::evt::Source;
use crate::fw::Firewall;
use crate::{apps, blocklists, conns, defender, etw, evt, geo, net, snapshots, win};

const LEGACY_SERVICE: &str = "Windows10FirewallService";
const MAX_CHANGES: usize = 300;
const MAX_NOTICES: usize = 200;
const PERSIST_LOG: usize = 5000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Expiry {
    /// Unix-Sekunden; 0 = nur Neustart.
    at: i64,
    /// Boot-Kennung bei „bis zum Neustart“.
    boot: Option<i64>,
}

/// Dauerhaft gespeicherter Zustand (`state.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Persist {
    next_tw_id: u64,
    expiry: HashMap<u64, Expiry>,
    /// Fingerabdrücke erlaubter Programme (normalisierter Pfad).
    apps: HashMap<String, Fingerprint>,
    baseline: Vec<Rule>,
    baseline_set: bool,
    changes: Vec<RuleChange>,
    next_change_id: u64,
    learn_until: Option<i64>,
    /// Netzwerk, für das der Nutzer den Profil-Modus von Hand übersteuert hat.
    profile_override: Option<String>,
    /// Schon einmal eingerichtet (Überwachung, Erst-Schnappschuss).
    initialized: bool,
    /// Anlege-Zeitpunkt eigener Regeln: Torwacht-Nummer → Unix-Sekunden.
    created: HashMap<u64, i64>,
}

#[derive(Default)]
struct Runtime {
    networks: Vec<Network>,
    mode_from_profile: Option<String>,
    applied: Option<Mode>,
    audit_enabled: bool,
    firewall_enabled: bool,
    legacy_running: bool,
    problems: Vec<String>,
    blocked_today: u64,
    /// Heute zu Schad-Servern blockierte Versuche.
    listed_today: u64,
    day: i64,
    /// (Zeit, Regelname, Programm) aus dem Firewall-Protokoll – für „wer hat das geändert?“.
    rule_events: Vec<(i64, String, Option<String>)>,
    svc_cache: (i64, HashMap<u32, Vec<String>>),
}

pub struct Engine {
    settings: Mutex<Settings>,
    persist: Mutex<Persist>,
    prompts: Mutex<PromptBook>,
    log: Mutex<LogBook>,
    notices: Mutex<(u64, Vec<Notice>)>,
    ignored: Mutex<HashSet<String>>,
    /// Programme, die der Verdachts-Scan in diesem Lauf schon gemeldet hat.
    suspicious_seen: Mutex<HashSet<String>>,
    rules: Mutex<Vec<Rule>>,
    rt: Mutex<Runtime>,
    volumes: Mutex<Vec<(String, String)>>,
    /// Firewall-Änderungen nacheinander ausführen.
    fw_lock: Mutex<()>,
    /// Zeitpunkt (ms) des letzten Firewall-Ereignisses – der Wächter prüft kurz danach.
    rules_dirty_at: AtomicI64,
    /// Zustand muss noch auf die Platte.
    state_dirty: AtomicBool,
    /// Protokoll-Stand beim letzten Speichern.
    log_saved_seq: AtomicU64,
    /// Zusammengeführte Blocklisten (leer = aus).
    bl: Mutex<Index>,
    bl_state: Mutex<blocklists::State>,
    /// Alle Listen sofort neu laden.
    bl_force: AtomicBool,
    /// Fällige Listen laden und abgleichen (Einstellungen geändert).
    bl_check: AtomicBool,
    /// Nur die Regeln abgleichen (Modus geändert).
    bl_sync: AtomicBool,
    bl_updating: AtomicBool,
    /// Sperr-Regeln je Richtung.
    bl_rules: AtomicUsize,
    /// Programm → Zeitpunkt des letzten Hinweises (höchstens alle 6 Stunden je Programm).
    bl_noticed: Mutex<HashMap<String, i64>>,
    /// Schon gekappte Verbindungen (PID|Adresse|Port).
    bl_killed: Mutex<HashSet<String>>,
    /// Tagesstatistik für die Auswertung.
    stats: Mutex<Stats>,
    stats_dirty: AtomicBool,
    /// Verhaltens-Auffälligkeiten (nächste Nummer, Liste).
    findings: Mutex<(u64, Vec<Finding>)>,
    behav: Mutex<Behavior>,
    /// Länder-Datenbank (leer = aus oder noch nicht geladen).
    geo: Mutex<GeoDb>,
    geo_state: Mutex<geo::State>,
    geo_force: AtomicBool,
    geo_updating: AtomicBool,
    pub stop: AtomicBool,
}

/// Laufende Daten der Verhaltens-Erkennung.
#[derive(Default)]
struct Behavior {
    /// Programm (normalisiert) → (Pfad, Minuten-Eimer der letzten 15 Minuten: Internet empfangen/gesendet)
    minutes: HashMap<String, (String, VecDeque<(u64, u64)>)>,
    /// Laufende Minute je Programm.
    cur: HashMap<String, (String, u64, u64)>,
    /// (Programm, Gegenstelle, Port) → (Pfad, Zeitpunkte der Verbindungsaufbauten, Anzahl bei der letzten Prüfung)
    conns: HashMap<(String, IpAddr, u16), (String, VecDeque<i64>, usize)>,
    /// Schon gemeldet: Schlüssel → Zeitpunkt (ms)
    reported: HashMap<String, i64>,
}

const MAX_FINDINGS: usize = 300;
const BEACON_KEEP: usize = 24;

fn stats_path() -> std::path::PathBuf {
    win::data_dir().join("stats.json")
}
fn findings_path() -> std::path::PathBuf {
    win::data_dir().join("findings.json")
}

/// Bytes lesbar (für Hinweistexte).
fn fmt_bytes(n: u64) -> String {
    let mb = n as f64 / 1_048_576.0;
    if mb >= 1024.0 {
        dec_text(format!("{:.1} GB", mb / 1024.0))
    } else if mb >= 1.0 {
        format!("{} MB", mb.round() as u64)
    } else {
        format!("{} KB", (n as f64 / 1024.0).round() as u64)
    }
}

fn settings_path() -> std::path::PathBuf {
    win::data_dir().join("settings.json")
}
fn state_path() -> std::path::PathBuf {
    win::data_dir().join("state.json")
}
fn log_path() -> std::path::PathBuf {
    win::data_dir().join("log.json")
}

fn load<T: for<'de> Deserialize<'de> + Default>(p: &std::path::Path) -> T {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Atomar schreiben (erst .tmp, dann umbenennen). Große Dateien kompakt, kleine lesbar.
fn save<T: Serialize>(p: &std::path::Path, v: &T, pretty: bool) {
    let tmp = p.with_extension("tmp");
    let bytes = if pretty { serde_json::to_vec_pretty(v) } else { serde_json::to_vec(v) };
    if let Ok(b) = bytes {
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }
}

impl Engine {
    pub fn new() -> Engine {
        let settings: Settings = load(&settings_path());
        win::apply_language(&settings.language);
        let mut persist: Persist = load(&state_path());
        if persist.next_tw_id == 0 {
            persist.next_tw_id = 1;
        }
        let mut log = LogBook::new(settings.log_limit);
        let saved: Vec<ConnEvent> = load(&log_path());
        for e in saved {
            log.push(e);
        }
        let findings: Vec<Finding> = load(&findings_path());
        let next_finding = findings.iter().map(|f| f.id).max().unwrap_or(0) + 1;
        let geo_db = if settings.geo { geo::load_cached().unwrap_or_default() } else { GeoDb::default() };
        Engine {
            stats: Mutex::new(load(&stats_path())),
            stats_dirty: AtomicBool::new(false),
            findings: Mutex::new((next_finding, findings)),
            behav: Mutex::new(Behavior::default()),
            geo: Mutex::new(geo_db),
            geo_state: Mutex::new(geo::load_state()),
            geo_force: AtomicBool::new(false),
            geo_updating: AtomicBool::new(false),
            settings: Mutex::new(settings),
            persist: Mutex::new(persist),
            prompts: Mutex::new(PromptBook::default()),
            log: Mutex::new(log),
            notices: Mutex::new((0, Vec::new())),
            ignored: Mutex::new(HashSet::new()),
            suspicious_seen: Mutex::new(HashSet::new()),
            rules: Mutex::new(Vec::new()),
            rt: Mutex::new(Runtime::default()),
            volumes: Mutex::new(win::volumes()),
            fw_lock: Mutex::new(()),
            rules_dirty_at: AtomicI64::new(0),
            state_dirty: AtomicBool::new(false),
            log_saved_seq: AtomicU64::new(u64::MAX),
            bl: Mutex::new(Index::default()),
            bl_state: Mutex::new(blocklists::load_state()),
            bl_force: AtomicBool::new(false),
            bl_check: AtomicBool::new(false),
            bl_sync: AtomicBool::new(false),
            bl_updating: AtomicBool::new(false),
            bl_rules: AtomicUsize::new(0),
            bl_noticed: Mutex::new(HashMap::new()),
            bl_killed: Mutex::new(HashSet::new()),
            stop: AtomicBool::new(false),
        }
    }

    fn save_settings(&self) {
        save(&settings_path(), &*self.settings.lock().unwrap(), true);
    }
    /// Zustand als geändert markieren – geschrieben wird gesammelt in [`Self::flush_state`] (höchstens alle 10 s).
    fn save_state(&self) {
        self.state_dirty.store(true, Ordering::Relaxed);
    }
    fn flush_state(&self) {
        if self.state_dirty.swap(false, Ordering::Relaxed) {
            // Unter der Sperre serialisieren statt den ganzen Zustand (mit ~900 Regeln) zu kopieren
            save(&state_path(), &*self.persist.lock().unwrap(), false);
        }
    }
    pub fn save_log(&self) {
        let seq = self.log.lock().unwrap().seq;
        if self.log_saved_seq.swap(seq, Ordering::Relaxed) == seq {
            return; // nichts Neues seit dem letzten Speichern
        }
        let items: Vec<ConnEvent> = {
            let l = self.log.lock().unwrap();
            let skip = l.items.len().saturating_sub(PERSIST_LOG);
            l.items.iter().skip(skip).cloned().collect()
        };
        save(&log_path(), &items, false);
    }

    fn notice(&self, level: &str, title: impl Into<String>, text: impl Into<String>) {
        let (title, text) = (title.into(), text.into());
        win::log(&format!("[{level}] {title}: {text}"));
        let mut n = self.notices.lock().unwrap();
        n.0 += 1;
        let seq = n.0;
        n.1.push(Notice { seq, time: win::now_ms(), level: level.into(), title, text });
        let len = n.1.len();
        if len > MAX_NOTICES {
            n.1.drain(..len - MAX_NOTICES);
        }
    }

    fn problem(&self, msg: String) {
        let mut rt = self.rt.lock().unwrap();
        if !rt.problems.contains(&msg) {
            win::log(&format!("Problem: {msg}"));
            rt.problems.push(msg);
        }
    }

    /// Problem mit diesem Anfang (deutsch oder englisch) als erledigt markieren.
    fn clear_problem(&self, de: &str, en: &str) {
        self.rt.lock().unwrap().problems.retain(|p| !p.starts_with(de) && !p.starts_with(en));
    }

    // ───────────────────────────── Regeln ─────────────────────────────

    /// Regelliste neu einlesen (mit Ablaufzeiten der Torwacht-Regeln).
    fn refresh_rules(&self) -> Result<Vec<Rule>, String> {
        let mut rules = {
            let _g = self.fw_lock.lock().unwrap();
            Firewall::open()?.list()?
        };
        let p = self.persist.lock().unwrap();
        for r in rules.iter_mut() {
            if let Some(id) = r.tw_id {
                r.expires = p.expiry.get(&id).map(|e| if e.boot.is_some() { 0 } else { e.at });
            }
        }
        drop(p);
        *self.rules.lock().unwrap() = rules.clone();
        Ok(rules)
    }

    /// Entstehungszeit eintragen: eigene Regeln aus `created`, fremde aus den Meldungen des Wächters.
    fn with_created(&self, mut rules: Vec<Rule>) -> Vec<Rule> {
        let mut p = self.persist.lock().unwrap();
        let added: HashMap<&str, i64> = p
            .changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Added || c.kind == ChangeKind::Modified)
            .filter_map(|c| c.after.as_ref().map(|r| (r.id.as_str(), c.time / 1000)))
            .collect();
        for r in rules.iter_mut() {
            r.created = match r.tw_id {
                Some(id) => p.created.get(&id).copied(),
                None => added.get(r.id.as_str()).copied(),
            };
        }
        drop(added);
        // Einträge gelöschter Regeln vergessen
        let live: HashSet<u64> = rules.iter().filter_map(|r| r.tw_id).collect();
        if !live.is_empty() {
            p.created.retain(|id, _| live.contains(id));
        }
        rules
    }

    fn rules_cached(&self) -> Vec<Rule> {
        let r = self.rules.lock().unwrap().clone();
        if r.is_empty() {
            self.refresh_rules().unwrap_or_default()
        } else {
            r
        }
    }

    /// Nach eigenen Änderungen: Liste neu einlesen und als bekannten Stand für den Wächter übernehmen.
    fn rebaseline(&self) {
        if let Ok(rules) = self.refresh_rules() {
            let mut p = self.persist.lock().unwrap();
            p.baseline = rules;
            p.baseline_set = true;
        }
        self.save_state();
    }

    fn next_tw_id(&self) -> u64 {
        let mut p = self.persist.lock().unwrap();
        let id = p.next_tw_id.max(1);
        p.next_tw_id = id + 1;
        id
    }

    /// Torwacht-Regel anlegen (inkl. Befristung und Fingerabdruck bei Erlauben-Regeln).
    fn add_rule(&self, n: &NewRule) -> Result<u64, String> {
        let id = self.next_tw_id();
        {
            let _g = self.fw_lock.lock().unwrap();
            Firewall::open()?.add(n, id)?;
        }
        let mut p = self.persist.lock().unwrap();
        p.created.insert(id, win::now_s());
        match n.minutes {
            Some(0) => {
                p.expiry.insert(id, Expiry { at: 0, boot: Some(win::boot_id()) });
            }
            Some(m) => {
                p.expiry.insert(id, Expiry { at: win::now_s() + m as i64 * 60, boot: None });
            }
            None => {}
        }
        drop(p);
        if n.action == Action::Allow {
            if let Some(app) = n.app.as_deref().filter(|a| !paths::is_pseudo(a)) {
                self.remember_fingerprint(app);
            }
        }
        Ok(id)
    }

    fn remember_fingerprint(&self, app: &str) {
        if let Some(fp) = apps::fingerprint(app) {
            self.persist.lock().unwrap().apps.insert(paths::normalize(app), fp);
        }
    }

    fn remove_rules(&self, ids: &[String]) -> Result<usize, String> {
        let mut n = 0;
        let mut errors = Vec::new();
        {
            let _g = self.fw_lock.lock().unwrap();
            let fw = Firewall::open()?;
            for id in ids {
                match fw.remove(id) {
                    Ok(r) => {
                        n += 1;
                        if let Some(t) = r.tw_id {
                            self.persist.lock().unwrap().expiry.remove(&t);
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        }
        if n == 0 && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(n)
    }

    fn auto_snapshot(&self, label: &str) {
        if !self.settings.lock().unwrap().auto_snapshots {
            return;
        }
        let count = self.rules.lock().unwrap().len();
        if let Err(e) = snapshots::create(label, true, count) {
            win::log(&format!("Schnappschuss fehlgeschlagen: {e}"));
        }
    }

    // ───────────────────────────── Modus ─────────────────────────────

    fn effective_mode(&self) -> (Mode, Option<String>) {
        let s = self.settings.lock().unwrap().clone();
        // Nur die zwei benötigten Felder lesen – der Zustand enthält ~900 Regeln (Wächter-Grundstand).
        let (learn_until, profile_override) = {
            let p = self.persist.lock().unwrap();
            (p.learn_until, p.profile_override.clone())
        };
        if s.mode == Mode::Learn && learn_until.is_some_and(|t| t > win::now_s()) {
            return (Mode::Learn, None);
        }
        if s.mode == Mode::Lockdown {
            return (Mode::Lockdown, None);
        }
        let networks = self.rt.lock().unwrap().networks.clone();
        if let Some((m, label)) = netprofile::pick(&s.net_profiles, &networks) {
            if profile_override.as_deref() != Some(label.as_str()) {
                return (m, Some(label));
            }
        }
        (if s.mode == Mode::Learn { Mode::Ask } else { s.mode }, None)
    }

    fn apply_mode(&self, mode: Mode) -> Result<(), String> {
        {
            let _g = self.fw_lock.lock().unwrap();
            let fw = Firewall::open()?;
            match mode {
                Mode::Ask => {
                    fw.set_lockdown_rule(false)?;
                    fw.set_block_all_inbound(false)?;
                    fw.set_default_outbound(true)?;
                }
                Mode::Lockdown => {
                    fw.set_default_outbound(true)?;
                    fw.set_lockdown_rule(true)?;
                    fw.set_block_all_inbound(true)?;
                }
                Mode::AllowMost | Mode::Learn | Mode::Off => {
                    fw.set_lockdown_rule(false)?;
                    fw.set_block_all_inbound(false)?;
                    fw.set_default_outbound(false)?;
                }
            }
        }
        self.rt.lock().unwrap().applied = Some(mode);
        self.rebaseline();
        // Im Modus „Aus“ greift auch die Blockliste nicht – Regeln im Hintergrund abgleichen.
        self.bl_sync.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Modus prüfen und bei Bedarf auf die Firewall anwenden.
    fn sync_mode(&self) {
        // Lernmodus abgelaufen?
        {
            let mut s = self.settings.lock().unwrap();
            let mut p = self.persist.lock().unwrap();
            if s.mode == Mode::Learn && !p.learn_until.is_some_and(|t| t > win::now_s()) {
                s.mode = Mode::Ask;
                p.learn_until = None;
                drop(p);
                drop(s);
                self.save_settings();
                self.save_state();
                self.notice("info", t("Lernmodus beendet", "Learning mode finished"), t("Torwacht fragt ab jetzt bei unbekannten Programmen nach.", "From now on, Torwacht asks about unknown programs."));
            }
        }
        let (mode, from) = self.effective_mode();
        let changed = {
            let mut rt = self.rt.lock().unwrap();
            let prev_from = rt.mode_from_profile.clone();
            rt.mode_from_profile = from.clone();
            (rt.applied != Some(mode), prev_from != from)
        };
        if changed.0 {
            match self.apply_mode(mode) {
                Ok(()) => {
                    self.clear_problem("Modus", "Mode");
                    let why = from.map(|n| tx!(" (Netzwerk „{n}“)", " (network “{n}”)")).unwrap_or_default();
                    self.notice("info", tx!("Modus: {}", "Mode: {}", mode.label()), tx!("Torwacht arbeitet jetzt im Modus „{}“{why}.", "Torwacht is now in “{}” mode{why}.", mode.label()));
                }
                Err(e) => self.problem(tx!("Modus „{}“ ließ sich nicht anwenden: {e}", "Mode “{}” could not be applied: {e}", mode.label())),
            }
        }
    }

    fn set_mode(&self, mode: Mode) -> Result<(), String> {
        let label = self.rt.lock().unwrap().mode_from_profile.clone();
        {
            let mut s = self.settings.lock().unwrap();
            let mut p = self.persist.lock().unwrap();
            s.mode = mode;
            p.learn_until = if mode == Mode::Learn { Some(win::now_s() + s.learn_minutes.max(1) as i64 * 60) } else { None };
            // Von Hand gewählt, während ein Netzwerk-Profil aktiv ist: Profil für dieses Netz übersteuern.
            p.profile_override = label;
        }
        self.save_settings();
        self.save_state();
        self.sync_mode();
        Ok(())
    }

    // ───────────────────────────── Ereignisse ─────────────────────────────

    fn services_for(&self, pid: u32) -> Vec<String> {
        let mut rt = self.rt.lock().unwrap();
        let now = win::now_s();
        if now - rt.svc_cache.0 > 10 {
            rt.svc_cache = (now, win::services_by_pid());
        }
        rt.svc_cache.1.get(&pid).cloned().unwrap_or_default()
    }

    fn on_block(&self, xml: &str) {
        let Some(mut ev) = events::parse_wfp_block(xml) else { return };
        ev.app = paths::device_to_dos(&ev.app, &self.volumes.lock().unwrap());
        if ev.time == 0 {
            ev.time = win::now_ms();
        }
        self.new_day().blocked_today += 1;
        let settings = self.settings.lock().unwrap().clone();
        // Angefragte Namen sind passiv mitgelesen und kommen immer; die Rückwärtsauflösung nur auf Wunsch.
        ev.host = if settings.resolve_hosts { net::host(&ev.app, &ev.remote_addr) } else { net::seen_name(&ev.app, &ev.remote_addr) };
        ev.country = self.country(&ev.remote_addr);
        // Ziel auf einer Blockliste: nie nachfragen, protokollieren und melden.
        let listed = self.bl.lock().unwrap().lookup(&ev.remote_addr).map(String::from);
        {
            let day = win::local_day();
            self.stats.lock().unwrap().add_blocked(day, &ev.app, listed.is_some());
            self.stats_dirty.store(true, Ordering::Relaxed);
        }
        if let Some(list) = listed {
            self.new_day().listed_today += 1;
            ev.verdict = Verdict::ListBlocked;
            ev.listed = Some(list.clone());
            if ev.direction == Direction::Out {
                let target = ev.host.clone().unwrap_or_else(|| ev.remote_addr.clone());
                self.notice_listed(&ev.app, &ev.remote_addr, &target, &list, false);
            }
            self.log.lock().unwrap().push(ev);
            return;
        }
        let mode = self.rt.lock().unwrap().applied.unwrap_or(settings.mode);
        // Schnell-Ausstieg für Fälle ohne Nachfrage (spart die Signaturprüfung)
        if !mode.prompts() || paths::is_pseudo(&ev.app) || (ev.direction == Direction::In && !settings.prompt_inbound) {
            self.log.lock().unwrap().push(ev);
            return;
        }
        // Schnellweg: Für dieses Programm ist schon eine Nachfrage offen – nur mitzählen.
        {
            let key = paths::normalize(&ev.app);
            let mut prompts = self.prompts.lock().unwrap();
            let open = prompts.items.iter().any(|p| {
                matches!(p.kind, PromptKind::Connection) && p.event.direction == ev.direction && paths::normalize(&p.event.app) == key
            });
            if open {
                let info = prompts.items.iter().find(|p| paths::normalize(&p.event.app) == key).map(|p| p.app.clone()).unwrap_or_default();
                prompts.offer(&ev, info, win::now_ms());
                drop(prompts);
                ev.verdict = Verdict::Prompted;
                self.log.lock().unwrap().push(ev);
                return;
            }
        }
        let mut info = apps::info(&ev.app);
        if paths::file_name(&ev.app).eq_ignore_ascii_case("svchost.exe") {
            info.services = self.services_for(ev.pid);
        }
        let rules = self.rules_cached();
        let ignored = self.ignored.lock().unwrap().clone();
        let root = win::system_root();
        let reaction = prompt::react(&ev, &info, &prompt::Context { settings: &settings, mode, rules: &rules, ignored: &ignored, system_root: &root });
        match reaction {
            Reaction::LogOnly => {
                self.log.lock().unwrap().push(ev);
            }
            Reaction::Prompt => {
                ev.verdict = Verdict::Prompted;
                let new = self.prompts.lock().unwrap().offer(&ev, info.clone(), win::now_ms());
                if new {
                    win::log(&format!("Nachfrage: {} → {}:{}", ev.app, ev.remote_addr, ev.remote_port));
                }
                self.log.lock().unwrap().push(ev);
            }
            Reaction::AutoAllow => {
                let rule = NewRule {
                    name: tx!("{} – Erlauben (Windows, automatisch)", "{} – Allow (Windows, automatic)", info.title),
                    description: t("Von Torwacht automatisch erlaubt: von Microsoft signiertes Windows-Programm.", "Allowed automatically by Torwacht: Windows program signed by Microsoft.").into(),
                    app: Some(ev.app.clone()),
                    direction: ev.direction,
                    action: Action::Allow,
                    enabled: true,
                    profiles: PROFILE_ALL,
                    ..Default::default()
                };
                match self.add_rule(&rule) {
                    Ok(_) => {
                        ev.verdict = Verdict::AutoAllowed;
                        self.notice("info", t("Automatisch erlaubt", "Allowed automatically"), tx!("{} (Windows-Programm)", "{} (Windows program)", info.title));
                        self.rebaseline();
                    }
                    Err(e) => win::log(&format!("Automatisch erlauben fehlgeschlagen: {e}")),
                }
                self.log.lock().unwrap().push(ev);
            }
            Reaction::BlockSuspicious => {
                if self.block_suspicious(&ev.app, ev.pid, &info) {
                    ev.verdict = Verdict::SuspiciousBlocked;
                }
                self.log.lock().unwrap().push(ev);
            }
        }
    }

    // ───────────────────────────── Verdacht ─────────────────────────────

    /// Verdächtiges Programm dauerhaft blockieren (ein- und ausgehend), offene Verbindungen kappen, melden.
    fn block_suspicious(&self, app: &str, pid: u32, info: &AppInfo) -> bool {
        let reason = info.suspicion.summary();
        let mut ok = true;
        for direction in [Direction::Out, Direction::In] {
            let rule = NewRule {
                name: tx!("{} – Blockiert: Verdacht ({})", "{} – Blocked: suspicious ({})", info.title, if direction == Direction::Out { t("ausgehend", "outbound") } else { t("eingehend", "inbound") }),
                description: tx!("Von Torwacht wegen Verdacht blockiert: {reason}", "Blocked by Torwacht as suspicious: {reason}"),
                app: Some(app.to_string()),
                direction,
                action: Action::Block,
                enabled: true,
                profiles: PROFILE_ALL,
                ..Default::default()
            };
            if let Err(e) = self.add_rule(&rule) {
                win::log(&format!("Verdacht: Blockieren fehlgeschlagen: {e}"));
                ok = false;
            }
        }
        let killed = if pid > 4 { conns::kill_tcp(pid) } else { 0 };
        self.prompts.lock().unwrap().drop_app(app, Direction::Out);
        let extra = match killed {
            0 => String::new(),
            1 => t(" Eine offene Verbindung wurde getrennt.", " One open connection was cut.").into(),
            n => tx!(" {n} offene Verbindungen wurden getrennt.", " {n} open connections were cut."),
        };
        self.notice("warn", t("Verdächtiges Programm blockiert", "Suspicious program blocked"), format!("{} ({})\n{reason}{extra}", info.title, app));
        self.rebaseline();
        ok
    }

    /// Alle 10 s: offene Verbindungen auf Schad-Server (Blocklisten) und verdächtige Programme prüfen.
    fn scan_connections(&self) {
        let settings = self.settings.lock().unwrap().clone();
        let mode = self.rt.lock().unwrap().applied.unwrap_or(settings.mode);
        let listed_on = settings.blocklists && !self.bl.lock().unwrap().is_empty();
        if mode == Mode::Off || (!settings.suspicion && !listed_on) {
            return;
        }
        let list = conns::list();
        if listed_on {
            self.scan_listed(&list);
        }
        if settings.suspicion {
            self.scan_suspicious(&list);
        }
    }

    /// Verdachts-Scan über die offenen Verbindungen – erkennt auch Programme, die nie blockiert wurden
    /// (Modus „Vieles erlauben“/„Lernmodus“ oder durch eine fremde Erlauben-Regel freigegeben).
    fn scan_suspicious(&self, list: &[Connection]) {
        let settings = self.settings.lock().unwrap().clone();
        let mut seen_now: HashSet<String> = HashSet::new();
        let candidates: Vec<Connection> = list
            .iter()
            .cloned()
            .filter(|c| c.protocol == Protocol::Tcp && c.state == "Verbunden" && !conns::is_local(&c.remote_addr) && !paths::is_pseudo(&c.app))
            .filter(|c| seen_now.insert(paths::normalize(&c.app)))
            .collect();
        if candidates.is_empty() {
            return;
        }
        let mut rules: Option<Vec<Rule>> = None;
        for c in candidates {
            let key = paths::normalize(&c.app);
            if self.suspicious_seen.lock().unwrap().contains(&key) || self.ignored.lock().unwrap().contains(&key) {
                continue;
            }
            let info = apps::info(&c.app);
            if !info.suspicion.is_suspicious() {
                continue;
            }
            self.suspicious_seen.lock().unwrap().insert(key.clone());
            let rules = rules.get_or_insert_with(|| self.rules_cached());
            // Hat der Nutzer über Torwacht schon entschieden? Dann respektieren.
            let decided = rules.iter().any(|r| r.is_torwacht() && r.app.as_deref().map(paths::normalize).as_deref() == Some(key.as_str()));
            if decided {
                continue;
            }
            if info.suspicion.level == torwacht_core::suspicion::Level::Danger && settings.block_dangerous {
                self.block_suspicious(&c.app, c.pid, &info);
                continue;
            }
            // „Warnung“: melden und nachfragen – die Verbindung läuft, der Nutzer kann sie aber blockieren.
            let ev = ConnEvent {
                time: win::now_ms(),
                pid: c.pid,
                app: c.app.clone(),
                direction: Direction::Out,
                protocol: c.protocol,
                local_addr: c.local_addr.clone(),
                local_port: c.local_port,
                remote_addr: c.remote_addr.clone(),
                remote_port: c.remote_port,
                host: net::host(&c.app, &c.remote_addr),
                verdict: Verdict::Prompted,
                count: 1,
                seq: 0,
                listed: None,
                country: None,
            };
            {
                let mut p = self.prompts.lock().unwrap();
                if p.offer(&ev, info.clone(), win::now_ms()) {
                    if let Some(last) = p.items.last_mut() {
                        last.active = true;
                    }
                }
            }
            self.log.lock().unwrap().push(ev);
            self.notice("warn", t("Verdächtiges Programm im Netz", "Suspicious program online"), format!("{}: {}", info.title, info.suspicion.summary()));
        }
    }

    // ───────────────────────────── Blocklisten ─────────────────────────────

    /// Laufzeit-Zustand, vorher bei Tageswechsel die Tageszähler zurücksetzen.
    fn new_day(&self) -> std::sync::MutexGuard<'_, Runtime> {
        let mut rt = self.rt.lock().unwrap();
        let day = win::now_s() / 86_400;
        if rt.day != day {
            rt.day = day;
            rt.blocked_today = 0;
            rt.listed_today = 0;
        }
        rt
    }

    /// Hinweis „Verbindung zu Schad-Server“ – je Programm höchstens alle 6 Stunden, je Zieladresse höchstens alle
    /// 10 Minuten. Letzteres verhindert eine zweite Meldung, wenn Windows den Wiederholungsversuch derselben
    /// Verbindung dem Prozess „System“ zuschreibt.
    fn notice_listed(&self, app: &str, addr: &str, target: &str, list: &str, was_open: bool) {
        let key = paths::normalize(app);
        let addr_key = format!("addr:{addr}");
        let now = win::now_ms();
        {
            let mut seen = self.bl_noticed.lock().unwrap();
            let recent_app = seen.get(&key).is_some_and(|t| now - t < 6 * 3600 * 1000);
            let recent_addr = seen.get(&addr_key).is_some_and(|t| now - t < 10 * 60 * 1000);
            seen.insert(addr_key, now);
            if recent_app || recent_addr {
                return;
            }
            if seen.len() > 5000 {
                seen.retain(|_, t| now - *t < 6 * 3600 * 1000);
            }
            seen.insert(key, now);
        }
        let title = if paths::is_pseudo(app) { app.to_string() } else { apps::info(app).title };
        let text = if was_open {
            tx!(
                "{title} hatte eine Verbindung zu {target} – die Adresse steht auf der Liste „{list}“. Das kann auf Schadsoftware hindeuten; prüfe das Programm am besten mit Defender.",
                "{title} had a connection to {target} – the address is on the list “{list}”. This can indicate malware; best scan the program with Defender."
            )
        } else {
            tx!(
                "{title} wollte {target} erreichen – die Adresse steht auf der Liste „{list}“. Das kann auf Schadsoftware hindeuten; prüfe das Programm am besten mit Defender.",
                "{title} tried to reach {target} – the address is on the list “{list}”. This can indicate malware; best scan the program with Defender."
            )
        };
        self.notice("warn", t("Verbindung zu Schad-Server blockiert", "Connection to malicious server blocked"), text);
    }

    /// Bestehende Verbindungen zu gelisteten Adressen kappen (die Regel greift sonst erst beim nächsten Aufbau).
    fn scan_listed(&self, list: &[Connection]) {
        let hits: Vec<(Connection, String)> = {
            let idx = self.bl.lock().unwrap();
            list.iter()
                .filter(|c| c.protocol == Protocol::Tcp && c.state == "Verbunden")
                .filter_map(|c| idx.lookup(&c.remote_addr).map(|l| (c.clone(), l.to_string())))
                .collect()
        };
        for (c, list) in hits {
            let key = format!("{}|{}|{}", c.pid, c.remote_addr, c.remote_port);
            {
                let mut killed = self.bl_killed.lock().unwrap();
                if killed.len() > 2000 {
                    killed.clear();
                }
                if !killed.insert(key) {
                    continue;
                }
            }
            let cut = conns::kill_one(&c);
            win::log(&format!("Blockliste: offene Verbindung {} → {}:{} ({list}) {}", c.app, c.remote_addr, c.remote_port, if cut { "getrennt" } else { "nicht trennbar (IPv6)" }));
            self.new_day().listed_today += 1;
            let host = net::host(&c.app, &c.remote_addr);
            let target = host.clone().unwrap_or_else(|| c.remote_addr.clone());
            self.log.lock().unwrap().push(ConnEvent {
                time: win::now_ms(),
                pid: c.pid,
                app: c.app.clone(),
                direction: Direction::Out,
                protocol: c.protocol,
                local_addr: c.local_addr.clone(),
                local_port: c.local_port,
                remote_addr: c.remote_addr.clone(),
                remote_port: c.remote_port,
                host,
                verdict: Verdict::ListBlocked,
                count: 1,
                seq: 0,
                listed: Some(list.clone()),
                country: None,
            });
            self.notice_listed(&c.app, &c.remote_addr, &target, &list, true);
        }
    }

    /// Zusammengeführte Liste aus den zwischengespeicherten Listen neu aufbauen.
    fn rebuild_index(&self) {
        let s = self.settings.lock().unwrap().clone();
        let lists: Vec<(String, Vec<blocklist::Range>)> = if s.blocklists {
            blocklists::wanted(&s)
                .into_iter()
                .filter(|(_, on)| *on)
                .filter_map(|(w, _)| blocklists::read_cache(&w.id).map(|t| (w.name, blocklist::parse_list(&t).ranges)))
                .collect()
        } else {
            Vec::new()
        };
        *self.bl.lock().unwrap() = Index::build(&lists);
    }

    /// Fällige (oder mit `force` alle) Listen laden, dann Liste und Regeln abgleichen.
    fn update_blocklists(&self, force: bool) {
        let s = self.settings.lock().unwrap().clone();
        let wanted = blocklists::wanted(&s);
        if s.blocklists {
            let now = win::now_ms();
            let need: Vec<blocklists::Wanted> = {
                let st = self.bl_state.lock().unwrap();
                wanted
                    .iter()
                    .filter(|(_, on)| *on)
                    .filter(|(w, _)| force || blocklists::due(st.lists.get(&w.id), now, blocklists::read_cache(&w.id).is_some()))
                    .map(|(w, _)| w.clone())
                    .collect()
            };
            if !need.is_empty() {
                self.bl_updating.store(true, Ordering::Relaxed);
                // Zuerst die Freigabe für den Dienst selbst – im Modus „Nachfragen“ wäre der Download sonst gesperrt.
                self.sync_blocklist_rules();
                for w in need {
                    let result = blocklists::fetch(&w);
                    let mut st = self.bl_state.lock().unwrap();
                    let entry = st.lists.entry(w.id.clone()).or_default();
                    entry.attempt = win::now_ms();
                    match result {
                        Ok(text) => {
                            let p = blocklist::parse_list(&text);
                            if p.ranges.is_empty() {
                                entry.error = Some(t("Die Datei enthält keine gültigen Adressen.", "The file contains no valid addresses.").into());
                            } else {
                                blocklists::write_cache(&w.id, &text);
                                entry.entries = p.ranges.len();
                                entry.skipped = p.invalid + p.unsafe_skipped;
                                entry.updated = Some(win::now_ms());
                                entry.error = None;
                                win::log(&format!("Blockliste „{}“ geladen: {} Einträge", w.name, p.ranges.len()));
                            }
                        }
                        Err(e) => {
                            win::log(&format!("Blockliste „{}“: {e}", w.name));
                            entry.error = Some(e);
                        }
                    }
                }
                let keep: Vec<String> = wanted.iter().map(|(w, _)| w.id.clone()).collect();
                {
                    let mut st = self.bl_state.lock().unwrap();
                    st.lists.retain(|id, _| keep.contains(id));
                    blocklists::save_state(&st);
                }
                blocklists::prune_cache(&keep);
            }
        }
        self.rebuild_index();
        self.sync_blocklist_rules();
        self.bl_updating.store(false, Ordering::Relaxed);
    }

    /// Firewall-Regeln der Blocklisten auf den Sollstand bringen: unveränderte Regeln bleiben, geänderte werden erst
    /// neu angelegt und dann die alten entfernt (keine Lücke im Schutz).
    fn sync_blocklist_rules(&self) {
        let s = self.settings.lock().unwrap().clone();
        let mode = self.rt.lock().unwrap().applied.unwrap_or(s.mode);
        let active = s.blocklists && mode != Mode::Off;
        let (chunks, entries) = {
            let idx = self.bl.lock().unwrap();
            if active {
                (idx.firewall_chunks(), idx.len())
            } else {
                (Vec::new(), 0)
            }
        };
        let names: Vec<String> = blocklists::wanted(&s)
            .into_iter()
            .filter(|(w, on)| *on && blocklists::read_cache(&w.id).is_some())
            .map(|(w, _)| w.name)
            .collect();
        let mut desired: Vec<(u64, NewRule)> = Vec::new();
        // Die Download-Freigabe brauchen Blocklisten und Länder-Datenbank
        if (s.blocklists || s.geo) && mode != Mode::Off {
            let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            desired.push((
                blocklist::SERVICE_RULE_TW_ID,
                NewRule {
                    name: t("Torwacht-Dienst – Blocklisten laden", "Torwacht service – download blocklists").into(),
                    description: tx!("Erlaubt dem Torwacht-Dienst, Blocklisten und Länder-Datenbank herunterzuladen. #h={}", "Allows the Torwacht service to download blocklists and the country database. #h={}", blocklist::chunk_hash(&exe)),
                    app: Some(exe),
                    direction: Direction::Out,
                    action: Action::Allow,
                    enabled: true,
                    protocol: Protocol::Tcp,
                    remote_ports: "80,443".into(),
                    profiles: PROFILE_ALL,
                    ..Default::default()
                },
            ));
        }
        if active {
            let n = chunks.len();
            for direction in [Direction::Out, Direction::In] {
                for (i, c) in chunks.iter().enumerate() {
                    let dir = if direction == Direction::Out { t("ausgehend", "outbound") } else { t("eingehend", "inbound") };
                    let part = if n > 1 { tx!(", Teil {}/{n}", ", part {}/{n}", i + 1) } else { String::new() };
                    desired.push((
                        blocklist::rule_tw_id(direction, i),
                        NewRule {
                            name: tx!("Torwacht – Schad-Server sperren ({dir}{part})", "Torwacht – block malicious servers ({dir}{part})"),
                            description: tx!("Blockliste: {} – {} Adressbereiche insgesamt. #h={}", "Blocklist: {} – {} address ranges in total. #h={}", names.join(", "), entries, blocklist::chunk_hash(c)),
                            direction,
                            action: Action::Block,
                            enabled: true,
                            remote_addresses: c.clone(),
                            profiles: PROFILE_ALL,
                            ..Default::default()
                        },
                    ));
                }
            }
        }
        let Ok(rules) = self.refresh_rules() else { return };
        let current: Vec<&Rule> = rules.iter().filter(|r| r.is_blocklist()).collect();
        let same = |r: &Rule, n: &NewRule| {
            r.enabled && r.name == n.name && blocklist::hash_in_description(&r.description).is_some() && blocklist::hash_in_description(&r.description) == blocklist::hash_in_description(&n.description)
        };
        let mut keep: HashSet<String> = HashSet::new();
        let mut add: Vec<&(u64, NewRule)> = Vec::new();
        for d in &desired {
            match current.iter().find(|r| r.tw_id == Some(d.0) && !keep.contains(&r.id) && same(r, &d.1)) {
                Some(r) => {
                    keep.insert(r.id.clone());
                }
                None => add.push(d),
            }
        }
        let remove: Vec<String> = current.iter().filter(|r| !keep.contains(&r.id)).map(|r| r.id.clone()).collect();
        self.bl_rules.store(chunks.len(), Ordering::Relaxed);
        if add.is_empty() && remove.is_empty() {
            return;
        }
        let mut errors = Vec::new();
        {
            let _g = self.fw_lock.lock().unwrap();
            match Firewall::open() {
                Ok(fw) => {
                    for (id, n) in &add {
                        if let Err(e) = fw.add(n, *id) {
                            errors.push(format!("{}: {e}", n.name));
                        }
                    }
                    for id in &remove {
                        if let Err(e) = fw.remove(id) {
                            errors.push(e);
                        }
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        win::log(&format!("Blocklisten-Regeln: {} angelegt, {} entfernt", add.len(), remove.len()));
        if errors.is_empty() {
            self.clear_problem("Blocklisten", "Blocklists");
        } else {
            self.problem(tx!("Blocklisten: Regeln ließen sich nicht setzen – {}", "Blocklists: rules could not be set – {}", errors.join("; ")));
        }
        self.rebaseline();
    }

    /// Eigener Faden: lädt die Listen beim Start und dann täglich; reagiert auf Einstellungs- und Moduswechsel.
    pub fn blocklist_loop(&self) {
        crate::fw::com_init();
        self.rebuild_index();
        let mut last_check: Option<Instant> = None;
        while !self.stop.load(Ordering::Relaxed) {
            let force = self.bl_force.swap(false, Ordering::Relaxed);
            let check = self.bl_check.swap(false, Ordering::Relaxed);
            let sync = self.bl_sync.swap(false, Ordering::Relaxed);
            let geo_force = self.geo_force.swap(false, Ordering::Relaxed);
            if force || check || last_check.is_none_or(|t| t.elapsed() >= StdDuration::from_secs(600)) {
                last_check = Some(Instant::now());
                self.update_blocklists(force);
                self.update_geo(false);
            } else if geo_force {
                self.update_geo(true);
            } else if sync {
                self.sync_blocklist_rules();
            }
            for _ in 0..10 {
                if self.stop.load(Ordering::Relaxed) || self.bl_force.load(Ordering::Relaxed) || self.bl_check.load(Ordering::Relaxed) || self.geo_force.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(StdDuration::from_millis(200));
            }
        }
    }

    fn blocklist_status(&self) -> BlocklistStatus {
        let s = self.settings.lock().unwrap().clone();
        let mode = self.rt.lock().unwrap().applied.unwrap_or(s.mode);
        let st = self.bl_state.lock().unwrap();
        let lists = blocklists::wanted(&s).iter().map(|(w, on)| blocklists::info(w, *on, st.lists.get(&w.id))).collect();
        BlocklistStatus {
            enabled: s.blocklists,
            active: s.blocklists && mode != Mode::Off,
            updating: self.bl_updating.load(Ordering::Relaxed),
            lists,
            entries: self.bl.lock().unwrap().len(),
            rules: self.bl_rules.load(Ordering::Relaxed),
            hits_today: self.new_day().listed_today,
        }
    }

    // ───────────────────────────── Auswertung & Verhalten ─────────────────────────────

    /// Land einer Adresse (leer, solange die Länder-Datenbank fehlt).
    fn country(&self, addr: &str) -> Option<String> {
        let g = self.geo.lock().unwrap();
        if g.is_empty() {
            return None;
        }
        g.lookup_str(addr)
    }

    /// Jede Sekunde: Datenmengen, Länder und neue Verbindungen in die Tagesstatistik, Uploads und
    /// Verbindungsaufbauten in die Verhaltens-Erkennung.
    fn on_tick(&self, t: etw::Tick) {
        if t.apps.is_empty() && t.connects.is_empty() {
            return;
        }
        let day = win::local_day();
        let (behavior_on, ignore) = {
            let s = self.settings.lock().unwrap();
            (s.behavior, s.behavior_ignore.iter().map(|p| paths::normalize(p)).collect::<HashSet<String>>())
        };
        let countries: Vec<(Option<String>, u64, u64)> = {
            let g = self.geo.lock().unwrap();
            if g.is_empty() {
                Vec::new()
            } else {
                t.remotes.iter().map(|(ip, rx, tx)| (g.lookup(*ip), *rx, *tx)).collect()
            }
        };
        let connects: Vec<(String, IpAddr, u16, Option<String>)> = {
            let g = self.geo.lock().unwrap();
            t.connects
                .into_iter()
                .filter(|(path, ..)| !path.starts_with("PID "))
                .map(|(path, _, ip, port)| {
                    let c = if g.is_empty() { None } else { g.lookup(ip) };
                    (path, ip, port, c)
                })
                .collect()
        };
        {
            let mut st = self.stats.lock().unwrap();
            for (path, v) in &t.apps {
                st.add_traffic(day, path, v[0], v[1]);
            }
            for (c, rx, tx) in &countries {
                if let Some(c) = c {
                    st.add_country_bytes(day, c, *rx, *tx);
                }
            }
            for (path, ip, _, c) in &connects {
                if etw::is_public(ip) {
                    st.add_connection(day, path, c.as_deref());
                }
            }
        }
        self.stats_dirty.store(true, Ordering::Relaxed);
        if !behavior_on {
            return;
        }
        let now = win::now_ms();
        let mut b = self.behav.lock().unwrap();
        for (path, v) in &t.apps {
            if v[2] + v[3] == 0 || paths::is_pseudo(path) {
                continue;
            }
            let key = paths::normalize(path);
            if ignore.contains(&key) {
                continue;
            }
            let e = b.cur.entry(key).or_insert_with(|| (path.clone(), 0, 0));
            e.1 += v[2];
            e.2 += v[3];
        }
        for (path, ip, port, _) in connects {
            if !etw::is_public(&ip) || paths::is_pseudo(&path) {
                continue;
            }
            let key = paths::normalize(&path);
            if ignore.contains(&key) {
                continue;
            }
            if b.conns.len() > 20_000 {
                b.conns.clear();
            }
            let e = b.conns.entry((key, ip, port)).or_insert_with(|| (path.clone(), VecDeque::new(), 0));
            e.1.push_back(now);
            while e.1.len() > BEACON_KEEP {
                e.1.pop_front();
            }
        }
    }

    /// Jede Minute: Upload-Fenster weiterschieben und auf Auffälligkeiten prüfen.
    fn behavior_minute(&self) {
        let s = self.settings.lock().unwrap().clone();
        let mode = self.rt.lock().unwrap().applied.unwrap_or(s.mode);
        if !s.behavior || mode == Mode::Off {
            *self.behav.lock().unwrap() = Behavior::default();
            return;
        }
        let ignore: HashSet<String> = s.behavior_ignore.iter().map(|p| paths::normalize(p)).collect();
        let now = win::now_ms();
        let threshold = s.upload_alert_mb.max(10) as u64 * 1_048_576;
        let low = threshold.min(50 * 1_048_576);
        // Kandidaten unter der Sperre sammeln, prüfen (Signatur kostet Zeit) ohne sie
        let mut uploads: Vec<(String, String, u64, u64)> = Vec::new();
        let mut beacons: Vec<(String, String, IpAddr, u16, behavior::Beacon)> = Vec::new();
        {
            let mut b = self.behav.lock().unwrap();
            // Neue Minute anhängen – Programme ohne Verkehr in dieser Minute bekommen eine leere
            let cur = std::mem::take(&mut b.cur);
            let mut minutes = std::mem::take(&mut b.minutes);
            let keys: HashSet<String> = minutes.keys().chain(cur.keys()).cloned().collect();
            b.reported.retain(|_, t| now - *t < 24 * 3600 * 1000);
            for key in keys {
                let (path, rx, tx) = match cur.get(&key) {
                    Some(c) => c.clone(),
                    None => (minutes[&key].0.clone(), 0, 0),
                };
                let e = minutes.entry(key.clone()).or_insert_with(|| (path.clone(), VecDeque::new()));
                e.1.push_back((rx, tx));
                while e.1.len() > 15 {
                    e.1.pop_front();
                }
                let (srx, stx) = e.1.iter().fold((0u64, 0u64), |a, x| (a.0 + x.0, a.1 + x.1));
                if !ignore.contains(&key) && behavior::upload_alert(stx, srx, low) && !b.reported.contains_key(&format!("up|{key}")) {
                    uploads.push((key.clone(), path, srx, stx));
                }
            }
            minutes.retain(|_, (_, q)| q.iter().any(|x| x.0 + x.1 > 0));
            b.minutes = minutes;
            b.conns.retain(|_, (_, times, _)| times.back().is_some_and(|t| now - t < 2 * 3600 * 1000));
            for ((key, ip, port), (path, times, checked)) in b.conns.iter_mut() {
                if times.len() < behavior::MIN_EVENTS || times.len() == *checked && times.len() < BEACON_KEEP {
                    continue;
                }
                *checked = times.len();
                if ignore.contains(key) {
                    continue;
                }
                let v: Vec<i64> = times.iter().copied().collect();
                if let Some(bc) = behavior::beacon(&v) {
                    beacons.push((key.clone(), path.clone(), *ip, *port, bc));
                }
            }
            beacons.retain(|(key, _, ip, port, _)| !b.reported.contains_key(&format!("bc|{key}|{ip}|{port}")));
        }
        for (key, path, rx, tx) in uploads {
            let info = apps::info(&path);
            let trusted = info.signature.valid && !info.suspicion.is_suspicious();
            if trusted && !behavior::upload_alert(tx, rx, threshold) {
                continue;
            }
            self.behav.lock().unwrap().reported.insert(format!("up|{key}"), now);
            let title = t("Ungewöhnlich viel hochgeladen", "Unusually large upload").to_string();
            let text = tx!(
                "{} hat in den letzten 15 Minuten {} ins Internet gesendet, aber nur {} empfangen.{}",
                "{} sent {} to the internet in the last 15 minutes but received only {}.{}",
                info.title,
                fmt_bytes(tx),
                fmt_bytes(rx),
                if trusted {
                    t(" Bei Cloud-Sicherungen oder Uploads, die du selbst gestartet hast, ist das normal.", " That's normal for cloud backups or uploads you started yourself.")
                } else {
                    t(" Das Programm ist nicht vertrauenswürdig signiert – prüfe es am besten mit Defender.", " The program has no trustworthy signature – best scan it with Defender.")
                }
            );
            self.add_finding("warn", &path, FindingKind::Upload { tx, rx, minutes: 15 }, title, text);
        }
        for (key, path, ip, port, bc) in beacons {
            self.behav.lock().unwrap().reported.insert(format!("bc|{key}|{ip}|{port}"), now);
            let info = apps::info(&path);
            let addr = ip.to_string();
            let listed = self.bl.lock().unwrap().lookup(&addr).map(String::from);
            let warn = !info.signature.valid || info.suspicion.is_suspicious() || listed.is_some();
            let host = net::host(&path, &addr);
            let country = self.country(&addr);
            let target = format!("{}:{port}", host.clone().unwrap_or_else(|| addr.clone()));
            let text = tx!(
                "{} verbindet sich {} mit {target}{} – bisher {}-mal.{}",
                "{} connects to {target}{} {} – {} times so far.{}",
                info.title,
                // Englisch: Land vor dem Abstand („… (US) every 3 minutes“)
                if torwacht_core::l10n::english() { country.as_deref().map(|c| format!(" ({c})")).unwrap_or_default() } else { behavior::interval_text(bc.interval_s) },
                if torwacht_core::l10n::english() { behavior::interval_text(bc.interval_s) } else { country.as_deref().map(|c| format!(" ({c})")).unwrap_or_default() },
                bc.count,
                if warn {
                    t(
                        " Bei unsignierten oder verdächtigen Programmen ist das ein typisches Zeichen für Schadsoftware, die auf Befehle wartet.",
                        " For unsigned or suspicious programs, this is a typical sign of malware waiting for commands.",
                    )
                } else {
                    t(" Bei signierten Programmen ist das meist harmlos (Statusabfragen, Synchronisation).", " For signed programs, this is usually harmless (status checks, sync).")
                }
            );
            let title = if warn { t("Meldet sich regelmäßig bei einem Server", "Regularly checks in with a server") } else { t("Regelmäßige Verbindungen", "Regular connections") };
            self.add_finding(
                if warn { "warn" } else { "info" },
                &path,
                FindingKind::Beacon { remote: addr, port, host, country, interval_s: bc.interval_s.round() as u32, count: bc.count as u32 },
                title.into(),
                text,
            );
        }
    }

    fn add_finding(&self, level: &str, app: &str, kind: FindingKind, title: String, text: String) {
        {
            let mut f = self.findings.lock().unwrap();
            let id = f.0;
            f.0 += 1;
            f.1.push(Finding { id, time: win::now_ms(), app: app.to_string(), kind, level: level.into(), title: title.clone(), text: text.clone(), dismissed: false });
            let len = f.1.len();
            if len > MAX_FINDINGS {
                // Erledigte und Hinweise zuerst verwerfen
                f.1.sort_by_key(|x| (!x.dismissed && x.level == "warn", x.time));
                f.1.drain(..len - MAX_FINDINGS);
                f.1.sort_by_key(|x| x.time);
            }
        }
        self.stats_dirty.store(true, Ordering::Relaxed);
        win::log(&format!("Verhalten [{level}] {app}: {text}"));
        if level == "warn" {
            self.notice("warn", title, text);
        }
    }

    fn save_stats(&self) {
        if self.stats_dirty.swap(false, Ordering::Relaxed) {
            {
                let mut st = self.stats.lock().unwrap();
                st.prune(win::local_day());
                save(&stats_path(), &*st, false);
            }
            save(&findings_path(), &self.findings.lock().unwrap().1, false);
        }
    }

    fn report(&self, days: u32, offset: u32) -> stats::Report {
        let to = win::local_day() - offset as i64;
        let mut r = stats::build(&self.stats.lock().unwrap(), to, days.clamp(1, 62) as i64);
        let off = win::utc_offset_s();
        r.findings = self
            .findings
            .lock()
            .unwrap()
            .1
            .iter()
            .filter(|f| (r.from..=r.to).contains(&(f.time / 1000 + off).div_euclid(86_400)))
            .rev()
            .cloned()
            .collect();
        r
    }

    /// Länder-Datenbank laden, wenn fällig (läuft im Blocklisten-Faden).
    fn update_geo(&self, force: bool) {
        let s = self.settings.lock().unwrap().clone();
        if !s.geo {
            let mut g = self.geo.lock().unwrap();
            if !g.is_empty() {
                *g = GeoDb::default();
            }
            return;
        }
        let have = !self.geo.lock().unwrap().is_empty();
        if !have {
            if let Some(db) = geo::load_cached() {
                *self.geo.lock().unwrap() = db;
            }
        }
        let have = !self.geo.lock().unwrap().is_empty();
        let now = win::now_ms();
        if !force && !geo::due(&self.geo_state.lock().unwrap(), have, now) {
            return;
        }
        self.geo_updating.store(true, Ordering::Relaxed);
        // Die Download-Freigabe des Dienstes muss stehen (Modus „Nachfragen“)
        self.sync_blocklist_rules();
        let result = geo::download(now / 1000);
        let mut st = self.geo_state.lock().unwrap();
        st.attempt = now;
        match result {
            Ok((db, month)) => {
                win::log(&format!("Länder-Datenbank {month} geladen: {} Bereiche", db.len()));
                st.entries = db.len();
                st.month = Some(month);
                st.updated = Some(now);
                st.error = None;
                *self.geo.lock().unwrap() = db;
            }
            Err(e) => {
                win::log(&format!("Länder-Datenbank: {e}"));
                st.error = Some(e);
            }
        }
        geo::save_state(&st);
        drop(st);
        self.geo_updating.store(false, Ordering::Relaxed);
    }

    fn geo_status(&self) -> GeoStatus {
        let st = self.geo_state.lock().unwrap().clone();
        GeoStatus {
            enabled: self.settings.lock().unwrap().geo,
            updating: self.geo_updating.load(Ordering::Relaxed),
            entries: self.geo.lock().unwrap().len(),
            month: st.month,
            updated: st.updated,
            error: st.error,
        }
    }

    fn on_firewall_event(&self, xml: &str) {
        if let Some(r) = events::parse_rule_event(xml) {
            let mut rt = self.rt.lock().unwrap();
            let now = win::now_ms();
            rt.rule_events.retain(|(t, _, _)| now - *t < 120_000);
            rt.rule_events.push((now, r.rule_name, r.modifying_app));
            self.rules_dirty_at.store(now, Ordering::Relaxed);
        }
    }

    // ───────────────────────────── Wächter ─────────────────────────────

    fn check_rules(&self) {
        let Ok(current) = self.refresh_rules() else { return };
        let settings = self.settings.lock().unwrap().clone();
        let mode = self.rt.lock().unwrap().applied.unwrap_or(settings.mode);
        let mut p = self.persist.lock().unwrap();
        if !p.baseline_set || !settings.watcher || mode == Mode::Off {
            p.baseline = current;
            p.baseline_set = true;
            drop(p);
            self.save_state();
            return;
        }
        let diffs = changes::diff(&p.baseline, &current);
        p.baseline = current;
        if diffs.is_empty() {
            return;
        }
        let rule_events = self.rt.lock().unwrap().rule_events.clone();
        let mut notes = Vec::new();
        for d in diffs {
            let name = d.after.as_ref().or(d.before.as_ref()).map(|r| r.name.clone()).unwrap_or_default();
            let by = rule_events.iter().rev().find(|(_, n, _)| *n == name).and_then(|(_, _, a)| a.clone());
            p.next_change_id += 1;
            let shown = d.after.as_ref().or(d.before.as_ref()).map(|r| r.display.clone()).unwrap_or_default();
            let who = by.as_deref().map(|b| tx!(" von {}", " by {}", paths::file_name(b))).unwrap_or_default();
            notes.push(match d.kind {
                ChangeKind::Added => tx!("Neue Regel „{shown}“{who}", "New rule “{shown}”{who}"),
                ChangeKind::Modified => tx!("Regel „{shown}“ geändert{who}", "Rule “{shown}” changed{who}"),
                ChangeKind::Removed => tx!("Regel „{shown}“ gelöscht{who}", "Rule “{shown}” deleted{who}"),
            });
            let id = p.next_change_id;
            p.changes.push(RuleChange { id, time: win::now_ms(), kind: d.kind, before: d.before, after: d.after, by, state: ChangeState::Open });
        }
        let len = p.changes.len();
        if len > MAX_CHANGES {
            p.changes.drain(..len - MAX_CHANGES);
        }
        drop(p);
        self.save_state();
        let title = if notes.len() == 1 { t("Firewall-Regel geändert", "Firewall rule changed").to_string() } else { tx!("{} Firewall-Regeln geändert", "{} firewall rules changed", notes.len()) };
        self.notice("warn", title, notes.into_iter().take(3).collect::<Vec<_>>().join("\n"));
    }

    fn resolve_change(&self, id: u64, accept: bool) -> Result<(), String> {
        let change = {
            let p = self.persist.lock().unwrap();
            p.changes.iter().find(|c| c.id == id).cloned().ok_or(t("Änderung nicht gefunden", "Change not found"))?
        };
        if change.state != ChangeState::Open {
            return Err(t("Diese Änderung wurde bereits bearbeitet.", "This change has already been handled.").into());
        }
        if !accept {
            let _g = self.fw_lock.lock().unwrap();
            let fw = Firewall::open()?;
            let current = fw.list()?;
            match change.kind {
                ChangeKind::Added => {
                    let after = change.after.as_ref().ok_or(t("Regel fehlt", "Rule missing"))?;
                    if let Some(r) = current.iter().find(|r| r.identity() == after.identity()) {
                        fw.remove(&r.id)?;
                    }
                }
                ChangeKind::Removed => {
                    fw.restore(change.before.as_ref().ok_or(t("Regel fehlt", "Rule missing"))?)?;
                }
                ChangeKind::Modified => {
                    let before = change.before.as_ref().ok_or(t("Regel fehlt", "Rule missing"))?;
                    let after = change.after.as_ref().ok_or(t("Regel fehlt", "Rule missing"))?;
                    if let Some(r) = current.iter().find(|r| r.identity() == after.identity()) {
                        if r.identity() == before.identity() {
                            // nur Ein/Aus geändert
                            fw.set_enabled(&r.id, before.enabled)?;
                        } else {
                            fw.remove(&r.id)?;
                            fw.restore(before)?;
                        }
                    } else {
                        fw.restore(before)?;
                    }
                }
            }
        }
        {
            let mut p = self.persist.lock().unwrap();
            if let Some(c) = p.changes.iter_mut().find(|c| c.id == id) {
                c.state = if accept { ChangeState::Accepted } else { ChangeState::Reverted };
            }
        }
        self.rebaseline();
        Ok(())
    }

    // ───────────────────────────── Hash-Schutz ─────────────────────────────

    fn check_hashes(&self) {
        let settings = self.settings.lock().unwrap().clone();
        if !settings.hash_check {
            return;
        }
        let rules = self.rules_cached();
        let mut apps_seen: Vec<String> = rules
            .iter()
            .filter(|r| r.is_torwacht() && !r.is_blocklist() && r.enabled && r.action == Action::Allow)
            .filter_map(|r| r.app.clone())
            .filter(|a| !paths::is_pseudo(a))
            .collect();
        apps_seen.sort_by_key(|a| paths::normalize(a));
        apps_seen.dedup_by_key(|a| paths::normalize(a));

        // Nur speichern, wenn sich wirklich etwas geändert hat (der Zustand ist mehrere hundert KB groß).
        let mut changed = false;
        for app in apps_seen {
            let key = paths::normalize(&app);
            let known = self.persist.lock().unwrap().apps.get(&key).cloned();
            let Some((size, modified)) = apps::stat(&app) else { continue };
            let Some(known) = known else {
                self.remember_fingerprint(&app);
                changed = true;
                continue;
            };
            if !trust::needs_rehash(&known, size, modified) {
                continue;
            }
            let Some(new) = apps::fingerprint(&app) else { continue };
            changed = true;
            match trust::judge(&known, &new, settings.accept_signed_updates) {
                trust::ChangeVerdict::Same => {
                    self.persist.lock().unwrap().apps.insert(key, new);
                }
                trust::ChangeVerdict::TrustedUpdate => {
                    self.persist.lock().unwrap().apps.insert(key, new.clone());
                    let info = apps::info(&app);
                    self.notice("info", t("Programm aktualisiert", "Program updated"), tx!("{} – gleicher Herausgeber ({}), Freigabe bleibt.", "{} – same publisher ({}), allow rule stays.", info.title, new.signature.signer.unwrap_or_default()));
                }
                trust::ChangeVerdict::Suspicious => {
                    // Freigaben aussetzen, bis der Nutzer entschieden hat
                    let ids: Vec<String> = rules
                        .iter()
                        .filter(|r| r.is_torwacht() && r.enabled && r.action == Action::Allow && r.app.as_deref().map(paths::normalize).as_deref() == Some(key.as_str()))
                        .map(|r| r.id.clone())
                        .collect();
                    {
                        let _g = self.fw_lock.lock().unwrap();
                        if let Ok(fw) = Firewall::open() {
                            for id in &ids {
                                let _ = fw.set_enabled(id, false);
                            }
                        }
                    }
                    let info = apps::info(&app);
                    self.prompts.lock().unwrap().offer_changed(info.clone(), known, new, win::now_ms());
                    self.notice("warn", t("Programm verändert", "Program changed"), tx!("{} hat sich verändert. Die Freigabe ist ausgesetzt, bis du entscheidest.", "{} has changed. Its allow rule is suspended until you decide.", info.title));
                    self.rebaseline();
                }
            }
        }
        if changed {
            self.save_state();
        }
    }

    // ───────────────────────────── Lernmodus & Befristungen ─────────────────────────────

    fn learn_tick(&self) {
        if self.rt.lock().unwrap().applied != Some(Mode::Learn) {
            return;
        }
        let rules = self.rules_cached();
        let mut known: HashSet<String> = rules
            .iter()
            .filter(|r| r.enabled && r.direction == Direction::Out)
            .filter_map(|r| r.app.as_deref().map(paths::normalize))
            .collect();
        let mut added = false;
        for c in conns::list() {
            if c.protocol != Protocol::Tcp || conns::is_local(&c.remote_addr) || paths::is_pseudo(&c.app) || c.state == "Lauscht" {
                continue;
            }
            let key = paths::normalize(&c.app);
            if !known.insert(key) {
                continue;
            }
            let info = apps::info(&c.app);
            // Verdächtige Programme werden nie automatisch gelernt – darum kümmert sich der Verdachts-Scan.
            if self.settings.lock().unwrap().suspicion && info.suspicion.is_suspicious() {
                continue;
            }
            let rule = NewRule {
                name: tx!("{} – Erlauben (gelernt)", "{} – Allow (learned)", info.title),
                description: t("Im Lernmodus von Torwacht angelegt.", "Created by Torwacht in learning mode.").into(),
                app: Some(c.app.clone()),
                direction: Direction::Out,
                action: Action::Allow,
                enabled: true,
                profiles: PROFILE_ALL,
                ..Default::default()
            };
            if self.add_rule(&rule).is_ok() {
                added = true;
                self.log.lock().unwrap().push(ConnEvent {
                    time: win::now_ms(),
                    pid: c.pid,
                    app: c.app.clone(),
                    direction: Direction::Out,
                    protocol: c.protocol,
                    local_addr: c.local_addr,
                    local_port: c.local_port,
                    remote_addr: c.remote_addr.clone(),
                    remote_port: c.remote_port,
                    host: net::host(&c.app, &c.remote_addr),
                    verdict: Verdict::Learned,
                    count: 1,
                    seq: 0,
                    listed: None,
                    country: None,
                });
            }
        }
        if added {
            self.rebaseline();
        }
    }

    fn expire_tick(&self) {
        if self.persist.lock().unwrap().expiry.is_empty() {
            return;
        }
        let now = win::now_s();
        let boot = win::boot_id();
        let rules = self.rules_cached();
        let expiry = self.persist.lock().unwrap().expiry.clone();
        let mut due: Vec<String> = Vec::new();
        let mut gone: Vec<u64> = Vec::new();
        for (tw, e) in &expiry {
            let expired = match e.boot {
                // Boot-Kennung auf 10 s gerundet; kleine Abweichungen durch Zeitkorrekturen tolerieren
                Some(b) => (b - boot).abs() > 120,
                None => e.at > 0 && e.at <= now,
            };
            if expired {
                let ids: Vec<String> = rules.iter().filter(|r| r.is_torwacht() && r.tw_id == Some(*tw)).map(|r| r.id.clone()).collect();
                if ids.is_empty() {
                    gone.push(*tw);
                }
                due.extend(ids);
            }
        }
        if !gone.is_empty() {
            let mut p = self.persist.lock().unwrap();
            for g in gone {
                p.expiry.remove(&g);
            }
        }
        if !due.is_empty() {
            match self.remove_rules(&due) {
                Ok(n) => win::log(&format!("{n} befristete Regel(n) abgelaufen")),
                Err(e) => win::log(&format!("Befristete Regeln entfernen: {e}")),
            }
            self.rebaseline();
        }
    }

    /// Netzwerke (für Netzwerk-Profile) – billig, alle 5 s.
    fn update_networks(&self) {
        let networks = net::networks();
        self.rt.lock().unwrap().networks = networks;
    }

    /// Seltener Gesundheits-Check (Firewall an, Überwachung an, altes Tool) – alle 30 s.
    fn update_runtime(&self) {
        self.update_networks();
        let legacy = win::service_running(LEGACY_SERVICE);
        let audit = evt::audit_enabled();
        let fw_on = Firewall::open().map(|f| f.enabled()).unwrap_or(false);
        let mut rt = self.rt.lock().unwrap();
        rt.legacy_running = legacy;
        rt.audit_enabled = audit.unwrap_or(rt.audit_enabled);
        rt.firewall_enabled = fw_on;
    }

    // ───────────────────────────── Hauptschleife ─────────────────────────────

    pub fn run(&self, events: Receiver<(Source, String)>) {
        win::log("Dienst gestartet");
        // Erste Einrichtung: Überwachung einschalten, Ausgangs-Schnappschuss
        let first = !self.persist.lock().unwrap().initialized;
        if evt::audit_enabled() != Some(true) {
            match evt::enable_audit() {
                Ok(()) => win::log("Überwachung der blockierten Verbindungen eingeschaltet"),
                Err(e) => self.problem(tx!("Überwachung: {e}", "Auditing: {e}")),
            }
        }
        let _ = self.refresh_rules();
        if first {
            let count = self.rules.lock().unwrap().len();
            match snapshots::create(t("Vor Torwacht (Ausgangszustand)", "Before Torwacht (initial state)"), false, count) {
                Ok(_) => win::log("Ausgangs-Schnappschuss angelegt"),
                Err(e) => self.problem(tx!("Ausgangs-Schnappschuss: {e}", "Initial snapshot: {e}")),
            }
            self.persist.lock().unwrap().initialized = true;
            self.save_state();
        } else if snapshots::list().iter().filter(|s| s.automatic).all(|s| win::now_ms() - s.time > 86_400_000) {
            self.auto_snapshot(t("Täglicher Schnappschuss", "Daily snapshot"));
        }
        self.update_runtime();
        self.expire_tick();
        self.sync_mode();
        self.check_rules();

        let mut last_1s = Instant::now();
        let mut last_5s = Instant::now();
        let mut last_30s = Instant::now();
        let mut last_watch = Instant::now();
        let mut last_scan = Instant::now() - StdDuration::from_secs(8);
        let mut last_hash = Instant::now() - StdDuration::from_secs(100);
        let mut last_flush = Instant::now();
        let mut last_save = Instant::now();
        let mut last_min = Instant::now();
        while !self.stop.load(Ordering::Relaxed) {
            // Wartet auf Ereignisse; ohne Ereignisse wacht die Schleife nur einmal pro Sekunde auf.
            match events.recv_timeout(StdDuration::from_millis(1000)) {
                Ok((Source::Security, xml)) => self.on_block(&xml),
                Ok((Source::Firewall, xml)) => self.on_firewall_event(&xml),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => break,
            }
            if last_1s.elapsed() >= StdDuration::from_secs(1) {
                last_1s = Instant::now();
                self.on_tick(etw::tick());
                let dirty = self.rules_dirty_at.load(Ordering::Relaxed);
                if dirty > 0 && win::now_ms() - dirty > 1500 {
                    self.rules_dirty_at.store(0, Ordering::Relaxed);
                    self.check_rules();
                }
            }
            if last_scan.elapsed() >= StdDuration::from_secs(10) {
                last_scan = Instant::now();
                self.scan_connections();
            }
            if last_5s.elapsed() >= StdDuration::from_secs(5) {
                last_5s = Instant::now();
                self.update_networks();
                self.sync_mode();
                self.learn_tick();
            }
            if last_30s.elapsed() >= StdDuration::from_secs(30) {
                last_30s = Instant::now();
                self.update_runtime();
                self.expire_tick();
            }
            // Regeländerungen meldet das Firewall-Protokoll sofort; der volle Abgleich ist nur das Sicherheitsnetz,
            // falls ein Ereignis verloren geht (z. B. während der Dienst neu startet).
            if last_watch.elapsed() >= StdDuration::from_secs(300) {
                last_watch = Instant::now();
                self.check_rules();
            }
            if last_hash.elapsed() >= StdDuration::from_secs(120) {
                last_hash = Instant::now();
                self.check_hashes();
            }
            if last_flush.elapsed() >= StdDuration::from_secs(10) {
                last_flush = Instant::now();
                self.flush_state();
            }
            if last_min.elapsed() >= StdDuration::from_secs(60) {
                last_min = Instant::now();
                self.behavior_minute();
            }
            if last_save.elapsed() >= StdDuration::from_secs(300) {
                last_save = Instant::now();
                self.save_log();
                self.save_stats();
            }
        }
        self.save_log();
        self.save_stats();
        self.flush_state();
        win::log("Dienst beendet");
    }

    // ───────────────────────────── Anfragen ─────────────────────────────

    fn status(&self) -> Status {
        let s = self.settings.lock().unwrap().clone();
        let p = self.persist.lock().unwrap();
        let rt = self.rt.lock().unwrap();
        let rules = self.rules.lock().unwrap();
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            mode: rt.applied.unwrap_or(s.mode),
            mode_from_profile: rt.mode_from_profile.clone(),
            learn_until: p.learn_until,
            firewall_enabled: rt.firewall_enabled,
            audit_enabled: rt.audit_enabled,
            networks: rt.networks.clone(),
            pending: self.prompts.lock().unwrap().items.len(),
            open_changes: p.changes.iter().filter(|c| c.state == ChangeState::Open).count(),
            rules_total: rules.len(),
            rules_torwacht: rules.iter().filter(|r| r.is_torwacht()).count(),
            blocked_today: rt.blocked_today,
            log_seq: self.log.lock().unwrap().seq,
            notice_seq: self.notices.lock().unwrap().0,
            legacy_running: rt.legacy_running,
            problems: rt.problems.clone(),
            quiet_fullscreen: s.quiet_fullscreen,
            blocklist_entries: if s.blocklists && rt.applied != Some(Mode::Off) { self.bl.lock().unwrap().len() } else { 0 },
            blocklist_hits_today: if rt.day == win::now_s() / 86_400 { rt.listed_today } else { 0 },
            findings_open: self.findings.lock().unwrap().1.iter().filter(|f| !f.dismissed && f.level == "warn").count(),
        }
    }

    fn decide(&self, id: u64, d: Decision) -> Result<(), String> {
        let p = self.prompts.lock().unwrap().take(id).ok_or(t("Diese Nachfrage gibt es nicht mehr.", "This prompt no longer exists."))?;
        let result = match &p.kind {
            PromptKind::Connection => {
                if d.ignore {
                    self.ignored.lock().unwrap().insert(paths::normalize(&p.event.app));
                    Ok(())
                } else {
                    let rule = prompt::rule_from_decision(&p, &d);
                    self.add_rule(&rule).map(|_| ())
                }
            }
            PromptKind::Changed { new, .. } => {
                let key = paths::normalize(&p.app.path);
                let rules = self.refresh_rules()?;
                let mine: Vec<&Rule> = rules
                    .iter()
                    .filter(|r| r.is_torwacht() && r.action == Action::Allow && r.app.as_deref().map(paths::normalize).as_deref() == Some(key.as_str()))
                    .collect();
                if d.action == Action::Allow {
                    {
                        let _g = self.fw_lock.lock().unwrap();
                        let fw = Firewall::open()?;
                        for r in &mine {
                            fw.set_enabled(&r.id, true)?;
                        }
                    }
                    self.persist.lock().unwrap().apps.insert(key, new.clone());
                    Ok(())
                } else {
                    let ids: Vec<String> = mine.iter().map(|r| r.id.clone()).collect();
                    self.remove_rules(&ids)?;
                    self.persist.lock().unwrap().apps.remove(&key);
                    let block = NewRule {
                        name: tx!("{} – Blockieren (verändert)", "{} – Block (changed)", p.app.title),
                        description: t("Von Torwacht blockiert: Programmdatei hat sich verändert.", "Blocked by Torwacht: the program file has changed.").into(),
                        app: Some(p.app.path.clone()),
                        direction: Direction::Out,
                        action: Action::Block,
                        enabled: true,
                        profiles: PROFILE_ALL,
                        ..Default::default()
                    };
                    self.add_rule(&block).map(|_| ())
                }
            }
        };
        if let Err(e) = &result {
            // Nachfrage zurücklegen, damit sie nicht verloren geht
            self.prompts.lock().unwrap().items.push(p);
            return Err(e.clone());
        }
        // Weitere offene Nachfragen zum selben Programm erledigen sich mit der Regel
        if !d.ignore && matches!(p.kind, PromptKind::Connection) && d.target == Target::App {
            self.prompts.lock().unwrap().drop_app(&p.event.app, p.event.direction);
        }
        self.rebaseline();
        Ok(())
    }

    fn update_rule(&self, id: &str, n: &NewRule) -> Result<(), String> {
        let rules = self.refresh_rules()?;
        let old = rules.iter().find(|r| r.id == id).cloned().ok_or(t("Regel nicht gefunden – wurde sie inzwischen geändert?", "Rule not found – has it been changed in the meantime?"))?;
        if old.is_torwacht() {
            self.remove_rules(&[old.id.clone()])?;
            let id = self.add_rule(n)?;
            // Bearbeiten legt die Regel neu an – Entstehungszeit beibehalten
            let mut p = self.persist.lock().unwrap();
            if let Some(t) = old.tw_id.and_then(|o| p.created.get(&o).copied()) {
                p.created.insert(id, t);
            }
        } else {
            let updated = Rule {
                name: n.name.clone(),
                description: n.description.clone(),
                app: n.app.clone().filter(|a| !a.trim().is_empty()),
                service: n.service.clone().filter(|a| !a.trim().is_empty()),
                direction: n.direction,
                action: n.action,
                enabled: n.enabled,
                protocol: n.protocol,
                local_ports: n.local_ports.clone(),
                remote_ports: n.remote_ports.clone(),
                remote_addresses: n.remote_addresses.clone(),
                profiles: if n.profiles == 0 { PROFILE_ALL } else { n.profiles },
                ..old.clone()
            };
            let _g = self.fw_lock.lock().unwrap();
            let fw = Firewall::open()?;
            fw.remove(&old.id)?;
            if let Err(e) = fw.restore(&updated) {
                // Alte Regel wiederherstellen, damit nichts verloren geht
                let _ = fw.restore(&old);
                return Err(e);
            }
        }
        Ok(())
    }

    fn export_rules(&self) -> Result<String, String> {
        let rules: Vec<Rule> = self.refresh_rules()?.into_iter().filter(|r| r.is_torwacht() && !r.is_lockdown() && !r.is_blocklist()).collect();
        #[derive(Serialize)]
        struct Export<'a> {
            torwacht: u32,
            exported: i64,
            rules: &'a [Rule],
        }
        serde_json::to_string_pretty(&Export { torwacht: 1, exported: win::now_ms(), rules: &rules }).map_err(|e| e.to_string())
    }

    fn import_rules(&self, json: &str) -> Result<usize, String> {
        #[derive(Deserialize)]
        struct Import {
            rules: Vec<Rule>,
        }
        let data: Import = serde_json::from_str(json).map_err(|e| tx!("Datei nicht lesbar: {e}", "File not readable: {e}"))?;
        let existing: HashSet<String> = self.refresh_rules()?.iter().map(|r| r.effect_key()).collect();
        self.auto_snapshot(t("Vor dem Import", "Before import"));
        let mut n = 0;
        for r in data.rules.iter().filter(|r| !existing.contains(&r.effect_key())) {
            let rule = NewRule {
                name: r.name.clone(),
                description: r.description.split("[torwacht:").next().unwrap_or("").trim().to_string(),
                app: r.app.clone(),
                service: r.service.clone(),
                direction: r.direction,
                action: r.action,
                enabled: r.enabled,
                protocol: r.protocol,
                local_ports: r.local_ports.clone(),
                remote_ports: r.remote_ports.clone(),
                remote_addresses: r.remote_addresses.clone(),
                profiles: r.profiles,
                minutes: None,
            };
            self.add_rule(&rule)?;
            n += 1;
        }
        Ok(n)
    }

    pub fn handle(&self, req: Request) -> Response {
        crate::fw::com_init();
        let write = req.is_write();
        let res = self.dispatch(req);
        if write {
            self.save_state();
        }
        res
    }

    fn dispatch(&self, req: Request) -> Response {
        fn r<T: Serialize>(x: Result<T, String>) -> Response {
            match x {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e),
            }
        }
        match req {
            Request::Status => Response::ok(self.status()),
            Request::SetMode { mode } => r(self.set_mode(mode).map(|_| self.status())),
            Request::Settings => Response::ok(self.settings.lock().unwrap().clone()),
            Request::SaveSettings { settings } => {
                let (mode_before, bl_before, geo_before) = {
                    let s = self.settings.lock().unwrap();
                    (s.mode, (s.blocklists, s.blocklist_sources.clone(), s.blocklist_urls.clone()), s.geo)
                };
                let bl_changed = bl_before != (settings.blocklists, settings.blocklist_sources.clone(), settings.blocklist_urls.clone()) || geo_before != settings.geo;
                {
                    let mut s = self.settings.lock().unwrap();
                    *s = Settings { mode: mode_before, ..settings };
                    win::apply_language(&s.language);
                    self.log.lock().unwrap().limit = s.log_limit.max(100);
                }
                self.save_settings();
                self.sync_mode();
                if bl_changed {
                    self.bl_updating.store(true, Ordering::Relaxed);
                    self.bl_check.store(true, Ordering::Relaxed);
                }
                Response::ok(self.settings.lock().unwrap().clone())
            }
            Request::Rules => r(self.refresh_rules().map(|rules| self.with_created(rules))),
            Request::Suspicion { paths } => {
                // Höchstens 50 auf einmal: Die Signaturprüfung kostet je Datei einige Millisekunden.
                let out: HashMap<String, torwacht_core::suspicion::Assessment> =
                    paths.into_iter().take(50).map(|p| (p.clone(), apps::info(&p).suspicion)).collect();
                Response::ok(out)
            }
            Request::AddRule { rule } => {
                let res = self.add_rule(&rule);
                if let (Ok(_), Some(app)) = (&res, rule.app.as_deref()) {
                    self.prompts.lock().unwrap().drop_app(app, rule.direction);
                }
                self.rebaseline();
                r(res)
            }
            Request::UpdateRule { id, rule } => {
                let res = self.update_rule(&id, &rule);
                self.rebaseline();
                r(res)
            }
            Request::SetRuleEnabled { id, enabled } => {
                let res = {
                    let _g = self.fw_lock.lock().unwrap();
                    Firewall::open().and_then(|f| f.set_enabled(&id, enabled))
                };
                self.rebaseline();
                r(res)
            }
            Request::DeleteRules { ids } => {
                if ids.len() > 1 {
                    self.auto_snapshot(&tx!("Vor dem Löschen von {} Regeln", "Before deleting {} rules", ids.len()));
                }
                let res = self.remove_rules(&ids);
                self.rebaseline();
                r(res)
            }
            Request::Prompts => Response::ok(self.prompts.lock().unwrap().items.clone()),
            Request::Decide { id, decision } => r(self.decide(id, decision)),
            Request::Log { since, limit, app } => {
                let limit = limit.clamp(1, 20_000);
                let mut items = match app.as_deref().map(paths::normalize) {
                    Some(key) => {
                        let l = self.log.lock().unwrap();
                        l.items.iter().rev().filter(|e| e.seq > since && paths::normalize(&e.app) == key).take(limit).cloned().collect()
                    }
                    None => self.log.lock().unwrap().since(since, limit),
                };
                for e in items.iter_mut().filter(|e| e.host.is_none()) {
                    e.host = net::host(&e.app, &e.remote_addr);
                }
                Response::ok(items)
            }
            Request::ClearLog => {
                let mut l = self.log.lock().unwrap();
                l.items.clear();
                drop(l);
                self.save_log();
                Response::ok(true)
            }
            Request::Notices { since } => {
                let n = self.notices.lock().unwrap();
                Response::ok(n.1.iter().filter(|x| x.seq > since).cloned().collect::<Vec<_>>())
            }
            Request::Connections => {
                let resolve = self.settings.lock().unwrap().resolve_hosts;
                let mut list = conns::list();
                for c in list.iter_mut() {
                    c.host = if resolve { net::host(&c.app, &c.remote_addr) } else { net::seen_name(&c.app, &c.remote_addr) };
                }
                let idx = self.bl.lock().unwrap();
                if !idx.is_empty() {
                    for c in list.iter_mut().filter(|c| !c.remote_addr.is_empty()) {
                        c.listed = idx.lookup(&c.remote_addr).map(String::from);
                    }
                }
                drop(idx);
                {
                    let g = self.geo.lock().unwrap();
                    if !g.is_empty() {
                        for c in list.iter_mut().filter(|c| !c.remote_addr.is_empty()) {
                            c.country = g.lookup_str(&c.remote_addr);
                        }
                    }
                }
                Response::ok(list)
            }
            Request::Traffic => Response::ok(etw::snapshot()),
            Request::AppInfo { path } => Response::ok(apps::info(&path)),
            Request::Changes => {
                let mut c = self.persist.lock().unwrap().changes.clone();
                c.reverse();
                Response::ok(c)
            }
            Request::ResolveChange { id, accept } => r(self.resolve_change(id, accept)),
            Request::AcceptAllChanges => {
                let mut p = self.persist.lock().unwrap();
                for c in p.changes.iter_mut().filter(|c| c.state == ChangeState::Open) {
                    c.state = ChangeState::Accepted;
                }
                Response::ok(true)
            }
            Request::Cleanup => r(self.refresh_rules().map(|rules| cleanup::analyze(&rules, win::file_exists, win::now_s()))),
            Request::Snapshots => Response::ok(snapshots::list()),
            Request::CreateSnapshot { label } => {
                let count = self.rules.lock().unwrap().len();
                r(snapshots::create(if label.trim().is_empty() { t("Von Hand", "Manual") } else { &label }, false, count))
            }
            Request::RestoreSnapshot { id } => {
                self.auto_snapshot(t("Vor dem Wiederherstellen", "Before restoring"));
                let res = snapshots::restore(&id);
                if res.is_ok() {
                    // Modus erneut anwenden, da der Schnappschuss die Standardaktionen mitbringt
                    self.rt.lock().unwrap().applied = None;
                    self.sync_mode();
                }
                self.rebaseline();
                r(res)
            }
            Request::DeleteSnapshot { id } => r(snapshots::delete(&id)),
            Request::ExportRules => r(self.export_rules()),
            Request::ImportRules { json } => {
                let res = self.import_rules(&json);
                self.rebaseline();
                r(res)
            }
            Request::DefenderScan { path } => r(defender::scan(&path)),
            Request::Blocklists => Response::ok(self.blocklist_status()),
            Request::UpdateBlocklists => {
                if !self.settings.lock().unwrap().blocklists {
                    return Response::err(t("Die Blocklisten sind ausgeschaltet.", "Blocklists are turned off."));
                }
                self.bl_updating.store(true, Ordering::Relaxed);
                self.bl_force.store(true, Ordering::Relaxed);
                Response::ok(true)
            }
            Request::Report { days, offset } => Response::ok(self.report(days, offset)),
            Request::Findings => {
                let mut f = self.findings.lock().unwrap().1.clone();
                f.reverse();
                Response::ok(f)
            }
            Request::DismissFinding { id } => {
                if let Some(f) = self.findings.lock().unwrap().1.iter_mut().find(|f| f.id == id) {
                    f.dismissed = true;
                }
                self.stats_dirty.store(true, Ordering::Relaxed);
                Response::ok(true)
            }
            Request::IgnoreBehavior { app } => {
                let key = paths::normalize(&app);
                {
                    let mut s = self.settings.lock().unwrap();
                    if !s.behavior_ignore.iter().any(|p| paths::normalize(p) == key) {
                        s.behavior_ignore.push(app.clone());
                    }
                }
                self.save_settings();
                for f in self.findings.lock().unwrap().1.iter_mut().filter(|f| paths::normalize(&f.app) == key) {
                    f.dismissed = true;
                }
                self.stats_dirty.store(true, Ordering::Relaxed);
                Response::ok(self.settings.lock().unwrap().clone())
            }
            Request::GeoStatus => Response::ok(self.geo_status()),
            Request::UpdateGeo => {
                if !self.settings.lock().unwrap().geo {
                    return Response::err(t("Die Länder-Datenbank ist ausgeschaltet.", "The country database is turned off."));
                }
                self.geo_updating.store(true, Ordering::Relaxed);
                self.geo_force.store(true, Ordering::Relaxed);
                Response::ok(true)
            }
            Request::CheckAddress { addr } => {
                let a = addr.trim();
                if a.parse::<std::net::IpAddr>().is_err() && blocklist::Range::parse(a.trim_matches(['[', ']'])).is_none() {
                    return Response::err(t("Das ist keine gültige IP-Adresse.", "That is not a valid IP address."));
                }
                Response::ok(self.bl.lock().unwrap().lookup(a).map(String::from))
            }
            Request::EnableAudit => {
                let res = evt::enable_audit();
                self.update_runtime();
                if res.is_ok() {
                    self.clear_problem("Überwachung", "Auditing");
                }
                r(res)
            }
        }
    }
}

/// Kommazahl als Text: deutsch mit Komma, englisch mit Punkt.
fn dec_text(s: String) -> String {
    if torwacht_core::l10n::english() { s } else { s.replace('.', ",") }
}
