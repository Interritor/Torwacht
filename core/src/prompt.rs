//! Nachfragen: wann gefragt wird, wie gleichartige Verbindungsversuche zusammengefasst werden und welche Regel aus
//! einer Antwort entsteht. Außerdem das Verbindungsprotokoll mit Zusammenfassung von Wiederholungen.

use crate::model::*;
use crate::paths;
use std::collections::{HashSet, VecDeque};

/// Was der Dienst mit einer blockierten Verbindung tun soll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reaction {
    /// Nur protokollieren.
    LogOnly,
    /// Ohne Nachfrage erlauben (z. B. Windows-Systemprogramm bei aktivierter Option).
    AutoAllow,
    /// Nachfragen (neu oder an bestehende Nachfrage angehängt).
    Prompt,
    /// Ohne Nachfrage blockieren: Verdachtsstufe „Gefahr“ (z. B. getarntes Systemprogramm).
    BlockSuspicious,
}

/// Grundlage der Entscheidung, ohne Windows-Aufrufe.
pub struct Context<'a> {
    pub settings: &'a Settings,
    pub mode: Mode,
    /// Alle Regeln der Firewall (für „gibt es schon eine Block-Regel?“).
    pub rules: &'a [Rule],
    /// Programme, die bis zum Dienstneustart ignoriert werden (normalisierte Pfade).
    pub ignored: &'a HashSet<String>,
    /// `%SystemRoot%`
    pub system_root: &'a str,
}

/// Soll für diese Verbindung gefragt werden?
pub fn react(ev: &ConnEvent, app: &AppInfo, ctx: &Context) -> Reaction {
    if !ctx.mode.prompts() || paths::is_pseudo(&ev.app) {
        return Reaction::LogOnly;
    }
    if ev.direction == Direction::In && !ctx.settings.prompt_inbound {
        return Reaction::LogOnly;
    }
    let norm = paths::normalize(&ev.app);
    if ctx.ignored.contains(&norm) {
        return Reaction::LogOnly;
    }
    // Wer schon eine (aktive) Regel für dieses Programm und diese Richtung hat, wurde bereits gefragt oder
    // bewusst eingerichtet – nicht erneut nerven. Teilweise Erlaubnisse (nur bestimmte Ports) zählen auch.
    let has_rule = ctx.rules.iter().any(|r| {
        r.enabled && r.direction == ev.direction && r.app.as_deref().map(paths::normalize).as_deref() == Some(norm.as_str())
    });
    if has_rule {
        return Reaction::LogOnly;
    }
    let suspicious = ctx.settings.suspicion && app.suspicion.is_suspicious();
    if suspicious && ctx.settings.block_dangerous && app.suspicion.level == crate::suspicion::Level::Danger {
        return Reaction::BlockSuspicious;
    }
    // Automatisch erlauben nie für verdächtige Programme oder missbrauchbare Werkzeuge (PowerShell, certutil …)
    if ctx.settings.auto_allow_windows
        && !suspicious
        && !crate::suspicion::is_lolbin(&ev.app)
        && paths::in_windows_dir(&ev.app, ctx.system_root)
        && app.signature.valid
        && app.signature.signer.as_deref().is_some_and(is_microsoft_signer)
    {
        return Reaction::AutoAllow;
    }
    Reaction::Prompt
}

/// Herausgeber, die als „Windows selbst“ gelten.
pub fn is_microsoft_signer(s: &str) -> bool {
    let s = s.to_lowercase();
    s == "microsoft windows" || s == "microsoft windows publisher" || s == "microsoft corporation"
}

/// Offene Nachfragen.
#[derive(Debug, Default, Clone)]
pub struct PromptBook {
    pub items: Vec<Prompt>,
    next_id: u64,
}

pub const MAX_TARGETS: usize = 8;

impl PromptBook {
    /// Neue Nachfrage anlegen oder an eine bestehende für dasselbe Programm/dieselbe Richtung anhängen.
    /// Liefert `true`, wenn eine neue Nachfrage entstanden ist.
    pub fn offer(&mut self, ev: &ConnEvent, app: AppInfo, now_ms: i64) -> bool {
        let norm = paths::normalize(&ev.app);
        if let Some(p) = self.items.iter_mut().find(|p| {
            matches!(p.kind, PromptKind::Connection) && p.event.direction == ev.direction && paths::normalize(&p.event.app) == norm
        }) {
            p.attempts += 1;
            let t = target_label(ev);
            if t != target_label(&p.event) && !p.other_targets.contains(&t) && p.other_targets.len() < MAX_TARGETS {
                p.other_targets.push(t);
            }
            return false;
        }
        self.next_id += 1;
        self.items.push(Prompt {
            id: self.next_id,
            time: now_ms,
            kind: PromptKind::Connection,
            app,
            event: ev.clone(),
            attempts: 1,
            other_targets: Vec::new(),
            active: false,
        });
        true
    }

    /// Hash-Schutz: Programm hat sich verändert.
    pub fn offer_changed(&mut self, app: AppInfo, old: Fingerprint, new: Fingerprint, now_ms: i64) -> bool {
        let norm = paths::normalize(&app.path);
        if self.items.iter().any(|p| matches!(p.kind, PromptKind::Changed { .. }) && paths::normalize(&p.app.path) == norm) {
            return false;
        }
        self.next_id += 1;
        self.items.push(Prompt {
            id: self.next_id,
            time: now_ms,
            kind: PromptKind::Changed { old, new },
            event: ConnEvent { app: app.path.clone(), ..Default::default() },
            app,
            attempts: 0,
            other_targets: Vec::new(),
            active: false,
        });
        true
    }

    pub fn take(&mut self, id: u64) -> Option<Prompt> {
        let i = self.items.iter().position(|p| p.id == id)?;
        Some(self.items.remove(i))
    }

    /// Alle Nachfragen zum selben Programm entfernen (z. B. nachdem eine Regel von Hand angelegt wurde).
    pub fn drop_app(&mut self, app: &str, direction: Direction) {
        let norm = paths::normalize(app);
        self.items.retain(|p| !(p.event.direction == direction && paths::normalize(&p.event.app) == norm));
    }
}

fn target_label(ev: &ConnEvent) -> String {
    if ev.remote_addr.contains(':') {
        format!("[{}]:{}", ev.remote_addr, ev.remote_port)
    } else {
        format!("{}:{}", ev.remote_addr, ev.remote_port)
    }
}

/// Regel aus einer Antwort auf eine Nachfrage bauen.
pub fn rule_from_decision(p: &Prompt, d: &Decision) -> NewRule {
    let ev = &p.event;
    let title = if p.app.title.is_empty() { paths::file_name(&ev.app).to_string() } else { p.app.title.clone() };
    let verb = match d.action {
        Action::Allow => crate::l10n::t("Erlauben", "Allow"),
        Action::Block => crate::l10n::t("Blockieren", "Block"),
    };
    let dir = match ev.direction {
        Direction::Out => crate::l10n::t("ausgehend", "outbound"),
        Direction::In => crate::l10n::t("eingehend", "inbound"),
    };
    let mut r = NewRule {
        name: format!("{title} – {verb} ({dir})"),
        description: crate::tx!("Angelegt von Torwacht auf Nachfrage für {}", "Created by Torwacht from a prompt for {}", ev.app),
        app: Some(ev.app.clone()),
        service: None,
        direction: ev.direction,
        action: d.action,
        enabled: true,
        protocol: Protocol::Any,
        local_ports: String::new(),
        remote_ports: String::new(),
        remote_addresses: String::new(),
        profiles: PROFILE_ALL,
        minutes: match d.duration {
            Duration::Always => None,
            Duration::Minutes(m) => Some(m.max(1)),
            Duration::UntilReboot => Some(0),
        },
    };
    match &d.target {
        Target::App => {}
        Target::Remote => {
            r.protocol = ev.protocol;
            r.remote_addresses = ev.remote_addr.clone();
            if ev.protocol.has_ports() {
                if ev.direction == Direction::Out {
                    r.remote_ports = ev.remote_port.to_string();
                } else {
                    r.local_ports = ev.local_port.to_string();
                }
            }
            r.name = format!("{title} – {verb} {} ({dir})", target_label(ev));
        }
        Target::Port => {
            r.protocol = ev.protocol;
            if ev.protocol.has_ports() {
                if ev.direction == Direction::Out {
                    r.remote_ports = ev.remote_port.to_string();
                } else {
                    r.local_ports = ev.local_port.to_string();
                }
            }
            r.name = format!("{title} – {verb} Port {} ({dir})", if ev.direction == Direction::Out { ev.remote_port } else { ev.local_port });
        }
        Target::Service { name } => {
            r.service = Some(name.clone());
            r.name = format!("{title} ({name}) – {verb} ({dir})");
        }
    }
    r
}

/// Verbindungsprotokoll im Speicher; gleiche Verbindungen innerhalb von [`MERGE_MS`] werden zusammengefasst.
#[derive(Debug, Clone)]
pub struct LogBook {
    pub items: VecDeque<ConnEvent>,
    pub seq: u64,
    pub limit: usize,
}

pub const MERGE_MS: i64 = 10_000;

impl LogBook {
    pub fn new(limit: usize) -> Self {
        LogBook { items: VecDeque::new(), seq: 0, limit: limit.max(100) }
    }

    /// Eintrag hinzufügen. Liefert `true`, wenn ein neuer Eintrag entstand (sonst wurde gezählt).
    pub fn push(&mut self, mut ev: ConnEvent) -> bool {
        // Nur die letzten Einträge durchsuchen – Wiederholungen kommen dicht hintereinander.
        for old in self.items.iter_mut().rev().take(64) {
            if ev.time - old.time > MERGE_MS {
                break;
            }
            if old.app == ev.app
                && old.direction == ev.direction
                && old.remote_addr == ev.remote_addr
                && old.remote_port == ev.remote_port
                && old.protocol == ev.protocol
                && old.verdict == ev.verdict
            {
                old.count += ev.count.max(1);
                self.seq += 1;
                old.seq = self.seq;
                return false;
            }
        }
        self.seq += 1;
        ev.seq = self.seq;
        ev.count = ev.count.max(1);
        self.items.push_back(ev);
        while self.items.len() > self.limit {
            self.items.pop_front();
        }
        true
    }

    /// Einträge mit `seq > since`, neueste zuerst, höchstens `limit`.
    pub fn since(&self, since: u64, limit: usize) -> Vec<ConnEvent> {
        self.items.iter().rev().filter(|e| e.seq > since).take(limit).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(app: &str, addr: &str, port: u16, t: i64) -> ConnEvent {
        ConnEvent {
            app: app.into(),
            remote_addr: addr.into(),
            remote_port: port,
            protocol: Protocol::Tcp,
            time: t,
            direction: Direction::Out,
            ..Default::default()
        }
    }

    fn info(path: &str, signer: Option<&str>) -> AppInfo {
        AppInfo {
            path: path.into(),
            title: "App".into(),
            signature: Signature { valid: signer.is_some(), signer: signer.map(Into::into), catalog: false, status: 0 },
            exists: true,
            services: vec![],
            suspicion: crate::suspicion::assess(path, &Signature { valid: signer.is_some(), signer: signer.map(Into::into), catalog: false, status: 0 }, r"C:\Windows"),
        }
    }

    #[test]
    fn prompt_rules() {
        let settings = Settings::default();
        let ignored = HashSet::new();
        let rules = vec![Rule {
            app: Some(r"%ProgramFiles%\Known\k.exe".into()),
            enabled: true,
            direction: Direction::Out,
            action: Action::Block,
            ..Default::default()
        }];
        let ctx = Context { settings: &settings, mode: Mode::Ask, rules: &rules, ignored: &ignored, system_root: r"C:\Windows" };
        let unknown = ev(r"C:\Program Files\New\n.exe", "1.2.3.4", 443, 0);
        assert_eq!(react(&unknown, &info(&unknown.app, None), &ctx), Reaction::Prompt);
        let known = ev(r"C:\Program Files\Known\K.exe", "1.2.3.4", 443, 0);
        assert_eq!(react(&known, &info(&known.app, None), &ctx), Reaction::LogOnly);
        let sys = ev("System", "1.2.3.4", 443, 0);
        assert_eq!(react(&sys, &info("System", None), &ctx), Reaction::LogOnly);

        let mut inbound = unknown.clone();
        inbound.direction = Direction::In;
        assert_eq!(react(&inbound, &info(&inbound.app, None), &ctx), Reaction::LogOnly);

        let ctx_allow = Context { mode: Mode::AllowMost, ..ctx };
        assert_eq!(react(&unknown, &info(&unknown.app, None), &ctx_allow), Reaction::LogOnly);
    }

    #[test]
    fn auto_allow_windows_needs_signature() {
        let settings = Settings { auto_allow_windows: true, ..Default::default() };
        let ignored = HashSet::new();
        let ctx = Context { settings: &settings, mode: Mode::Ask, rules: &[], ignored: &ignored, system_root: r"C:\Windows" };
        let e = ev(r"C:\Windows\System32\svchost.exe", "1.2.3.4", 80, 0);
        assert_eq!(react(&e, &info(&e.app, Some("Microsoft Windows")), &ctx), Reaction::AutoAllow);
        assert_eq!(react(&e, &info(&e.app, Some("Böse GmbH")), &ctx), Reaction::Prompt);
        assert_eq!(react(&e, &info(&e.app, None), &ctx), Reaction::Prompt);
        // PowerShell ist zwar von Microsoft signiert, wird aber nie automatisch freigegeben
        let ps = ev(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "1.2.3.4", 443, 0);
        assert_eq!(react(&ps, &info(&ps.app, Some("Microsoft Windows")), &ctx), Reaction::Prompt);
    }

    #[test]
    fn dangerous_programs_are_blocked_without_asking() {
        let settings = Settings::default();
        let ignored = HashSet::new();
        let ctx = Context { settings: &settings, mode: Mode::Ask, rules: &[], ignored: &ignored, system_root: r"C:\Windows" };
        let fake = ev(r"C:\Users\A\AppData\Roaming\svchost.exe", "6.6.6.6", 4444, 0);
        assert_eq!(react(&fake, &info(&fake.app, None), &ctx), Reaction::BlockSuspicious);
        // Option aus: normale Nachfrage (mit Warnung in der Oberfläche)
        let soft = Settings { block_dangerous: false, ..Default::default() };
        let ctx2 = Context { settings: &soft, ..ctx };
        assert_eq!(react(&fake, &info(&fake.app, None), &ctx2), Reaction::Prompt);
        // Nur „Warnung“ (unsigniert aus Downloads): nachfragen
        let dl = ev(r"C:\Users\A\Downloads\tool.exe", "1.2.3.4", 443, 0);
        assert_eq!(react(&dl, &info(&dl.app, None), &ctx), Reaction::Prompt);
    }

    #[test]
    fn prompts_are_merged_per_app() {
        let mut book = PromptBook::default();
        let a = ev(r"C:\a.exe", "1.1.1.1", 443, 0);
        assert!(book.offer(&a, info(&a.app, None), 0));
        assert!(!book.offer(&ev(r"c:\A.EXE", "2.2.2.2", 80, 1), info(&a.app, None), 1));
        assert!(!book.offer(&a, info(&a.app, None), 2));
        assert_eq!(book.items.len(), 1);
        assert_eq!(book.items[0].attempts, 3);
        assert_eq!(book.items[0].other_targets, vec!["2.2.2.2:80".to_string()]);
        assert!(book.offer(&ev(r"C:\b.exe", "1.1.1.1", 443, 3), info(r"C:\b.exe", None), 3));
        let id = book.items[0].id;
        assert!(book.take(id).is_some());
        assert_eq!(book.items.len(), 1);
    }

    #[test]
    fn decision_to_rule() {
        let mut book = PromptBook::default();
        let mut e = ev(r"C:\a.exe", "2a00::1", 443, 0);
        e.local_port = 50000;
        book.offer(&e, info(&e.app, None), 0);
        let p = &book.items[0];

        let r = rule_from_decision(p, &Decision { action: Action::Allow, ..Default::default() });
        assert_eq!(r.app.as_deref(), Some(r"C:\a.exe"));
        assert_eq!(r.protocol, Protocol::Any);
        assert!(r.remote_ports.is_empty());
        assert_eq!(r.minutes, None);

        let r = rule_from_decision(
            p,
            &Decision { action: Action::Block, duration: Duration::Minutes(60), target: Target::Remote, ignore: false },
        );
        assert_eq!(r.action, Action::Block);
        assert_eq!(r.remote_addresses, "2a00::1");
        assert_eq!(r.remote_ports, "443");
        assert_eq!(r.protocol, Protocol::Tcp);
        assert_eq!(r.minutes, Some(60));
        assert!(r.name.contains("[2a00::1]:443"));

        let r = rule_from_decision(p, &Decision { duration: Duration::UntilReboot, target: Target::Port, ..Default::default() });
        assert_eq!(r.minutes, Some(0));
        assert_eq!(r.remote_ports, "443");
        assert!(r.remote_addresses.is_empty());

        let r = rule_from_decision(p, &Decision { target: Target::Service { name: "wuauserv".into() }, ..Default::default() });
        assert_eq!(r.service.as_deref(), Some("wuauserv"));
    }

    #[test]
    fn log_merges_repeats() {
        let mut log = LogBook::new(100);
        assert!(log.push(ev("a", "1.1.1.1", 443, 0)));
        assert!(!log.push(ev("a", "1.1.1.1", 443, 5_000)));
        assert!(log.push(ev("a", "1.1.1.1", 443, 20_000)));
        assert!(log.push(ev("a", "1.1.1.1", 80, 20_001)));
        assert_eq!(log.items.len(), 3);
        assert_eq!(log.items[0].count, 2);
        // Der zusammengefasste Eintrag bekommt eine neue Nummer, damit die Oberfläche ihn aktualisiert.
        assert_eq!(log.since(0, 10).len(), 3);
        let latest = log.seq;
        assert!(log.since(latest, 10).is_empty());
    }

    #[test]
    fn log_respects_limit() {
        let mut log = LogBook::new(100);
        for i in 0..250 {
            log.push(ev("a", "1.1.1.1", i as u16, i * 100_000));
        }
        assert_eq!(log.items.len(), 100);
        assert_eq!(log.items[0].remote_port, 150);
    }
}
