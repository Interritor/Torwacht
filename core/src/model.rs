//! Datenmodell, das zwischen Dienst und Oberfläche ausgetauscht wird (JSON, camelCase).

use serde::{Deserialize, Serialize};

/// Betriebsart von Torwacht.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    /// Ausgehend standardmäßig gesperrt, bei unbekannten Programmen wird nachgefragt.
    #[default]
    Ask,
    /// Ausgehend standardmäßig erlaubt, nur Block-Regeln greifen.
    AllowMost,
    /// Lernmodus: alles erlaubt, jedes Programm mit Verbindungen bekommt automatisch eine Erlauben-Regel.
    Learn,
    /// Not-Aus: alles Ein- und Ausgehende gesperrt.
    Lockdown,
    /// Torwacht greift nicht ein (Windows-Standard: ausgehend erlaubt), keine Nachfragen.
    Off,
}

impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Mode::Ask => crate::l10n::t("Nachfragen", "Ask"),
            Mode::AllowMost => crate::l10n::t("Vieles erlauben", "Allow most"),
            Mode::Learn => crate::l10n::t("Lernmodus", "Learning"),
            Mode::Lockdown => crate::l10n::t("Alles blockieren", "Block everything"),
            Mode::Off => crate::l10n::t("Aus", "Off"),
        }
    }
    /// Soll ausgehender Verkehr standardmäßig blockiert werden?
    pub fn default_outbound_block(self) -> bool {
        matches!(self, Mode::Ask | Mode::Lockdown)
    }
    /// Werden Nachfragen erzeugt?
    pub fn prompts(self) -> bool {
        self == Mode::Ask
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    #[default]
    Out,
    In,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    #[default]
    Allow,
    Block,
}

/// Wer hat die Regel angelegt?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Owner {
    /// Von Torwacht angelegt.
    Torwacht,
    /// Windows-eigene Regel (Gruppe/Name als Ressourcen-Verweis `@…`).
    System,
    /// Von einem anderen Programm oder von Hand angelegt.
    #[default]
    Other,
}

/// IP-Protokoll einer Regel. `Any` = alle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Protocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp4,
    Icmp6,
    Other(u8),
}

impl Protocol {
    pub fn from_number(n: i32) -> Protocol {
        match n {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            1 => Protocol::Icmp4,
            58 => Protocol::Icmp6,
            256 | -1 => Protocol::Any,
            n if (0..=255).contains(&n) => Protocol::Other(n as u8),
            _ => Protocol::Any,
        }
    }
    pub fn number(self) -> i32 {
        match self {
            Protocol::Any => 256,
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
            Protocol::Icmp4 => 1,
            Protocol::Icmp6 => 58,
            Protocol::Other(n) => n as i32,
        }
    }
    pub fn label(self) -> String {
        match self {
            Protocol::Any => crate::l10n::t("Alle", "Any").into(),
            Protocol::Tcp => "TCP".into(),
            Protocol::Udp => "UDP".into(),
            Protocol::Icmp4 => "ICMPv4".into(),
            Protocol::Icmp6 => "ICMPv6".into(),
            Protocol::Other(n) => crate::tx!("Protokoll {n}", "Protocol {n}"),
        }
    }
    /// Ports lassen sich nur bei TCP/UDP festlegen.
    pub fn has_ports(self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Udp)
    }
}

/// Firewall-Profile als Bitmaske wie bei `NET_FW_PROFILE2_*`.
pub const PROFILE_DOMAIN: u32 = 1;
pub const PROFILE_PRIVATE: u32 = 2;
pub const PROFILE_PUBLIC: u32 = 4;
pub const PROFILE_ALL: u32 = 0x7FFF_FFFF;

/// Eine Regel der Windows-Firewall, wie Torwacht sie sieht.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    /// Stabile Kennung, berechnet aus Inhalt und Name (siehe [`assign_ids`]). Windows selbst vergibt über die
    /// COM-Schnittstelle keine eindeutigen Namen – zwei Regeln „Spiel X“ für TCP und UDP sind üblich.
    pub id: String,
    /// Name der Regel (`INetFwRule::Name`, ggf. `@ressource`-Verweis).
    pub name: String,
    /// Für die Anzeige aufgelöster Name.
    pub display: String,
    /// Torwacht-Nummer aus der Beschreibung (`[torwacht:17]`), nur bei eigenen Regeln.
    pub tw_id: Option<u64>,
    pub description: String,
    /// Gruppe wie gespeichert (ggf. `@ressource`).
    pub group: String,
    /// Für die Anzeige aufgelöste Gruppe.
    pub group_display: String,
    /// Programmpfad (wie in der Regel hinterlegt, ggf. mit Umgebungsvariablen).
    pub app: Option<String>,
    /// Dienst-Kurzname, falls die Regel auf einen Dienst beschränkt ist.
    pub service: Option<String>,
    /// Paket-SID einer Store-App.
    pub package: Option<String>,
    pub direction: Direction,
    pub action: Action,
    pub enabled: bool,
    pub protocol: Protocol,
    pub local_ports: String,
    pub remote_ports: String,
    pub remote_addresses: String,
    pub profiles: u32,
    pub owner: Owner,
    /// Ablaufzeitpunkt (Unix-Sekunden) bei befristeten Torwacht-Regeln; `Some(0)` = bis zum Neustart.
    pub expires: Option<i64>,
    /// Wann die Regel entstanden ist (Unix-Sekunden), soweit Torwacht es weiß: eigene Regeln ab Version 0.3,
    /// fremde Regeln, die der Wächter als neu gemeldet hat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
}

impl Rule {
    pub fn is_torwacht(&self) -> bool {
        self.group == crate::RULE_GROUP
    }
    pub fn is_lockdown(&self) -> bool {
        self.is_torwacht() && self.tw_id == Some(crate::LOCKDOWN_TW_ID)
    }
    /// Regel der Blocklisten (Sperre der Schad-Server oder Download-Freigabe des Dienstes) – verwaltet Torwacht selbst.
    pub fn is_blocklist(&self) -> bool {
        self.is_torwacht() && self.tw_id.is_some_and(crate::blocklist::is_blocklist_tw)
    }
    /// Identität ohne den Ein/Aus-Zustand – bleibt beim Aktivieren/Deaktivieren gleich.
    pub fn identity(&self) -> String {
        format!("{}|{}|{}", self.effect_key(), self.name, self.group)
    }
    /// Inhaltlicher Schlüssel: zwei Regeln mit gleichem Schlüssel wirken gleich (Grundlage der Duplikat-Suche).
    pub fn effect_key(&self) -> String {
        format!(
            "{}|{}|{}|{:?}|{:?}|{}|{}|{}|{}|{}",
            self.app.as_deref().map(crate::paths::normalize).unwrap_or_default(),
            self.service.as_deref().unwrap_or("").to_lowercase(),
            self.package.as_deref().unwrap_or("").to_lowercase(),
            self.direction,
            self.action,
            self.protocol.number(),
            norm_list(&self.local_ports),
            norm_list(&self.remote_ports),
            norm_list(&self.remote_addresses),
            self.profiles & PROFILE_ALL,
        )
    }
    /// Kurzer Fingerabdruck für den Regel-Wächter (erkennt Änderungen an einer Regel).
    pub fn fingerprint(&self) -> String {
        format!("{}|{}|{}|{}", self.effect_key(), self.enabled, self.name, self.group)
    }
}

/// Kennungen vergeben: FNV-1a-Hash der Identität; gleiche Identitäten werden durchnummeriert.
pub fn assign_ids(rules: &mut [Rule]) {
    let mut seen: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    for r in rules.iter_mut() {
        let h = fnv1a(r.identity().as_bytes());
        let n = seen.entry(h).or_insert(0);
        r.id = if *n == 0 { format!("{h:016x}") } else { format!("{h:016x}-{n}") };
        *n += 1;
    }
}

pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Kennzeichen in der Regelbeschreibung, über das Torwacht seine eigenen Regeln wiederfindet.
pub fn tw_token(id: u64) -> String {
    format!("[torwacht:{id}]")
}

pub fn parse_tw_token(description: &str) -> Option<u64> {
    let start = description.rfind("[torwacht:")?;
    let rest = &description[start + 10..];
    let end = rest.find(']')?;
    rest[..end].trim().parse().ok()
}

/// Komma-Liste vereinheitlichen (Groß/Klein, Leerzeichen, Reihenfolge, `*` = leer).
pub fn norm_list(s: &str) -> String {
    let mut v: Vec<String> = s
        .split(',')
        .map(|p| p.trim().to_lowercase())
        .filter(|p| !p.is_empty() && p != "*" && p != "any")
        .collect();
    v.sort();
    v.dedup();
    v.join(",")
}

/// Neue Regel, wie die Oberfläche sie anlegt oder bearbeitet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NewRule {
    pub name: String,
    pub description: String,
    pub app: Option<String>,
    pub service: Option<String>,
    pub direction: Direction,
    pub action: Action,
    pub enabled: bool,
    pub protocol: Protocol,
    pub local_ports: String,
    pub remote_ports: String,
    pub remote_addresses: String,
    pub profiles: u32,
    /// Befristung in Minuten; `Some(0)` = bis zum Neustart; `None` = dauerhaft.
    pub minutes: Option<u32>,
}

/// Eine blockierte (oder im Lernmodus erlaubte) Verbindung aus dem Ereignisprotokoll.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnEvent {
    /// Laufende Nummer (zum Nachladen „seit …“).
    pub seq: u64,
    /// Unix-Millisekunden.
    pub time: i64,
    pub pid: u32,
    /// Programmpfad als Laufwerkspfad (`C:\…`), `System` für den Kernel.
    pub app: String,
    pub direction: Direction,
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// Aufgelöster Hostname des Gegenübers, falls bekannt.
    pub host: Option<String>,
    /// Was passiert ist: blockiert, erlaubt (Lernmodus), automatisch erlaubt …
    pub verdict: Verdict,
    /// Wie oft dieselbe Verbindung innerhalb kurzer Zeit zusammengefasst wurde.
    pub count: u32,
    /// Die Gegenstelle steht auf dieser Blockliste.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listed: Option<String>,
    /// Land der Gegenstelle (ISO-Code, z. B. „DE“), falls bekannt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    #[default]
    Blocked,
    Prompted,
    AutoAllowed,
    Learned,
    /// Wegen Verdacht (z. B. getarntes Systemprogramm) automatisch blockiert.
    SuspiciousBlocked,
    /// Ziel steht auf einer Blockliste bekannter Schad-Server.
    ListBlocked,
}

/// Fingerabdruck einer Programmdatei für den Hash-Schutz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Fingerprint {
    pub sha256: String,
    pub size: u64,
    /// Änderungszeit (Unix-Sekunden) – nur als schneller Vorfilter.
    pub modified: i64,
    pub signature: Signature,
}

/// Ergebnis der Signaturprüfung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Signature {
    /// Signatur vorhanden und gültig.
    pub valid: bool,
    /// Herausgeber laut Zertifikat (z. B. „Microsoft Windows“).
    pub signer: Option<String>,
    /// Über einen Windows-Katalog signiert (Systemdateien).
    pub catalog: bool,
    /// Ergebnis von WinVerifyTrust (0 = gültig). Unterscheidet „Datei verändert“ von „Kette offline nicht prüfbar“.
    pub status: i32,
}

/// Programm-Details für Nachfragen und Listen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AppInfo {
    pub path: String,
    /// Anzeigename (Dateibeschreibung oder Dateiname).
    pub title: String,
    pub signature: Signature,
    pub exists: bool,
    /// Dienste, die im Prozess laufen (bei svchost).
    pub services: Vec<String>,
    /// Verdachts-Hinweise (Tarnung, unsigniert aus Downloads, missbrauchtes Windows-Werkzeug …).
    pub suspicion: crate::suspicion::Assessment,
}

/// Eine offene Verbindung (Live-Ansicht).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Connection {
    pub pid: u32,
    pub app: String,
    pub protocol: Protocol,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    /// TCP-Zustand („Verbunden“, „Lauscht“ …); bei UDP leer.
    pub state: String,
    pub host: Option<String>,
    /// Die Gegenstelle steht auf dieser Blockliste.
    pub listed: Option<String>,
    /// Land der Gegenstelle (ISO-Code), falls bekannt.
    pub country: Option<String>,
}

/// Datenrate eines Programms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Traffic {
    pub app: String,
    /// Bytes/s der letzten Sekunde.
    pub rx: u64,
    pub tx: u64,
    /// Summe seit Dienststart.
    pub rx_total: u64,
    pub tx_total: u64,
    /// Verlauf der letzten 60 Sekunden (rx+tx pro Sekunde, ältester Wert zuerst).
    pub history: Vec<u64>,
}

/// Netzwerk, mit dem der Rechner verbunden ist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Network {
    pub name: String,
    /// `public`, `private` oder `domain`.
    pub category: String,
}

/// Regel für den automatischen Moduswechsel je Netzwerk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct NetProfile {
    pub id: String,
    /// Netzwerkname (exakt, ohne Groß/Klein) – leer = egal.
    pub network: String,
    /// Kategorie (`public`/`private`/`domain`) – leer = egal.
    pub category: String,
    pub mode: Mode,
    pub enabled: bool,
}

/// Einstellungen des Dienstes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub mode: Mode,
    /// Auch bei eingehenden Verbindungen nachfragen (sonst nur protokollieren).
    pub prompt_inbound: bool,
    /// Von Microsoft signierte Programme unter `%SystemRoot%` ohne Nachfrage erlauben.
    pub auto_allow_windows: bool,
    /// Hash-Schutz: erlaubte Programme auf Veränderung prüfen.
    pub hash_check: bool,
    /// Geänderte Programme mit gültiger Signatur desselben Herausgebers stillschweigend übernehmen.
    pub accept_signed_updates: bool,
    /// Regel-Wächter: Änderungen anderer Programme an der Firewall melden.
    pub watcher: bool,
    /// Automatischer Moduswechsel je Netzwerk.
    pub net_profiles: Vec<NetProfile>,
    /// Dauer des Lernmodus in Minuten, danach zurück zu „Nachfragen“.
    pub learn_minutes: u32,
    /// Hostnamen der Gegenstellen auflösen.
    pub resolve_hosts: bool,
    /// Vor jeder größeren Änderung automatisch einen Schnappschuss anlegen.
    pub auto_snapshots: bool,
    /// Höchstzahl gespeicherter Protokolleinträge.
    pub log_limit: usize,
    /// Verdachts-Hinweise: Programme auf typische Merkmale von Schadsoftware prüfen und davor warnen.
    pub suspicion: bool,
    /// Programme mit Verdachtsstufe „Gefahr“ (getarnte Systemprogramme) ohne Nachfrage blockieren.
    pub block_dangerous: bool,
    /// Spielmodus: Solange ein Programm im Vollbild läuft, hält die Oberfläche Nachfragen und Hinweise zurück.
    pub quiet_fullscreen: bool,
    /// Verbindungen zu bekannten Schad-Servern sperren (Blocklisten).
    pub blocklists: bool,
    /// Aktive eingebaute Listen (Kennungen aus [`crate::blocklist::SOURCES`]).
    pub blocklist_sources: Vec<String>,
    /// Eigene Listen (URLs von Textlisten, eine Adresse oder ein Netz pro Zeile).
    pub blocklist_urls: Vec<String>,
    /// Verhaltens-Warnungen: auffällige Uploads und regelmäßiges Melden bei Servern (Beaconing).
    pub behavior: bool,
    /// Upload-Warnung ab so vielen MB innerhalb von 15 Minuten (unsignierte/verdächtige Programme: höchstens 50).
    pub upload_alert_mb: u32,
    /// Programme (Pfade), für die keine Verhaltens-Warnungen kommen sollen.
    pub behavior_ignore: Vec<String>,
    /// Länder-Datenbank (DB-IP Lite) laden und Länder anzeigen.
    pub geo: bool,
    /// Sprache von Oberfläche und Meldungen: `auto` (Systemsprache), `de` oder `en`.
    pub language: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            // Erster Start: nichts sperren, was vorher ging. Der Nutzer wechselt bewusst über Lernmodus zu „Nachfragen“.
            mode: Mode::AllowMost,
            prompt_inbound: false,
            auto_allow_windows: false,
            hash_check: true,
            accept_signed_updates: true,
            watcher: true,
            net_profiles: Vec::new(),
            learn_minutes: 15,
            resolve_hosts: true,
            auto_snapshots: true,
            log_limit: 20_000,
            suspicion: true,
            block_dangerous: true,
            quiet_fullscreen: true,
            blocklists: true,
            blocklist_sources: crate::blocklist::SOURCES.iter().map(|s| s.id.to_string()).collect(),
            blocklist_urls: Vec::new(),
            behavior: true,
            upload_alert_mb: 250,
            behavior_ignore: Vec::new(),
            geo: true,
            language: "auto".into(),
        }
    }
}

/// Wie lange eine Entscheidung gilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", tag = "kind", content = "minutes")]
pub enum Duration {
    #[default]
    Always,
    Minutes(u32),
    UntilReboot,
}

/// Wofür eine Entscheidung gilt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Target {
    /// Das ganze Programm (alle Ziele).
    #[default]
    App,
    /// Nur dieses Ziel (Adresse + Port + Protokoll).
    Remote,
    /// Nur dieser Ziel-Port (alle Adressen).
    Port,
    /// Nur dieser Dienst im Prozess (bei svchost).
    Service { name: String },
}

/// Antwort auf eine Nachfrage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Decision {
    pub action: Action,
    pub duration: Duration,
    pub target: Target,
    /// Nur ignorieren: keine Regel anlegen, für dieses Programm bis zum Dienstneustart nicht mehr fragen.
    pub ignore: bool,
}

/// Art einer offenen Nachfrage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum PromptKind {
    /// Unbekanntes Programm will eine Verbindung aufbauen.
    #[default]
    Connection,
    /// Ein erlaubtes Programm hat sich verändert (Hash-Schutz) – seine Regeln sind vorerst deaktiviert.
    Changed { old: Fingerprint, new: Fingerprint },
}

/// Offene Nachfrage für die Oberfläche.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Prompt {
    pub id: u64,
    pub time: i64,
    pub kind: PromptKind,
    pub app: AppInfo,
    /// Erste Verbindung, die zur Nachfrage geführt hat.
    pub event: ConnEvent,
    /// Wie viele weitere Verbindungsversuche seitdem blockiert wurden.
    pub attempts: u32,
    /// Weitere Ziele (Adresse:Port), höchstens einige.
    pub other_targets: Vec<String>,
    /// Die Verbindung besteht bereits (vom Verdachts-Scan gefunden, nicht von einer Sperre).
    pub active: bool,
}

/// Vom Regel-Wächter festgestellte fremde Änderung.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleChange {
    pub id: u64,
    pub time: i64,
    pub kind: ChangeKind,
    /// Regel vor der Änderung (bei Änderung/Löschung).
    pub before: Option<Rule>,
    /// Regel nach der Änderung (bei Neu/Änderung).
    pub after: Option<Rule>,
    /// Programm, das die Änderung vorgenommen hat (aus dem Firewall-Ereignisprotokoll), falls bekannt.
    pub by: Option<String>,
    pub state: ChangeState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ChangeKind {
    #[default]
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ChangeState {
    #[default]
    Open,
    Accepted,
    Reverted,
}

/// Schnappschuss der gesamten Firewall-Konfiguration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Snapshot {
    pub id: String,
    pub time: i64,
    pub label: String,
    pub automatic: bool,
    pub rules: usize,
}

/// Gesamtzustand für die Kopfzeile, das Infobereich-Symbol und die Übersicht.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Status {
    pub version: String,
    pub mode: Mode,
    /// Der Modus wurde von einem Netzwerk-Profil gesetzt.
    pub mode_from_profile: Option<String>,
    /// Ende des Lernmodus (Unix-Sekunden).
    pub learn_until: Option<i64>,
    pub firewall_enabled: bool,
    pub audit_enabled: bool,
    pub networks: Vec<Network>,
    pub pending: usize,
    pub open_changes: usize,
    pub rules_total: usize,
    pub rules_torwacht: usize,
    pub blocked_today: u64,
    pub log_seq: u64,
    pub notice_seq: u64,
    /// Läuft noch Windows10FirewallControl?
    pub legacy_running: bool,
    /// Hinweise an die Oberfläche (z. B. Fehler beim Einrichten).
    pub problems: Vec<String>,
    /// Einstellung „Spielmodus bei Vollbild“ – die Oberfläche entscheidet selbst, ob gerade Vollbild ist.
    pub quiet_fullscreen: bool,
    /// Gesperrte Adressbereiche aus den Blocklisten (0 = aus oder noch nicht geladen).
    pub blocklist_entries: usize,
    /// Heute zu Schad-Servern blockierte Verbindungsversuche.
    pub blocklist_hits_today: u64,
    /// Offene Verhaltens-Warnungen (Stufe „warn“, nicht erledigt).
    pub findings_open: usize,
}

/// Art einer Verhaltens-Auffälligkeit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", rename_all_fields = "camelCase")]
pub enum FindingKind {
    /// Viel hochgeladen in kurzer Zeit.
    Upload { tx: u64, rx: u64, minutes: u32 },
    /// Meldet sich in festen Abständen beim selben Server.
    Beacon { remote: String, port: u16, host: Option<String>, country: Option<String>, interval_s: u32, count: u32 },
}

impl Default for FindingKind {
    fn default() -> Self {
        FindingKind::Upload { tx: 0, rx: 0, minutes: 0 }
    }
}

/// Verhaltens-Auffälligkeit für die Auswertung.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Finding {
    pub id: u64,
    /// Unix-Millisekunden.
    pub time: i64,
    pub app: String,
    pub kind: FindingKind,
    /// `warn` (mit Benachrichtigung) oder `info` (nur in der Auswertung).
    pub level: String,
    pub title: String,
    pub text: String,
    /// Vom Nutzer als erledigt markiert.
    pub dismissed: bool,
}

/// Zustand der Länder-Datenbank.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct GeoStatus {
    pub enabled: bool,
    pub updating: bool,
    /// Zusammengefasste Adressbereiche.
    pub entries: usize,
    /// Stand der Datenbank („2026-11“).
    pub month: Option<String>,
    pub updated: Option<i64>,
    pub error: Option<String>,
}

/// Zustand einer Blockliste.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct BlocklistInfo {
    pub id: String,
    pub name: String,
    pub about: String,
    pub urls: Vec<String>,
    pub enabled: bool,
    /// Eigene Liste (URL des Nutzers).
    pub custom: bool,
    /// Gelesene Einträge beim letzten Laden.
    pub entries: usize,
    /// Verworfene Einträge (unlesbar oder aus Sicherheitsgründen, z. B. Heimnetz-Adressen).
    pub skipped: usize,
    /// Letztes erfolgreiches Laden (Unix-Millisekunden).
    pub updated: Option<i64>,
    /// Fehler beim letzten Versuch.
    pub error: Option<String>,
}

/// Übersicht der Blocklisten für die Einstellungen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct BlocklistStatus {
    pub enabled: bool,
    /// Die Sperr-Regeln sind gesetzt (nicht im Modus „Aus“).
    pub active: bool,
    pub updating: bool,
    pub lists: Vec<BlocklistInfo>,
    /// Zusammengeführte Adressbereiche.
    pub entries: usize,
    /// Anzahl der Firewall-Regeln (je Richtung).
    pub rules: usize,
    pub hits_today: u64,
}

/// Mitteilung des Dienstes an die Oberfläche (Benachrichtigungen, Toasts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Notice {
    pub seq: u64,
    pub time: i64,
    pub level: String,
    pub title: String,
    pub text: String,
}

/// Ergebnis einer Prüfung mit Microsoft Defender.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct DefenderResult {
    /// Keine Bedrohung gefunden.
    pub clean: bool,
    /// Bedrohung gefunden.
    pub threat: bool,
    /// Lesbare Meldung (bei Fehlern der Grund, z. B. Defender ist deaktiviert).
    pub message: String,
}

/// Ergebnis der Aufräum-Analyse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CleanupReport {
    /// Regeln, deren Programm nicht mehr existiert.
    pub orphaned: Vec<Rule>,
    /// Gruppen gleichwirkender Regeln (jeweils die erste bleibt, der Rest ist überflüssig).
    pub duplicates: Vec<Vec<Rule>>,
    /// Abgelaufene befristete Regeln, die noch nicht entfernt wurden.
    pub expired: Vec<Rule>,
    /// Deaktivierte Torwacht-Regeln (z. B. nach Hash-Änderung vergessen).
    pub disabled: Vec<Rule>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_roundtrip() {
        for p in [Protocol::Any, Protocol::Tcp, Protocol::Udp, Protocol::Icmp4, Protocol::Icmp6, Protocol::Other(47)] {
            assert_eq!(Protocol::from_number(p.number()), p);
        }
    }

    #[test]
    fn effect_key_ignores_cosmetics() {
        let a = Rule {
            app: Some(r"C:\Program Files\App\app.exe".into()),
            remote_ports: "443, 80".into(),
            remote_addresses: "*".into(),
            profiles: PROFILE_ALL,
            name: "A".into(),
            ..Default::default()
        };
        let b = Rule {
            app: Some(r"c:\program files\app\APP.EXE".into()),
            remote_ports: "80,443".into(),
            remote_addresses: "".into(),
            name: "B".into(),
            profiles: PROFILE_ALL,
            ..Default::default()
        };
        assert_eq!(a.effect_key(), b.effect_key());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn ids_are_stable_and_unique() {
        let a = Rule { name: "Spiel".into(), protocol: Protocol::Tcp, ..Default::default() };
        let mut rules = vec![a.clone(), a.clone(), Rule { protocol: Protocol::Udp, ..a.clone() }];
        assign_ids(&mut rules);
        assert_ne!(rules[0].id, rules[1].id);
        assert_ne!(rules[0].id, rules[2].id);
        assert!(rules[1].id.ends_with("-1"));
        // Aktivieren/Deaktivieren ändert die Kennung nicht
        let mut toggled = vec![Rule { enabled: !a.enabled, ..a.clone() }];
        assign_ids(&mut toggled);
        assert_eq!(toggled[0].id, rules[0].id);
    }

    #[test]
    fn token_roundtrip() {
        let d = format!("Angelegt auf Nachfrage {}", tw_token(42));
        assert_eq!(parse_tw_token(&d), Some(42));
        assert_eq!(parse_tw_token("nichts"), None);
    }

    #[test]
    fn settings_tolerate_missing_fields() {
        let s: Settings = serde_json::from_str(r#"{"mode":"lockdown"}"#).unwrap();
        assert_eq!(s.mode, Mode::Lockdown);
        assert!(s.hash_check);
    }

    #[test]
    fn decision_json_shape() {
        let d: Decision = serde_json::from_str(
            r#"{"action":"allow","duration":{"kind":"minutes","minutes":60},"target":{"kind":"service","name":"wuauserv"}}"#,
        )
        .unwrap();
        assert_eq!(d.duration, Duration::Minutes(60));
        assert_eq!(d.target, Target::Service { name: "wuauserv".into() });
    }
}
