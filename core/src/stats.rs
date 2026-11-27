//! Tagesstatistik (Datenmengen, Verbindungen, Sperren, Länder) und daraus der Bericht für die Auswertung.
//!
//! Tage sind fortlaufende Nummern in Ortszeit (`(Unix-Sekunden + UTC-Versatz) / 86400`); der Dienst rechnet sie aus,
//! die Oberfläche macht daraus wieder ein Datum.

use crate::model::Finding;
use crate::paths;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// So viele Tage bleiben gespeichert.
pub const KEEP_DAYS: i64 = 62;
/// Höchstzahl Programme je Land, die mitgezählt werden.
const MAX_COUNTRY_APPS: usize = 40;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppDay {
    /// Pfad wie zuletzt gesehen (Anzeige).
    pub path: String,
    pub rx: u64,
    pub tx: u64,
    /// Neu aufgebaute Verbindungen.
    pub conns: u32,
    /// Blockierte Versuche.
    pub blocked: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CountryDay {
    pub rx: u64,
    pub tx: u64,
    pub conns: u32,
    /// Programme (Dateinamen), die mit diesem Land verbunden waren.
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Day {
    pub apps: HashMap<String, AppDay>,
    pub countries: HashMap<String, CountryDay>,
    pub blocked: u64,
    /// Davon zu Schad-Servern (Blocklisten).
    pub listed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Stats {
    /// Erster aufgezeichneter Tag.
    pub since: Option<i64>,
    pub days: BTreeMap<i64, Day>,
    /// Programm (normalisierter Pfad) → Tag, an dem es zum ersten Mal Daten bewegt hat.
    pub first_seen: HashMap<String, i64>,
}

impl Stats {
    fn day_mut(&mut self, day: i64) -> &mut Day {
        if self.since.is_none_or(|s| day < s) {
            self.since = Some(day);
        }
        self.days.entry(day).or_default()
    }

    fn app_mut<'a>(d: &'a mut Day, path: &str) -> &'a mut AppDay {
        let e = d.apps.entry(paths::normalize(path)).or_default();
        if e.path.is_empty() || e.path != path {
            e.path = path.to_string();
        }
        e
    }

    pub fn add_traffic(&mut self, day: i64, path: &str, rx: u64, tx: u64) {
        if rx + tx == 0 {
            return;
        }
        let a = Self::app_mut(self.day_mut(day), path);
        a.rx += rx;
        a.tx += tx;
        self.first_seen.entry(paths::normalize(path)).or_insert(day);
    }

    pub fn add_connection(&mut self, day: i64, path: &str, country: Option<&str>) {
        let d = self.day_mut(day);
        Self::app_mut(d, path).conns += 1;
        if let Some(c) = country {
            let cd = d.countries.entry(c.to_string()).or_default();
            cd.conns += 1;
            let name = paths::file_name(path).to_string();
            if cd.apps.len() < MAX_COUNTRY_APPS && !cd.apps.contains(&name) {
                cd.apps.push(name);
            }
        }
    }

    pub fn add_country_bytes(&mut self, day: i64, country: &str, rx: u64, tx: u64) {
        let c = self.day_mut(day).countries.entry(country.to_string()).or_default();
        c.rx += rx;
        c.tx += tx;
    }

    pub fn add_blocked(&mut self, day: i64, path: &str, listed: bool) {
        let d = self.day_mut(day);
        d.blocked += 1;
        if listed {
            d.listed += 1;
        }
        Self::app_mut(d, path).blocked += 1;
    }

    /// Alte Tage verwerfen.
    pub fn prune(&mut self, today: i64) {
        self.days.retain(|d, _| today - d < KEEP_DAYS);
        if let Some(first) = self.days.keys().next().copied() {
            if self.since.is_some_and(|s| s < first) {
                self.since = Some(first);
            }
        }
    }
}

// ───────────────────────────── Bericht ─────────────────────────────

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Totals {
    pub rx: u64,
    pub tx: u64,
    pub blocked: u64,
    pub listed: u64,
    pub conns: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DayTotal {
    pub day: i64,
    pub rx: u64,
    pub tx: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppTotal {
    pub path: String,
    pub rx: u64,
    pub tx: u64,
    pub conns: u64,
    pub blocked: u64,
    /// An wie vielen Tagen im Zeitraum aktiv.
    pub days: u32,
    /// Erstmals gesehen an diesem Tag (nur bei „neu online“).
    pub first: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CountryTotal {
    pub cc: String,
    pub rx: u64,
    pub tx: u64,
    pub conns: u64,
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Report {
    /// Erster und letzter Tag (einschließlich).
    pub from: i64,
    pub to: i64,
    /// Erster Tag mit Aufzeichnung überhaupt.
    pub recorded_since: Option<i64>,
    pub totals: Totals,
    /// Gleich langer Zeitraum davor (für „mehr/weniger als zuvor“).
    pub previous: Totals,
    pub days: Vec<DayTotal>,
    /// Programme nach Datenmenge.
    pub apps: Vec<AppTotal>,
    /// Programme nach blockierten Versuchen.
    pub blocked_apps: Vec<AppTotal>,
    /// Programme, die im Zeitraum zum ersten Mal Daten bewegt haben.
    pub new_apps: Vec<AppTotal>,
    pub countries: Vec<CountryTotal>,
    /// Auffälligkeiten im Zeitraum (füllt der Dienst).
    pub findings: Vec<Finding>,
}

fn totals(stats: &Stats, from: i64, to: i64) -> Totals {
    let mut t = Totals::default();
    for (_, d) in stats.days.range(from..=to) {
        t.blocked += d.blocked;
        t.listed += d.listed;
        for a in d.apps.values() {
            t.rx += a.rx;
            t.tx += a.tx;
            t.conns += a.conns as u64;
        }
    }
    t
}

/// Bericht über `days` Tage bis einschließlich `to`.
pub fn build(stats: &Stats, to: i64, days: i64) -> Report {
    let days = days.max(1);
    let from = to - days + 1;
    let mut r = Report { from, to, recorded_since: stats.since, totals: totals(stats, from, to), previous: totals(stats, from - days, from - 1), ..Default::default() };
    let mut apps: HashMap<String, AppTotal> = HashMap::new();
    let mut countries: HashMap<String, CountryTotal> = HashMap::new();
    for day in from..=to {
        let Some(d) = stats.days.get(&day) else {
            r.days.push(DayTotal { day, ..Default::default() });
            continue;
        };
        let mut dt = DayTotal { day, blocked: d.blocked, ..Default::default() };
        for (key, a) in &d.apps {
            dt.rx += a.rx;
            dt.tx += a.tx;
            let e = apps.entry(key.clone()).or_default();
            e.path = a.path.clone();
            e.rx += a.rx;
            e.tx += a.tx;
            e.conns += a.conns as u64;
            e.blocked += a.blocked as u64;
            if a.rx + a.tx + a.conns as u64 > 0 {
                e.days += 1;
            }
        }
        r.days.push(dt);
        for (cc, c) in &d.countries {
            let e = countries.entry(cc.clone()).or_default();
            e.cc = cc.clone();
            e.rx += c.rx;
            e.tx += c.tx;
            e.conns += c.conns as u64;
            for a in &c.apps {
                if !e.apps.contains(a) {
                    e.apps.push(a.clone());
                }
            }
        }
    }
    let mut all: Vec<AppTotal> = apps.into_iter().map(|(_, v)| v).collect();
    let mut by_bytes: Vec<AppTotal> = all.iter().filter(|a| a.rx + a.tx > 0).cloned().collect();
    by_bytes.sort_by(|a, b| (b.rx + b.tx).cmp(&(a.rx + a.tx)));
    by_bytes.truncate(15);
    r.apps = by_bytes;
    let mut blocked: Vec<AppTotal> = all.iter().filter(|a| a.blocked > 0).cloned().collect();
    blocked.sort_by(|a, b| b.blocked.cmp(&a.blocked));
    blocked.truncate(10);
    r.blocked_apps = blocked;
    all.retain(|a| stats.first_seen.get(&paths::normalize(&a.path)).is_some_and(|f| (from..=to).contains(f)));
    for a in all.iter_mut() {
        a.first = stats.first_seen.get(&paths::normalize(&a.path)).copied();
    }
    all.sort_by(|a, b| b.first.cmp(&a.first).then((b.rx + b.tx).cmp(&(a.rx + a.tx))));
    all.truncate(30);
    r.new_apps = all;
    let mut cs: Vec<CountryTotal> = countries.into_values().collect();
    cs.sort_by(|a, b| (b.rx + b.tx).cmp(&(a.rx + a.tx)).then(b.conns.cmp(&a.conns)));
    cs.truncate(25);
    r.countries = cs;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEAM: &str = r"C:\Program Files (x86)\Steam\steam.exe";
    const FF: &str = r"C:\Program Files\Mozilla Firefox\firefox.exe";
    const NEW: &str = r"C:\Users\x\Downloads\tool.exe";

    fn sample() -> Stats {
        let mut s = Stats::default();
        // Vorwoche
        s.add_traffic(93, FF, 1000, 100);
        // Aktuelle Woche: 100–106
        s.add_traffic(100, STEAM, 5_000_000, 50_000);
        s.add_traffic(101, FF, 2_000, 300);
        s.add_traffic(103, FF, 1_000, 200);
        s.add_connection(103, FF, Some("DE"));
        s.add_connection(103, FF, Some("US"));
        s.add_connection(104, STEAM, Some("US"));
        s.add_country_bytes(103, "US", 900, 100);
        s.add_country_bytes(103, "DE", 10, 1);
        s.add_blocked(104, NEW, false);
        s.add_blocked(104, NEW, true);
        s.add_traffic(105, NEW, 10, 20_000);
        s
    }

    #[test]
    fn report_sums_and_ranks() {
        let r = build(&sample(), 106, 7);
        assert_eq!((r.from, r.to), (100, 106));
        assert_eq!(r.days.len(), 7);
        assert_eq!(r.totals.rx, 5_000_000 + 3_000 + 10);
        assert_eq!(r.totals.blocked, 2);
        assert_eq!(r.totals.listed, 1);
        assert_eq!(r.previous.rx, 1000);
        assert_eq!(r.apps[0].path, STEAM);
        assert_eq!(r.apps.iter().find(|a| a.path == FF).unwrap().days, 2); // Daten am 101. und 103., Verbindungen am 103.
        assert_eq!(r.blocked_apps[0].path, NEW);
        assert_eq!(r.blocked_apps[0].blocked, 2);
        assert_eq!(r.countries[0].cc, "US");
        assert_eq!(r.countries[0].conns, 2);
        assert!(r.countries[0].apps.contains(&"steam.exe".to_string()));
        assert_eq!(r.recorded_since, Some(93));
    }

    #[test]
    fn new_apps_only_first_seen_in_range() {
        let r = build(&sample(), 106, 7);
        let names: Vec<&str> = r.new_apps.iter().map(|a| paths::file_name(&a.path)).collect();
        // Firefox kannte Torwacht schon aus der Vorwoche
        assert_eq!(names, vec!["tool.exe", "steam.exe"]);
        assert_eq!(r.new_apps[0].first, Some(105));
    }

    #[test]
    fn prune_keeps_recent_days() {
        let mut s = sample();
        s.prune(93 + KEEP_DAYS + 1);
        assert!(!s.days.contains_key(&93));
        assert!(s.days.contains_key(&100));
        assert_eq!(s.since, Some(100));
        let json = serde_json::to_string(&s).unwrap();
        let back: Stats = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
    }
}
