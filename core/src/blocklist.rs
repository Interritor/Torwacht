//! Blocklisten bekannter Schad-Server: Listen einlesen, Adressen nachschlagen, auf Firewall-Regeln aufteilen.
//!
//! Die Listen sind einfache Textdateien (eine Adresse oder ein Netzbereich pro Zeile, Kommentare mit `#` oder `;`).
//! Torwacht fasst alle aktiven Listen zu einer sortierten, überlappungsfreien Bereichsliste zusammen – das Nachschlagen
//! einer Adresse ist dann eine binäre Suche – und legt daraus Block-Regeln mit je höchstens [`CHUNK`] Einträgen an.

use crate::model::Direction;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Eine eingebaute Liste.
pub struct Source {
    pub id: &'static str,
    pub name: &'static str,
    pub about: &'static str,
    pub about_en: &'static str,
    pub urls: &'static [&'static str],
}

pub const SOURCES: &[Source] = &[
    Source {
        id: "spamhaus",
        name: "Spamhaus DROP",
        about: "Gekaperte oder vollständig von Kriminellen betriebene Netzbereiche (IPv4 und IPv6)",
        about_en: "Hijacked networks or networks run entirely by criminals (IPv4 and IPv6)",
        urls: &["https://www.spamhaus.org/drop/drop.txt", "https://www.spamhaus.org/drop/dropv6.txt"],
    },
    Source {
        id: "feodo",
        name: "abuse.ch Feodo Tracker",
        about: "Aktive Steuerserver von Botnetzen (z. B. Emotet, QakBot, Pikabot)",
        about_en: "Active command-and-control servers of botnets (e.g. Emotet, QakBot, Pikabot)",
        urls: &["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"],
    },
];

/// Höchstzahl Adressen je Firewall-Regel.
pub const CHUNK: usize = 1000;
/// Torwacht-Nummern der Blocklisten-Regeln: ab hier (ausgehend), eingehend 100 000 höher.
pub const BLOCKLIST_TW_BASE: u64 = 1_000_000_000;
/// Torwacht-Nummer der Freigabe, mit der der Dienst selbst die Listen laden darf.
pub const SERVICE_RULE_TW_ID: u64 = 999_999_999;

pub fn rule_tw_id(direction: Direction, chunk: usize) -> u64 {
    BLOCKLIST_TW_BASE + if direction == Direction::In { 100_000 } else { 0 } + chunk as u64
}

/// Gehört die Torwacht-Nummer zu den Blocklisten (inkl. der Download-Freigabe des Dienstes)?
pub fn is_blocklist_tw(id: u64) -> bool {
    id >= SERVICE_RULE_TW_ID
}

/// Kennung einer eigenen Listen-Adresse (stabil, aus der URL berechnet).
pub fn custom_id(url: &str) -> String {
    format!("url:{:08x}", crate::model::fnv1a(url.trim().as_bytes()) as u32)
}

/// Anzeigename einer eigenen Liste: der Rechnername aus der URL.
pub fn custom_name(url: &str) -> String {
    let rest = url.trim().split("://").nth(1).unwrap_or(url.trim());
    rest.split(['/', '?', '#']).next().unwrap_or(rest).to_string()
}

/// Ein Adressbereich (inklusive Grenzen). IPv4 steht in den unteren 32 Bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub v6: bool,
    pub start: u128,
    pub end: u128,
}

fn ip_value(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(a) => (false, u32::from(a) as u128),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => (false, u32::from(v4) as u128),
            None => (true, u128::from(a)),
        },
    }
}

fn bits(v6: bool) -> u32 {
    if v6 {
        128
    } else {
        32
    }
}

/// Netzmaske mit `len` führenden Einsen für die jeweilige Adressbreite.
fn host_mask(v6: bool, len: u32) -> u128 {
    let w = bits(v6);
    if len >= w {
        0
    } else {
        let all = if v6 { u128::MAX } else { u32::MAX as u128 };
        all >> len
    }
}

impl Range {
    /// `1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32` oder `1.2.3.4-1.2.3.9`.
    pub fn parse(s: &str) -> Option<Range> {
        let s = s.trim();
        if let Some((a, b)) = s.split_once('-') {
            let (v6a, a) = ip_value(a.trim().parse().ok()?);
            let (v6b, b) = ip_value(b.trim().parse().ok()?);
            if v6a != v6b || b < a {
                return None;
            }
            return Some(Range { v6: v6a, start: a, end: b });
        }
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a.trim(), Some(l.trim().parse::<u32>().ok()?)),
            None => (s, None),
        };
        let ip: IpAddr = addr.parse().ok()?;
        let mapped = matches!(ip, IpAddr::V6(a) if a.to_ipv4_mapped().is_some());
        let (v6, value) = ip_value(ip);
        let mut len = len.unwrap_or(bits(v6) + if mapped { 96 } else { 0 });
        if mapped {
            // ::ffff:1.2.3.0/120 → 1.2.3.0/24
            len = len.checked_sub(96)?;
        }
        if len > bits(v6) {
            return None;
        }
        let m = host_mask(v6, len);
        Some(Range { v6, start: value & !m, end: value | m })
    }

    pub fn contains(&self, v6: bool, value: u128) -> bool {
        self.v6 == v6 && self.start <= value && value <= self.end
    }

    fn overlaps(&self, o: &Range) -> bool {
        self.v6 == o.v6 && self.start <= o.end && o.start <= self.end
    }

    /// Präfixlänge, falls der Bereich genau ein Netz `x/len` ist.
    fn prefix_len(&self) -> Option<u32> {
        let size = self.end.wrapping_sub(self.start).wrapping_add(1);
        if size == 0 {
            return Some(0); // ganzer IPv6-Raum
        }
        if !size.is_power_of_two() || self.start & (size - 1) != 0 {
            return None;
        }
        Some(bits(self.v6) - size.trailing_zeros())
    }

    fn addr(v6: bool, v: u128) -> String {
        if v6 {
            Ipv6Addr::from(v).to_string()
        } else {
            Ipv4Addr::from(v as u32).to_string()
        }
    }

    /// Schreibweise für `INetFwRule::RemoteAddresses`.
    pub fn to_firewall(&self) -> String {
        if self.start == self.end {
            return Self::addr(self.v6, self.start);
        }
        match self.prefix_len() {
            Some(len) => format!("{}/{len}", Self::addr(self.v6, self.start)),
            None => format!("{}-{}", Self::addr(self.v6, self.start), Self::addr(self.v6, self.end)),
        }
    }

    /// Darf der Bereich gesperrt werden? Schutz vor fehlerhaften oder böswilligen Listen: keine riesigen Bereiche
    /// (eine Zeile `0.0.0.0/0` würde sonst das ganze Internet sperren) und nichts aus lokalen oder reservierten Netzen
    /// (Heimnetz, Loopback, Multicast).
    pub fn is_safe(&self) -> bool {
        let min_len = if self.v6 { 16 } else { 8 };
        let size_bits = 128 - (self.end - self.start).leading_zeros();
        if bits(self.v6) - size_bits.min(bits(self.v6)) < min_len {
            return false;
        }
        !RESERVED.iter().filter_map(|r| Range::parse(r)).any(|r| r.overlaps(self))
    }
}

const RESERVED: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
    "::/127",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Ergebnis des Einlesens einer Liste.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    pub ranges: Vec<Range>,
    /// Zeilen, die wie ein Eintrag aussehen, aber nicht gelesen werden konnten.
    pub invalid: usize,
    /// Einträge, die aus Sicherheitsgründen verworfen wurden (siehe [`Range::is_safe`]).
    pub unsafe_skipped: usize,
}

/// Liste einlesen. Versteht reine Text-Listen (`1.2.3.0/24 ; SBL123`, `# Kommentar`) und JSON-Zeilen
/// (`{"cidr":"1.2.3.0/24",…}`), wie Spamhaus sie anbietet.
pub fn parse_list(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        let entry = if line.starts_with('{') {
            match line.split("\"cidr\"").nth(1).and_then(|r| r.split('"').nth(1)) {
                Some(c) => c,
                None => continue, // Kopf-/Metazeile
            }
        } else {
            let cut = line.split(['#', ';']).next().unwrap_or("");
            match cut.split([' ', '\t', ',']).find(|t| !t.is_empty()) {
                Some(t) => t,
                None => continue,
            }
        };
        match Range::parse(entry) {
            Some(r) if r.is_safe() => out.ranges.push(r),
            Some(_) => out.unsafe_skipped += 1,
            None => out.invalid += 1,
        }
    }
    out
}

/// Zusammengeführte Liste aller aktiven Blocklisten.
#[derive(Debug, Clone, Default)]
pub struct Index {
    /// Sortiert und überlappungsfrei, je Bereich die Nummer der Liste (in `names`).
    ranges: Vec<(Range, u16)>,
    names: Vec<String>,
}

impl Index {
    /// Listen zusammenführen. Überlappende oder aneinandergrenzende Bereiche werden verschmolzen; der Treffer
    /// nennt dann die Liste, die den Bereich zuerst enthielt.
    pub fn build(lists: &[(String, Vec<Range>)]) -> Index {
        let mut all: Vec<(Range, u16)> = Vec::new();
        let mut names = Vec::new();
        for (i, (name, ranges)) in lists.iter().enumerate() {
            names.push(name.clone());
            all.extend(ranges.iter().map(|r| (*r, i as u16)));
        }
        all.sort_by(|a, b| (a.0.v6, a.0.start, a.1).cmp(&(b.0.v6, b.0.start, b.1)));
        let mut merged: Vec<(Range, u16)> = Vec::with_capacity(all.len());
        for (r, i) in all {
            if let Some((last, _)) = merged.last_mut() {
                if last.v6 == r.v6 && r.start <= last.end.saturating_add(1) {
                    last.end = last.end.max(r.end);
                    continue;
                }
            }
            merged.push((r, i));
        }
        Index { ranges: merged, names }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Anzahl der (zusammengeführten) Bereiche.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Steht die Adresse auf einer Liste? Liefert den Listennamen.
    pub fn lookup(&self, addr: &str) -> Option<&str> {
        let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
        let a = a.split('%').next().unwrap_or(a); // Zonen-Kennung bei fe80::…%12
        let (v6, value) = ip_value(a.parse().ok()?);
        let i = self.ranges.partition_point(|(r, _)| (r.v6, r.start) <= (v6, value));
        let (r, list) = self.ranges.get(i.checked_sub(1)?)?;
        r.contains(v6, value).then(|| self.names[*list as usize].as_str())
    }

    /// Adresslisten für die Firewall-Regeln, je höchstens [`CHUNK`] Einträge.
    pub fn firewall_chunks(&self) -> Vec<String> {
        self.ranges.chunks(CHUNK).map(|c| c.iter().map(|(r, _)| r.to_firewall()).collect::<Vec<_>>().join(",")).collect()
    }
}

/// Prüfsumme einer Adressliste – steht in der Regelbeschreibung, damit unveränderte Regeln bleiben, wie sie sind.
pub fn chunk_hash(addresses: &str) -> String {
    format!("{:016x}", crate::model::fnv1a(addresses.as_bytes()))
}

/// Prüfsumme aus einer Regelbeschreibung lesen (`… #h=0123abcd…`).
pub fn hash_in_description(description: &str) -> Option<&str> {
    let start = description.find("#h=")? + 3;
    description.get(start..start + 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_spamhaus_and_feodo_formats() {
        let drop = "; Spamhaus DROP List 2026/11/27\n; Last-Modified: Wed\n1.10.16.0/20 ; SBL256894\n1.19.0.0/16 ; SBL434604\n";
        let p = parse_list(drop);
        assert_eq!(p.ranges.len(), 2);
        assert_eq!(p.invalid, 0);
        assert_eq!(p.ranges[0].to_firewall(), "1.10.16.0/20");
        let feodo = "################\n# abuse.ch Feodo Tracker\n#\n50.16.16.211\n162.243.103.246\n";
        assert_eq!(parse_list(feodo).ranges.len(), 2);
        let v6 = "2001:678:254::/48 ; SBL697648\n";
        assert_eq!(parse_list(v6).ranges[0].to_firewall(), "2001:678:254::/48");
        let json = "{\"cidr\":\"1.10.16.0/20\",\"sblid\":\"SBL256894\",\"rir\":\"apnic\"}\n{\"type\":\"metadata\",\"timestamp\":1}\n";
        let p = parse_list(json);
        assert_eq!(p.ranges.len(), 1);
        assert_eq!(p.invalid, 0);
    }

    #[test]
    fn rejects_dangerous_entries() {
        let p = parse_list("0.0.0.0/0\n192.168.2.0/24\n10.1.2.3\n127.0.0.1\n::1\nfe80::1\n1.0.0.0/4\nunsinn\n8.8.8.8\n");
        assert_eq!(p.ranges.len(), 1);
        assert_eq!(p.unsafe_skipped, 7);
        assert_eq!(p.invalid, 1);
    }

    #[test]
    fn normalizes_host_bits_and_ranges() {
        assert_eq!(Range::parse("1.2.3.77/24").unwrap().to_firewall(), "1.2.3.0/24");
        assert_eq!(Range::parse("1.2.3.4-1.2.3.9").unwrap().to_firewall(), "1.2.3.4-1.2.3.9");
        assert_eq!(Range::parse("1.2.3.0-1.2.3.255").unwrap().to_firewall(), "1.2.3.0/24");
        assert_eq!(Range::parse("::ffff:1.2.3.4").unwrap().to_firewall(), "1.2.3.4");
        assert!(Range::parse("1.2.3.4/33").is_none());
        assert!(Range::parse("1.2.3.9-1.2.3.4").is_none());
    }

    #[test]
    fn lookup_finds_addresses_in_merged_ranges() {
        let a = parse_list("1.10.16.0/20\n5.5.5.5\n2001:678:254::/48\n").ranges;
        let b = parse_list("1.10.20.0/24\n5.5.5.6\n").ranges;
        let idx = Index::build(&[("Spamhaus DROP".into(), a), ("Feodo".into(), b)]);
        // 1.10.20.0/24 liegt in 1.10.16.0/20, 5.5.5.5+5.5.5.6 grenzen aneinander
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.lookup("1.10.20.7"), Some("Spamhaus DROP"));
        assert_eq!(idx.lookup("1.10.31.255"), Some("Spamhaus DROP"));
        assert_eq!(idx.lookup("1.10.32.0"), None);
        assert_eq!(idx.lookup("5.5.5.6"), Some("Spamhaus DROP"));
        assert_eq!(idx.lookup("5.5.5.7"), None);
        assert_eq!(idx.lookup("2001:678:254:12::1"), Some("Spamhaus DROP"));
        assert_eq!(idx.lookup("[2001:678:255::1]"), None);
        assert_eq!(idx.lookup("::ffff:5.5.5.5"), Some("Spamhaus DROP"));
        assert_eq!(idx.lookup("kein-ip"), None);
        assert_eq!(idx.firewall_chunks(), vec!["1.10.16.0/20,5.5.5.5-5.5.5.6,2001:678:254::/48".to_string()]);
    }

    #[test]
    fn chunks_respect_limit() {
        let text: String = (0..2500u32).map(|i| format!("{}\n", Ipv4Addr::from(0x0B00_0000 + i * 4))).collect();
        let idx = Index::build(&[("x".into(), parse_list(&text).ranges)]);
        let chunks = idx.firewall_chunks();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].split(',').count(), CHUNK);
        assert_eq!(chunks[2].split(',').count(), 500);
    }

    #[test]
    fn ids_and_hashes() {
        assert!(is_blocklist_tw(rule_tw_id(Direction::In, 3)));
        assert!(is_blocklist_tw(SERVICE_RULE_TW_ID));
        assert!(!is_blocklist_tw(17));
        assert_ne!(rule_tw_id(Direction::In, 0), rule_tw_id(Direction::Out, 0));
        let h = chunk_hash("1.2.3.4");
        let d = format!("Torwacht-Blockliste #h={h} [torwacht:1000000000]");
        assert_eq!(hash_in_description(&d), Some(h.as_str()));
        assert_eq!(custom_name("https://lists.example.org/bad.txt?x=1"), "lists.example.org");
        assert_eq!(custom_id(" https://a/b "), custom_id("https://a/b"));
    }
}
