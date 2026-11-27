//! Namen, die Programme selbst per DNS angefragt haben.
//!
//! Quelle ist das ETW-Ereignis 3008 von „Microsoft-Windows-DNS-Client“ („DNS-Abfrage abgeschlossen“). Es nennt den
//! angefragten Namen und die gelieferten Adressen. Damit steht zu einer Verbindung der Name, den das Programm
//! wirklich wollte (`api.discord.com`), statt des Rückwärts-Namens des Servers (`server-13-32-….cloudfront.net`).
//! Das ist rein passiv: Torwacht schickt dafür nichts ins Netz.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::paths;

/// Nutzdaten von Ereignis 3008: QueryName (UTF-16), QueryType u32, QueryOptions u64, QueryStatus u32,
/// QueryResults (UTF-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryCompleted {
    pub name: String,
    pub qtype: u32,
    pub status: u32,
    pub results: String,
}

/// UTF-16-Zeichenkette ab `at` bis zur Null (oder bis zum Ende der Daten). Liefert Text und Position danach.
fn utf16z(data: &[u8], at: usize) -> Option<(String, usize)> {
    if at > data.len() {
        return None;
    }
    let mut v = Vec::new();
    let mut i = at;
    while i + 1 < data.len() {
        let c = u16::from_le_bytes([data[i], data[i + 1]]);
        i += 2;
        if c == 0 {
            return Some((String::from_utf16_lossy(&v), i));
        }
        v.push(c);
    }
    Some((String::from_utf16_lossy(&v), data.len()))
}

pub fn parse_query_completed(data: &[u8]) -> Option<QueryCompleted> {
    let (name, i) = utf16z(data, 0)?;
    if data.len() < i + 16 {
        return None;
    }
    let u32_at = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let qtype = u32_at(i);
    let status = u32_at(i + 12);
    let (results, _) = utf16z(data, i + 16)?;
    Some(QueryCompleted { name, qtype, status, results })
}

/// Adressen aus „QueryResults“, z. B. `type:  5 edge.example.net;::ffff:1.2.3.4;2a00::1;`. IPv4 steht dort als
/// `::ffff:a.b.c.d` und wird zurückgewandelt. CNAME-Einträge und Unbrauchbares (0.0.0.0 von DNS-Sperren, Loopback)
/// fallen weg.
pub fn result_addrs(results: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for t in results.split(';') {
        let Ok(ip) = t.trim().parse::<IpAddr>() else { continue };
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        if ip.is_unspecified() || ip.is_loopback() || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

/// Bereinigter Name (klein, ohne Schlusspunkt) oder `None`, wenn er nicht als Hostname taugt.
pub fn clean_name(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 253
        && n.contains('.')
        && n.parse::<IpAddr>().is_err()
        && !n.ends_with(".arpa")
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
    ok.then_some(n)
}

/// Zwischenspeicher Programm + Adresse → Name, dazu Adresse → zuletzt gesehener Name für Programme, deren eigene
/// Anfrage Torwacht nicht gesehen hat (eigener Resolver im Programm, Anfrage vor dem Dienststart).
#[derive(Default)]
pub struct NameCache {
    by_app: HashMap<(String, IpAddr), (String, u64)>,
    by_ip: HashMap<IpAddr, (String, u64)>,
}

impl NameCache {
    /// Höchstzahl Einträge je Tabelle; darüber fliegen die ältesten.
    pub const MAX: usize = 30_000;

    pub fn record(&mut self, app: &str, name: &str, ips: &[IpAddr], now_ms: u64) {
        let Some(name) = clean_name(name) else { return };
        let key = paths::normalize(app);
        for ip in ips {
            if !key.is_empty() {
                self.by_app.insert((key.clone(), *ip), (name.clone(), now_ms));
            }
            self.by_ip.insert(*ip, (name.clone(), now_ms));
        }
        if self.by_app.len() > Self::MAX || self.by_ip.len() > Self::MAX {
            self.prune();
        }
    }

    /// Name zu Programm und Adresse: zuerst die Anfrage des Programms selbst, sonst die letzte beliebige.
    pub fn get(&self, app: &str, ip: IpAddr) -> Option<&str> {
        let key = paths::normalize(app);
        self.by_app.get(&(key, ip)).or_else(|| self.by_ip.get(&ip)).map(|(n, _)| n.as_str())
    }

    pub fn len(&self) -> usize {
        self.by_ip.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_ip.is_empty()
    }

    /// Ältere Hälfte verwerfen.
    fn prune(&mut self) {
        fn half<K: Clone + Eq + std::hash::Hash>(m: &mut HashMap<K, (String, u64)>) {
            if m.len() <= NameCache::MAX / 2 {
                return;
            }
            let mut times: Vec<u64> = m.values().map(|v| v.1).collect();
            times.sort_unstable();
            let cut = times[times.len() / 2];
            m.retain(|_, v| v.1 > cut);
        }
        half(&mut self.by_app);
        half(&mut self.by_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(|c| c.to_le_bytes()).collect()
    }

    fn event(name: &str, qtype: u32, status: u32, results: &str) -> Vec<u8> {
        let mut d = utf16(name);
        d.extend(qtype.to_le_bytes());
        d.extend(0x4000_0000_6000u64.to_le_bytes());
        d.extend(status.to_le_bytes());
        d.extend(utf16(results));
        d
    }

    #[test]
    fn parses_event() {
        let d = event("api.discord.com", 1, 0, "::ffff:162.159.135.232;::ffff:162.159.136.232;");
        let q = parse_query_completed(&d).unwrap();
        assert_eq!(q.name, "api.discord.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.status, 0);
        assert_eq!(result_addrs(&q.results), vec!["162.159.135.232".parse::<IpAddr>().unwrap(), "162.159.136.232".parse().unwrap()]);
        // Zu kurz: kein Ergebnis statt Unsinn
        assert!(parse_query_completed(&utf16("x.de")[..6]).is_none());
        let mut cut = event("a.de", 28, 0, "2a00::1;");
        cut.truncate(cut.len() - 2); // ohne abschließende Null
        assert_eq!(result_addrs(&parse_query_completed(&cut).unwrap().results), vec!["2a00::1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn results_skip_cname_and_sinkholes() {
        let r = "type:  5 www-google.l.google.com;::ffff:142.250.186.36;2a00:1450:4001:80b::2004;0.0.0.0;::;::1;::ffff:142.250.186.36;";
        assert_eq!(result_addrs(r), vec!["142.250.186.36".parse::<IpAddr>().unwrap(), "2a00:1450:4001:80b::2004".parse().unwrap()]);
        assert!(result_addrs("").is_empty());
    }

    #[test]
    fn names() {
        assert_eq!(clean_name("API.Discord.com.").as_deref(), Some("api.discord.com"));
        for bad in ["", "localhost", "1.2.3.4", "4.3.2.1.in-addr.arpa", "a b.de", "wpad"] {
            assert!(clean_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn per_app_wins() {
        let ip: IpAddr = "104.16.1.1".parse().unwrap();
        let mut c = NameCache::default();
        c.record(r"C:\Program Files\A\a.exe", "a.example.com", &[ip], 1);
        c.record(r"C:\Program Files\B\b.exe", "b.example.org", &[ip], 2);
        assert_eq!(c.get(r"c:\program files\a\A.EXE", ip), Some("a.example.com"));
        assert_eq!(c.get(r"C:\Program Files\B\b.exe", ip), Some("b.example.org"));
        // Unbekanntes Programm: zuletzt gesehener Name
        assert_eq!(c.get(r"C:\x.exe", ip), Some("b.example.org"));
        assert_eq!(c.get(r"C:\x.exe", "8.8.8.8".parse().unwrap()), None);
    }

    #[test]
    fn prunes_oldest() {
        let mut c = NameCache::default();
        for i in 0..(NameCache::MAX as u32 + 1) {
            c.record("a.exe", "x.example.com", &[IpAddr::V4(i.into())], i as u64);
        }
        assert!(c.len() <= NameCache::MAX / 2 + 1);
        assert_eq!(c.get("a.exe", IpAddr::V4((NameCache::MAX as u32).into())), Some("x.example.com"));
        assert_eq!(c.get("a.exe", IpAddr::V4(5u32.into())), None);
    }
}
