//! Länder zu IP-Adressen (offline). Quelle: DB-IP „IP to Country Lite“ (CC BY 4.0, https://db-ip.com),
//! eine CSV-Datei mit Zeilen `erste Adresse,letzte Adresse,Ländercode`.
//!
//! Speichersparend abgelegt: nur die Bereichsanfänge (IPv4 als 32 Bit, IPv6 nur die oberen 64 Bit – Zuteilungen
//! sind nie kleiner als /64) und daneben der Ländercode als 16-Bit-Zahl. Lücken zwischen Bereichen bekommen einen
//! eigenen Anfang mit Code 0 („unbekannt“). So braucht ein IPv4-Bereich 6 Byte, ein IPv6-Bereich 10 Byte.

use std::io::BufRead;
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoDb {
    v4_start: Vec<u32>,
    v4_cc: Vec<u16>,
    v6_start: Vec<u64>,
    v6_cc: Vec<u16>,
    /// Anzahl echter Bereiche (ohne Lücken).
    ranges: usize,
}

const MAGIC_V1: &[u8; 8] = b"TWGEO01\n";
const MAGIC_V2: &[u8; 8] = b"TWGEO02\n";

/// „DE“ → Zahl (0 = unbekannt/„ZZ“).
fn encode(s: &str) -> u16 {
    let b = s.trim().as_bytes();
    if b.len() == 2 && b.iter().all(|c| c.is_ascii_uppercase()) && b != b"ZZ" {
        u16::from_be_bytes([b[0], b[1]])
    } else {
        0
    }
}

fn decode(c: u16) -> Option<String> {
    (c != 0).then(|| String::from_utf8_lossy(&c.to_be_bytes()).into_owned())
}

/// Sortierte, zusammengefasste Bereiche in Anfänge + Codes umwandeln (mit Lücken-Einträgen).
fn compact<T: Copy + Ord>(mut list: Vec<(T, T, u16)>, max: T, next: impl Fn(T) -> T) -> (Vec<T>, Vec<u16>, usize) {
    list.sort_by_key(|x| x.0);
    // Benachbarte oder überlappende Bereiche desselben Landes zusammenfassen
    let mut merged: Vec<(T, T, u16)> = Vec::with_capacity(list.len());
    for r in list {
        if let Some(last) = merged.last_mut() {
            if last.2 == r.2 && (last.1 >= r.0 || (last.1 < max && next(last.1) == r.0)) {
                if r.1 > last.1 {
                    last.1 = r.1;
                }
                continue;
            }
        }
        merged.push(r);
    }
    let mut starts = Vec::with_capacity(merged.len() * 5 / 4);
    let mut codes = Vec::with_capacity(merged.len() * 5 / 4);
    let mut end: Option<T> = None;
    for (s, e, c) in &merged {
        if let Some(prev) = end {
            if prev >= *s {
                // Überlappung (sollte bei DB-IP nicht vorkommen): Anfang hinter das Ende des Vorgängers schieben
                if prev >= *e || prev == max {
                    continue;
                }
                starts.push(next(prev));
                codes.push(*c);
                end = Some(*e);
                continue;
            }
            if next(prev) != *s {
                starts.push(next(prev));
                codes.push(0);
            }
        }
        starts.push(*s);
        codes.push(*c);
        end = Some(*e);
    }
    if let Some(prev) = end {
        if prev < max {
            starts.push(next(prev));
            codes.push(0);
        }
    }
    starts.shrink_to_fit();
    codes.shrink_to_fit();
    (starts, codes, merged.len())
}

fn find<T: Copy + Ord>(starts: &[T], codes: &[u16], v: T) -> Option<String> {
    let i = starts.partition_point(|s| *s <= v);
    decode(*codes.get(i.checked_sub(1)?)?)
}

impl GeoDb {
    fn from_ranges(v4: Vec<(u32, u32, u16)>, v6: Vec<(u64, u64, u16)>) -> GeoDb {
        let (v4_start, v4_cc, n4) = compact(v4, u32::MAX, |x| x + 1);
        let (v6_start, v6_cc, n6) = compact(v6, u64::MAX, |x| x + 1);
        GeoDb { v4_start, v4_cc, v6_start, v6_cc, ranges: n4 + n6 }
    }

    /// CSV einlesen. Unlesbare Zeilen und „ZZ“ (reserviert) werden übersprungen.
    pub fn parse_csv(reader: impl BufRead) -> GeoDb {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            let mut it = line.split(',');
            let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) else { continue };
            let c = encode(c.trim_matches('"'));
            if c == 0 {
                continue;
            }
            match (a.trim_matches('"').parse::<IpAddr>(), b.trim_matches('"').parse::<IpAddr>()) {
                (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => v4.push((u32::from(a), u32::from(b), c)),
                (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) => v6.push(((u128::from(a) >> 64) as u64, (u128::from(b) >> 64) as u64, c)),
                _ => {}
            }
        }
        Self::from_ranges(v4, v6)
    }

    pub fn is_empty(&self) -> bool {
        self.ranges == 0
    }

    /// Anzahl der (zusammengefassten) Länderbereiche.
    pub fn len(&self) -> usize {
        self.ranges
    }

    /// Belegter Speicher in Bytes (ungefähr).
    pub fn memory(&self) -> usize {
        self.v4_start.capacity() * 4 + self.v4_cc.capacity() * 2 + self.v6_start.capacity() * 8 + self.v6_cc.capacity() * 2
    }

    /// Ländercode (ISO 3166, z. B. „DE“) einer Adresse; `None` für lokale/unbekannte Adressen.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(a) => find(&self.v4_start, &self.v4_cc, u32::from(a)),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => find(&self.v4_start, &self.v4_cc, u32::from(v4)),
                None => find(&self.v6_start, &self.v6_cc, (u128::from(a) >> 64) as u64),
            },
        }
    }

    pub fn lookup_str(&self, addr: &str) -> Option<String> {
        let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
        self.lookup(a.split('%').next()?.parse().ok()?)
    }

    /// Kompakte Binärform für den Zwischenspeicher.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.memory());
        out.extend_from_slice(MAGIC_V2);
        out.extend_from_slice(&(self.v4_start.len() as u64).to_le_bytes());
        out.extend_from_slice(&(self.v6_start.len() as u64).to_le_bytes());
        out.extend_from_slice(&(self.ranges as u64).to_le_bytes());
        self.v4_start.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
        self.v4_cc.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
        self.v6_start.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
        self.v6_cc.iter().for_each(|x| out.extend_from_slice(&x.to_le_bytes()));
        out
    }

    /// Zwischenspeicher lesen – auch das ältere Format (Bereiche mit Anfang und Ende), das umgewandelt wird.
    pub fn from_bytes(b: &[u8]) -> Option<GeoDb> {
        let u64_at = |p: usize| -> Option<usize> { Some(u64::from_le_bytes(b.get(p..p + 8)?.try_into().ok()?) as usize) };
        match b.get(..8)? {
            m if m == MAGIC_V2 => {
                let (n4, n6, ranges) = (u64_at(8)?, u64_at(16)?, u64_at(24)?);
                if b.len() != 32 + n4.checked_mul(6)? + n6.checked_mul(10)? {
                    return None;
                }
                let mut p = 32;
                let mut db = GeoDb { ranges, ..Default::default() };
                db.v4_start = b[p..p + n4 * 4].chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
                p += n4 * 4;
                db.v4_cc = b[p..p + n4 * 2].chunks_exact(2).map(|c| u16::from_le_bytes(c.try_into().unwrap())).collect();
                p += n4 * 2;
                db.v6_start = b[p..p + n6 * 8].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
                p += n6 * 8;
                db.v6_cc = b[p..p + n6 * 2].chunks_exact(2).map(|c| u16::from_le_bytes(c.try_into().unwrap())).collect();
                // Anfänge müssen aufsteigend sein, sonst ist die Datei kaputt
                (db.v4_start.windows(2).all(|w| w[0] < w[1]) && db.v6_start.windows(2).all(|w| w[0] < w[1])).then_some(db)
            }
            m if m == MAGIC_V1 => {
                let (n4, n6) = (u64_at(8)?, u64_at(16)?);
                if b.len() != 24 + n4.checked_mul(10)? + n6.checked_mul(18)? {
                    return None;
                }
                let mut p = 24;
                let mut v4 = Vec::with_capacity(n4);
                for _ in 0..n4 {
                    let s = u32::from_le_bytes(b[p..p + 4].try_into().ok()?);
                    let e = u32::from_le_bytes(b[p + 4..p + 8].try_into().ok()?);
                    v4.push((s, e, u16::from_be_bytes([b[p + 8], b[p + 9]])));
                    p += 10;
                }
                let mut v6 = Vec::with_capacity(n6);
                for _ in 0..n6 {
                    let s = u64::from_le_bytes(b[p..p + 8].try_into().ok()?);
                    let e = u64::from_le_bytes(b[p + 8..p + 16].try_into().ok()?);
                    v6.push((s, e, u16::from_be_bytes([b[p + 16], b[p + 17]])));
                    p += 18;
                }
                Some(Self::from_ranges(v4, v6))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV: &str = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n1.0.4.0,1.0.7.255,CN\n10.0.0.0,10.255.255.255,ZZ\n\
        5.10.0.0,5.10.255.255,DE\nkaputt\n2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP\n\
        2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,US\n";

    #[test]
    fn parses_merges_and_looks_up() {
        let db = GeoDb::parse_csv(CSV.as_bytes());
        // 1.0.1.0–1.0.7.255 (CN) wurden zusammengefasst, ZZ und die kaputte Zeile verworfen
        assert_eq!(db.len(), 5);
        assert_eq!(db.lookup_str("1.0.0.0").as_deref(), Some("AU"));
        assert_eq!(db.lookup_str("1.0.0.7").as_deref(), Some("AU"));
        assert_eq!(db.lookup_str("1.0.5.1").as_deref(), Some("CN"));
        assert_eq!(db.lookup_str("1.0.7.255").as_deref(), Some("CN"));
        assert_eq!(db.lookup_str("1.0.8.1"), None);
        assert_eq!(db.lookup_str("0.255.255.255"), None);
        assert_eq!(db.lookup_str("10.1.2.3"), None);
        assert_eq!(db.lookup_str("5.10.3.4").as_deref(), Some("DE"));
        assert_eq!(db.lookup_str("5.11.0.0"), None);
        assert_eq!(db.lookup_str("255.255.255.255"), None);
        assert_eq!(db.lookup_str("2a00:1450:4001:82b::200e").as_deref(), Some("US"));
        assert_eq!(db.lookup_str("[2001:200::1]").as_deref(), Some("JP"));
        assert_eq!(db.lookup_str("2001:201::1"), None);
        assert_eq!(db.lookup_str("::ffff:5.10.0.1").as_deref(), Some("DE"));
        assert_eq!(db.lookup_str("unsinn"), None);
    }

    #[test]
    fn binary_roundtrip_and_old_format() {
        let db = GeoDb::parse_csv(CSV.as_bytes());
        let b = db.to_bytes();
        assert_eq!(GeoDb::from_bytes(&b), Some(db.clone()));
        assert_eq!(GeoDb::from_bytes(&b[..b.len() - 1]), None);
        assert_eq!(GeoDb::from_bytes(b"falsch"), None);
        // Älteres Format (Anfang, Ende, Code je Bereich) wird umgewandelt
        let mut old = MAGIC_V1.to_vec();
        old.extend_from_slice(&2u64.to_le_bytes());
        old.extend_from_slice(&1u64.to_le_bytes());
        for (s, e, c) in [(0x0100_0000u32, 0x0100_00FFu32, *b"AU"), (0x050A_0000, 0x050A_FFFF, *b"DE")] {
            old.extend_from_slice(&s.to_le_bytes());
            old.extend_from_slice(&e.to_le_bytes());
            old.extend_from_slice(&c);
        }
        old.extend_from_slice(&0x2a00_1450_0000_0000u64.to_le_bytes());
        old.extend_from_slice(&0x2a00_1450_ffff_ffffu64.to_le_bytes());
        old.extend_from_slice(b"US");
        let conv = GeoDb::from_bytes(&old).unwrap();
        assert_eq!(conv.len(), 3);
        assert_eq!(conv.lookup_str("1.0.0.9").as_deref(), Some("AU"));
        assert_eq!(conv.lookup_str("5.10.1.1").as_deref(), Some("DE"));
        assert_eq!(conv.lookup_str("2a00:1450::1").as_deref(), Some("US"));
        assert_eq!(conv.lookup_str("1.0.1.0"), None);
    }

    #[test]
    fn is_compact() {
        // 10 000 IPv4- und 10 000 IPv6-Bereiche ohne Lücken: 6 bzw. 10 Byte je Bereich
        let mut csv = String::new();
        for i in 0..10_000u32 {
            let a = std::net::Ipv4Addr::from(0x0B00_0000 + i * 256);
            let e = std::net::Ipv4Addr::from(0x0B00_0000 + i * 256 + 255);
            csv.push_str(&format!("{a},{e},{}\n", if i % 2 == 0 { "DE" } else { "FR" }));
        }
        for i in 0..10_000u64 {
            let a = std::net::Ipv6Addr::from(((0x2a00_0000_0000_0000u64 + (i << 16)) as u128) << 64);
            let e = std::net::Ipv6Addr::from((((0x2a00_0000_0000_0000u64 + (i << 16) + 0xFFFF) as u128) << 64) | u64::MAX as u128);
            csv.push_str(&format!("{a},{e},{}\n", if i % 2 == 0 { "US" } else { "GB" }));
        }
        let db = GeoDb::parse_csv(csv.as_bytes());
        assert_eq!(db.len(), 20_000);
        assert!(db.memory() <= 10_000 * 6 + 10_000 * 10 + 64, "{}", db.memory());
        assert_eq!(db.lookup_str("11.0.1.5").as_deref(), Some("FR"));
    }
}

#[cfg(test)]
mod real_data {
    use super::*;

    /// Echte Datenbank aus dem Zwischenspeicher (älteres Format) gegen die kompakte Form prüfen.
    /// Nur von Hand: `cargo test -p torwacht-core real_db -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn real_db() {
        let Ok(b) = std::fs::read(r"C:\ProgramData\Torwacht\geo\geo.bin") else { return };
        assert_eq!(&b[..8], MAGIC_V1);
        let n4 = u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize;
        let n6 = u64::from_le_bytes(b[16..24].try_into().unwrap()) as usize;
        let mut v4 = Vec::new();
        let mut p = 24;
        for _ in 0..n4 {
            v4.push((u32::from_le_bytes(b[p..p + 4].try_into().unwrap()), u32::from_le_bytes(b[p + 4..p + 8].try_into().unwrap()), [b[p + 8], b[p + 9]]));
            p += 10;
        }
        let mut v6 = Vec::new();
        for _ in 0..n6 {
            v6.push((u64::from_le_bytes(b[p..p + 8].try_into().unwrap()), u64::from_le_bytes(b[p + 8..p + 16].try_into().unwrap()), [b[p + 16], b[p + 17]]));
            p += 18;
        }
        let old = |list: &[(u64, u64, [u8; 2])], v: u64| {
            let i = list.partition_point(|x| x.0 <= v);
            let (_, e, c) = *list.get(i.checked_sub(1)?)?;
            (v <= e).then(|| String::from_utf8_lossy(&c).into_owned())
        };
        let v4w: Vec<(u64, u64, [u8; 2])> = v4.iter().map(|x| (x.0 as u64, x.1 as u64, x.2)).collect();
        let t = std::time::Instant::now();
        let db = GeoDb::from_bytes(&b).unwrap();
        println!("Umwandeln: {} ms, alt {} + {} Bereiche ≈ {} MB, neu {} Bereiche ≈ {:.1} MB", t.elapsed().as_millis(), n4, n6,
            (n4 * 12 + n6 * 24) / 1_048_576, db.len(), db.memory() as f64 / 1_048_576.0);
        let bytes = db.to_bytes();
        assert_eq!(GeoDb::from_bytes(&bytes).as_ref(), Some(&db));
        // Pseudozufällige Adressen + alle Bereichsgrenzen vergleichen
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut checked = 0;
        for _ in 0..100_000 {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let a4 = (x >> 32) as u32;
            assert_eq!(db.lookup(IpAddr::V4(a4.into())), old(&v4w, a4 as u64), "{}", std::net::Ipv4Addr::from(a4));
            let a6 = 0x2000_0000_0000_0000u64 | (x & 0x0FFF_FFFF_FFFF_FFFF);
            assert_eq!(db.lookup(IpAddr::V6(std::net::Ipv6Addr::from((a6 as u128) << 64))), old(&v6, a6));
            checked += 2;
        }
        for (s, e, _) in v4w.iter().step_by(7) {
            for v in [*s, *e, e + 1] {
                if v <= u32::MAX as u64 {
                    assert_eq!(db.lookup(IpAddr::V4((v as u32).into())), old(&v4w, v));
                    checked += 1;
                }
            }
        }
        for a in ["8.8.8.8", "104.26.4.15", "2a00:1450:4001:82b::200e", "192.168.2.1"] {
            println!("  {a}: {:?}", db.lookup_str(a));
        }
        println!("{checked} Adressen verglichen – alle gleich. Neue Datei: {:.1} MB", bytes.len() as f64 / 1_048_576.0);
    }
}
