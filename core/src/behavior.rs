//! Verhaltens-Erkennung: auffällige Uploads und „Beaconing“ (regelmäßiges Melden beim selben Server).
//!
//! Beides sind typische Muster von Schadsoftware – aber auch von harmlosen Programmen (Cloud-Sicherung lädt viel
//! hoch, Messenger halten Verbindungen mit festen Abständen). Deshalb warnt Torwacht beim Beaconing nur bei
//! unsignierten oder verdächtigen Programmen laut; bei signierten landet es nur leise in der Auswertung.

/// Ergebnis der Beaconing-Prüfung.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Beacon {
    /// Typischer Abstand (Median) in Sekunden.
    pub interval_s: f64,
    /// Anteil der Abstände, die höchstens 15 % vom Median abweichen.
    pub regularity: f64,
    pub count: usize,
}

/// Mindestens so viele Verbindungsaufbauten braucht es für eine Aussage.
pub const MIN_EVENTS: usize = 8;

/// Verbindungsaufbauten (Unix-Millisekunden, aufsteigend) auf regelmäßige Abstände prüfen.
///
/// Regelmäßig heißt: mindestens 8 Aufbauten, Abstände zwischen 15 Sekunden und einer Stunde, und mindestens 80 %
/// der Abstände liegen innerhalb von ±15 % um den Median. Kurze Häufungen (mehrere Aufbauten in derselben Sekunde,
/// z. B. parallele Verbindungen) zählen als ein Aufbau.
pub fn beacon(times_ms: &[i64]) -> Option<Beacon> {
    let mut t: Vec<i64> = Vec::with_capacity(times_ms.len());
    for &x in times_ms {
        if t.last().is_none_or(|l| x - l > 2_000) {
            t.push(x);
        }
    }
    if t.len() < MIN_EVENTS {
        return None;
    }
    let mut gaps: Vec<f64> = t.windows(2).map(|w| (w[1] - w[0]) as f64 / 1000.0).collect();
    let mut sorted = gaps.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = sorted[sorted.len() / 2];
    if !(15.0..=3600.0).contains(&median) {
        return None;
    }
    gaps.retain(|g| (g - median).abs() <= median * 0.15);
    let regularity = gaps.len() as f64 / (t.len() - 1) as f64;
    (regularity >= 0.8).then_some(Beacon { interval_s: median, regularity, count: t.len() })
}

/// Auffälliger Upload: in einem Zeitfenster mindestens `threshold` Bytes ins Internet gesendet und dabei deutlich
/// mehr gesendet als empfangen (normale Programme laden vor allem herunter).
pub fn upload_alert(tx: u64, rx: u64, threshold: u64) -> bool {
    tx >= threshold && tx > rx.saturating_mul(3)
}

/// Abstand lesbar: „alle 30 Sekunden“, „alle 5 Minuten“.
pub fn interval_text(s: f64) -> String {
    let s = s.round() as u64;
    if s < 60 {
        crate::tx!("alle {s} Sekunden", "every {s} seconds")
    } else if s < 5400 {
        let m = (s as f64 / 60.0).round() as u64;
        if m == 1 {
            crate::l10n::t("jede Minute", "every minute").into()
        } else {
            crate::tx!("alle {m} Minuten", "every {m} minutes")
        }
    } else {
        crate::tx!("alle {} Stunden", "every {} hours", (s as f64 / 3600.0).round() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series(start: i64, gaps: &[i64]) -> Vec<i64> {
        let mut v = vec![start];
        for g in gaps {
            v.push(v.last().unwrap() + g);
        }
        v
    }

    #[test]
    fn detects_regular_beacons() {
        let t = series(0, &[60_000, 61_000, 59_500, 60_200, 60_000, 58_900, 60_400, 60_100]);
        let b = beacon(&t).expect("regelmäßig");
        assert!((b.interval_s - 60.0).abs() < 1.5);
        assert_eq!(b.count, 9);
    }

    #[test]
    fn ignores_irregular_or_too_few() {
        assert!(beacon(&series(0, &[60_000; 5])).is_none());
        let t = series(0, &[5_000, 120_000, 33_000, 600_000, 47_000, 90_000, 12_000, 300_000]);
        assert!(beacon(&t).is_none());
        // Zu kurze Abstände (Dauerfeuer) sind kein Beaconing im Sinne dieser Prüfung
        assert!(beacon(&series(0, &[5_000; 12])).is_none());
    }

    #[test]
    fn bursts_count_once() {
        // Je drei parallele Aufbauten im Abstand von 2 Minuten
        let mut t = Vec::new();
        for i in 0..9 {
            let base = i * 120_000;
            t.extend([base, base + 100, base + 300]);
        }
        let b = beacon(&t).unwrap();
        assert_eq!(b.count, 9);
        assert!((b.interval_s - 120.0).abs() < 1.0);
    }

    #[test]
    fn upload_rule() {
        assert!(upload_alert(300 << 20, 10 << 20, 250 << 20));
        assert!(!upload_alert(300 << 20, 200 << 20, 250 << 20)); // Videokonferenz: beides viel
        assert!(!upload_alert(100 << 20, 0, 250 << 20));
    }

    #[test]
    fn texts() {
        assert_eq!(interval_text(30.2), "alle 30 Sekunden");
        assert_eq!(interval_text(61.0), "jede Minute");
        assert_eq!(interval_text(300.0), "alle 5 Minuten");
        assert_eq!(interval_text(7200.0), "alle 2 Stunden");
    }
}
