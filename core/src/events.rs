//! Ereignisse aus dem Windows-Ereignisprotokoll auswerten (als XML, so wie `EvtRender` sie liefert).
//!
//! * Sicherheitsprotokoll 5157: „Die Windows-Filterplattform hat eine Verbindung blockiert“.
//! * Firewall-Protokoll 2004/2005/2006/2097/2099/2052 …: Regel hinzugefügt/geändert/gelöscht.
//!
//! Die Feldnamen (`Data Name='…'`) sind sprachunabhängig, deshalb funktioniert das auch auf deutschem Windows.

use crate::model::{ConnEvent, Direction, Protocol, Verdict};

/// Wert eines `<Data Name='…'>`-Felds.
pub fn data_field(xml: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let open = format!("<Data Name={quote}{name}{quote}>");
        if let Some(start) = xml.find(&open) {
            let rest = &xml[start + open.len()..];
            let end = rest.find("</Data>")?;
            return Some(unescape(&rest[..end]));
        }
        // leeres Feld: <Data Name='X'/>
        let empty = format!("<Data Name={quote}{name}{quote}/>");
        if xml.contains(&empty) {
            return Some(String::new());
        }
    }
    None
}

/// Inhalt eines einfachen Elements wie `<EventID>5157</EventID>` (Attribute erlaubt).
pub fn element(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}"))?;
    let rest = &xml[start..];
    let gt = rest.find('>')?;
    if rest[..gt].ends_with('/') {
        return Some(String::new());
    }
    let inner = &rest[gt + 1..];
    let end = inner.find(&format!("</{tag}>"))?;
    Some(unescape(&inner[..end]))
}

/// Wert eines Attributs am ersten Element `tag`.
pub fn attribute(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}"))?;
    let rest = &xml[start..];
    let gt = rest.find('>')?;
    let head = &rest[..gt];
    for quote in ['\'', '"'] {
        let key = format!("{attr}={quote}");
        if let Some(a) = head.find(&key) {
            let v = &head[a + key.len()..];
            let e = v.find(quote)?;
            return Some(unescape(&v[..e]));
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

pub fn event_id(xml: &str) -> Option<u32> {
    element(xml, "EventID")?.trim().parse().ok()
}

/// `SystemTime='2026-11-27T08:59:59.1234567Z'` in Unix-Millisekunden.
pub fn system_time_ms(xml: &str) -> Option<i64> {
    parse_iso_ms(&attribute(xml, "TimeCreated", "SystemTime")?)
}

/// ISO-8601 in UTC (`YYYY-MM-DDTHH:MM:SS[.fff…]Z`) in Unix-Millisekunden.
pub fn parse_iso_ms(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches('Z');
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>());
    let (y, m, day) = (d.next()?.ok()?, d.next()?.ok()?, d.next()?.ok()?);
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':').map(|x| x.parse::<i64>());
    let (hh, mm, ss) = (t.next()?.ok()?, t.next()?.ok()?, t.next()?.ok()?);
    let ms = if frac.is_empty() {
        0
    } else {
        let f: String = frac.chars().chain("000".chars()).take(3).collect();
        f.parse::<i64>().ok()?
    };
    let days = days_from_civil(y, m, day);
    Some(((days * 86_400) + hh * 3600 + mm * 60 + ss) * 1000 + ms)
}

/// Tage seit 1970-01-01 (Algorithmus von Howard Hinnant).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Ereignis 5157 (blockiert) in eine Verbindung übersetzen. `app` bleibt als Gerätepfad stehen;
/// der Dienst wandelt ihn mit [`crate::paths::device_to_dos`] um.
pub fn parse_wfp_block(xml: &str) -> Option<ConnEvent> {
    let id = event_id(xml)?;
    if id != 5157 && id != 5152 {
        return None;
    }
    let direction = match data_field(xml, "Direction")?.trim() {
        "%%14592" => Direction::In,
        "%%14593" => Direction::Out,
        other if other.eq_ignore_ascii_case("inbound") => Direction::In,
        _ => Direction::Out,
    };
    let num = |n: &str| data_field(xml, n).and_then(|v| v.trim().parse::<u32>().ok());
    Some(ConnEvent {
        seq: 0,
        time: system_time_ms(xml).unwrap_or(0),
        pid: num("ProcessID").or_else(|| num("ProcessId")).unwrap_or(0),
        app: data_field(xml, "Application").unwrap_or_default(),
        direction,
        protocol: Protocol::from_number(num("Protocol").map(|p| p as i32).unwrap_or(256)),
        // Bei WFP-Ereignissen ist „Source“ immer die lokale Seite.
        local_addr: data_field(xml, "SourceAddress").unwrap_or_default(),
        local_port: num("SourcePort").unwrap_or(0) as u16,
        remote_addr: data_field(xml, "DestAddress").unwrap_or_default(),
        remote_port: num("DestPort").unwrap_or(0) as u16,
        host: None,
        verdict: Verdict::Blocked,
        count: 1,
        listed: None,
        country: None,
    })
}

/// Änderung an einer Firewall-Regel laut Firewall-Ereignisprotokoll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvent {
    pub event_id: u32,
    pub rule_id: String,
    pub rule_name: String,
    pub modifying_app: Option<String>,
}

/// IDs für „Regel hinzugefügt/geändert/gelöscht“ (Windows 10: 2004–2006, Windows 11: 2097/2099/2052 u. a.).
pub fn is_rule_change_id(id: u32) -> bool {
    matches!(id, 2004 | 2005 | 2006 | 2033 | 2052 | 2071 | 2072 | 2073 | 2097 | 2099 | 2100 | 2101 | 2102)
}

pub fn parse_rule_event(xml: &str) -> Option<RuleEvent> {
    let id = event_id(xml)?;
    if !is_rule_change_id(id) {
        return None;
    }
    let app = data_field(xml, "ModifyingApplication").filter(|s| !s.trim().is_empty());
    Some(RuleEvent {
        event_id: id,
        rule_id: data_field(xml, "RuleId").unwrap_or_default(),
        rule_name: data_field(xml, "RuleName").unwrap_or_default(),
        modifying_app: app,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_5157: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>5157</EventID><Version>1</Version><Level>0</Level><Task>12810</Task><Opcode>0</Opcode><Keywords>0x8010000000000000</Keywords><TimeCreated SystemTime='2026-11-27T08:59:59.1234567Z'/><EventRecordID>99</EventRecordID></System><EventData><Data Name='ProcessID'>4321</Data><Data Name='Application'>\\device\\harddiskvolume3\\program files\\app &amp; co\\app.exe</Data><Data Name='Direction'>%%14593</Data><Data Name='SourceAddress'>192.168.2.10</Data><Data Name='SourcePort'>56569</Data><Data Name='DestAddress'>146.75.122.172</Data><Data Name='DestPort'>443</Data><Data Name='Protocol'>6</Data><Data Name='FilterRTID'>0</Data><Data Name='LayerName'>%%14611</Data><Data Name='LayerRTID'>48</Data><Data Name='RemoteUserID'>S-1-0-0</Data><Data Name='RemoteMachineID'>S-1-0-0</Data></EventData></Event>";

    #[test]
    fn parses_blocked_connection() {
        let e = parse_wfp_block(SAMPLE_5157).unwrap();
        assert_eq!(e.pid, 4321);
        assert_eq!(e.app, r"\device\harddiskvolume3\program files\app & co\app.exe");
        assert_eq!(e.direction, Direction::Out);
        assert_eq!(e.protocol, Protocol::Tcp);
        assert_eq!(e.local_addr, "192.168.2.10");
        assert_eq!(e.remote_addr, "146.75.122.172");
        assert_eq!(e.remote_port, 443);
        assert_eq!(e.local_port, 56569);
        // 2026-11-27T08:59:59.123Z
        assert_eq!(e.time, 1_795_769_999_123);
    }

    #[test]
    fn parses_inbound_and_double_quotes() {
        let xml = SAMPLE_5157.replace("%%14593", "%%14592").replace('\'', "\"");
        let e = parse_wfp_block(&xml).unwrap();
        assert_eq!(e.direction, Direction::In);
        assert_eq!(e.pid, 4321);
    }

    #[test]
    fn ignores_other_events() {
        assert!(parse_wfp_block(&SAMPLE_5157.replace("<EventID>5157", "<EventID>4624")).is_none());
    }

    #[test]
    fn iso_time() {
        assert_eq!(parse_iso_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso_ms("2000-03-01T12:00:00.5Z"), Some(951_912_000_500));
    }

    #[test]
    fn parses_rule_change() {
        let xml = "<Event><System><EventID>2097</EventID></System><EventData><Data Name='RuleId'>{ABC}</Data><Data Name='RuleName'>Spiel X</Data><Data Name='ModifyingUser'>S-1-5-18</Data><Data Name='ModifyingApplication'>C:\\Windows\\System32\\msiexec.exe</Data></EventData></Event>";
        let r = parse_rule_event(xml).unwrap();
        assert_eq!(r.event_id, 2097);
        assert_eq!(r.rule_id, "{ABC}");
        assert_eq!(r.rule_name, "Spiel X");
        assert_eq!(r.modifying_app.as_deref(), Some(r"C:\Windows\System32\msiexec.exe"));
    }
}
