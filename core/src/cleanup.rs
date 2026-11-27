//! Aufräumen: verwaiste, doppelte, abgelaufene und vergessene deaktivierte Regeln finden.

use crate::model::{CleanupReport, Owner, Rule};
use crate::paths;
use std::collections::HashMap;

/// `exists` prüft, ob eine Programmdatei existiert (der Dienst löst dabei Umgebungsvariablen echt auf).
/// `now` in Unix-Sekunden. Windows-eigene Regeln werden nie als verwaist oder doppelt gemeldet.
pub fn analyze(rules: &[Rule], exists: impl Fn(&str) -> bool, now: i64) -> CleanupReport {
    let mut report = CleanupReport::default();

    for r in rules.iter().filter(|r| r.owner != Owner::System) {
        if let Some(app) = r.app.as_deref() {
            if !paths::is_pseudo(app) && !exists(app) {
                report.orphaned.push(r.clone());
            }
        }
        if r.is_torwacht() {
            if let Some(t) = r.expires {
                if t > 0 && t <= now {
                    report.expired.push(r.clone());
                }
            }
            if !r.enabled && !r.is_lockdown() {
                report.disabled.push(r.clone());
            }
        }
    }

    // Duplikate: gleiche Wirkung. Torwacht-Regeln zuerst behalten, dann aktive vor inaktiven.
    let mut groups: HashMap<String, Vec<&Rule>> = HashMap::new();
    for r in rules.iter().filter(|r| r.owner != Owner::System) {
        groups.entry(r.effect_key()).or_default().push(r);
    }
    let mut dups: Vec<Vec<Rule>> = groups
        .into_values()
        .filter(|g| g.len() > 1)
        .map(|mut g| {
            g.sort_by_key(|r| (!r.enabled, !r.is_torwacht(), r.name.to_lowercase()));
            g.into_iter().cloned().collect()
        })
        .collect();
    dups.sort_by_key(|g| g[0].name.to_lowercase());
    report.duplicates = dups;
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    fn rule(id: &str, app: &str) -> Rule {
        let group = if id.starts_with("Torwacht|") { crate::RULE_GROUP } else { "" };
        Rule {
            id: id.into(),
            name: id.into(),
            group: group.into(),
            app: Some(app.into()),
            enabled: true,
            profiles: PROFILE_ALL,
            ..Default::default()
        }
    }

    #[test]
    fn finds_everything() {
        let mut sys = rule("@sys", r"C:\gone\sys.exe");
        sys.owner = Owner::System;
        let mut expired = rule("Torwacht|1", r"C:\ok\a.exe");
        expired.expires = Some(100);
        let mut reboot = rule("Torwacht|2", r"C:\ok\b.exe");
        reboot.expires = Some(0);
        let mut disabled = rule("Torwacht|3", r"C:\ok\c.exe");
        disabled.enabled = false;
        let dup1 = rule("x1", r"C:\ok\d.exe");
        let dup2 = rule("Torwacht|4", r"c:\OK\d.exe");
        let rules = vec![sys, rule("gone", r"C:\gone\app.exe"), expired, reboot, disabled, dup1, dup2, rule("pseudo", "System")];

        let rep = analyze(&rules, |p| !p.to_lowercase().contains("gone"), 200);
        assert_eq!(rep.orphaned.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["gone"]);
        assert_eq!(rep.expired.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["Torwacht|1"]);
        assert_eq!(rep.disabled.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["Torwacht|3"]);
        assert_eq!(rep.duplicates.len(), 1);
        // Die Torwacht-Regel bleibt (steht vorne), die fremde ist überflüssig.
        assert_eq!(rep.duplicates[0][0].id, "Torwacht|4");
        assert_eq!(rep.duplicates[0][1].id, "x1");
    }
}
