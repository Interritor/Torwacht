//! Regel-Wächter: Unterschiede zwischen dem bekannten Stand und dem aktuellen Stand der Firewall finden.

use crate::model::{ChangeKind, Rule};
use std::collections::HashMap;

/// Eine erkannte Änderung (noch ohne Nummer/Zeit).
#[derive(Debug, Clone, PartialEq)]
pub struct Diff {
    pub kind: ChangeKind,
    pub before: Option<Rule>,
    pub after: Option<Rule>,
}

/// Vergleicht zwei Stände. Eigene Torwacht-Regeln werden ignoriert (die legt Torwacht selbst an).
/// Ein Entfernen + Hinzufügen mit gleichem Namen und gleicher Gruppe gilt als Änderung.
pub fn diff(before: &[Rule], after: &[Rule]) -> Vec<Diff> {
    let old: HashMap<&str, &Rule> = before.iter().filter(|r| !r.is_torwacht()).map(|r| (r.id.as_str(), r)).collect();
    let new: HashMap<&str, &Rule> = after.iter().filter(|r| !r.is_torwacht()).map(|r| (r.id.as_str(), r)).collect();

    let mut out = Vec::new();
    let mut removed: Vec<&Rule> = old.iter().filter(|(id, _)| !new.contains_key(*id)).map(|(_, r)| *r).collect();
    let mut added: Vec<&Rule> = new.iter().filter(|(id, _)| !old.contains_key(*id)).map(|(_, r)| *r).collect();
    removed.sort_by(|a, b| a.id.cmp(&b.id));
    added.sort_by(|a, b| a.id.cmp(&b.id));

    // Nur Ein/Aus geändert: gleiche Kennung, anderer Zustand
    let mut toggled: Vec<(&Rule, &Rule)> =
        old.iter().filter_map(|(id, o)| new.get(id).filter(|n| n.enabled != o.enabled).map(|n| (*o, *n))).collect();
    toggled.sort_by(|a, b| a.0.id.cmp(&b.0.id));
    for (o, n) in toggled {
        out.push(Diff { kind: ChangeKind::Modified, before: Some(o.clone()), after: Some(n.clone()) });
    }

    // Inhaltlich geändert: Paare mit gleichem Namen + Gruppe
    let mut i = 0;
    while i < removed.len() {
        let r = removed[i];
        if let Some(j) = added.iter().position(|a| a.name == r.name && a.group == r.group && a.direction == r.direction) {
            let a = added.remove(j);
            out.push(Diff { kind: ChangeKind::Modified, before: Some(r.clone()), after: Some(a.clone()) });
            removed.remove(i);
        } else {
            i += 1;
        }
    }
    for r in removed {
        out.push(Diff { kind: ChangeKind::Removed, before: Some(r.clone()), after: None });
    }
    for a in added {
        out.push(Diff { kind: ChangeKind::Added, before: None, after: Some(a.clone()) });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;

    fn r(name: &str, port: &str) -> Rule {
        Rule { name: name.into(), remote_ports: port.into(), enabled: true, ..Default::default() }
    }

    #[test]
    fn detects_add_remove_modify_toggle() {
        let mut before = vec![r("A", "80"), r("B", "443"), r("C", "53"), r("D", "1")];
        assign_ids(&mut before);
        let mut d_off = before[3].clone();
        d_off.enabled = false;
        let mut after = vec![r("A", "80"), r("B", "8443"), r("E", "22"), d_off];
        assign_ids(&mut after);

        let d = diff(&before, &after);
        let kinds: Vec<(ChangeKind, String)> = d
            .iter()
            .map(|x| (x.kind, x.after.as_ref().or(x.before.as_ref()).unwrap().name.clone()))
            .collect();
        assert!(kinds.contains(&(ChangeKind::Modified, "B".into())));
        assert!(kinds.contains(&(ChangeKind::Modified, "D".into())));
        assert!(kinds.contains(&(ChangeKind::Removed, "C".into())));
        assert!(kinds.contains(&(ChangeKind::Added, "E".into())));
        assert_eq!(d.len(), 4);
    }

    #[test]
    fn ignores_own_rules() {
        let mut after = vec![Rule { name: "Meins".into(), group: crate::RULE_GROUP.into(), ..Default::default() }];
        assign_ids(&mut after);
        assert!(diff(&[], &after).is_empty());
    }
}
