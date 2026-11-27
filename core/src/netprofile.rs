//! Netzwerk-Profile: Modus je nach verbundenem Netzwerk wählen.

use crate::model::{Mode, NetProfile, Network};

/// Strengster Modus aller passenden Profile – ist man gleichzeitig im Heim-WLAN und in einem öffentlichen Netz,
/// gewinnt das Vorsichtigere. `None`, wenn kein Profil passt.
pub fn pick(profiles: &[NetProfile], networks: &[Network]) -> Option<(Mode, String)> {
    let mut best: Option<(Mode, String)> = None;
    for p in profiles.iter().filter(|p| p.enabled) {
        let hit = networks.iter().find(|n| matches(p, n));
        if let Some(n) = hit {
            let label = if n.name.is_empty() { n.category.clone() } else { n.name.clone() };
            if best.as_ref().is_none_or(|(m, _)| strictness(p.mode) > strictness(*m)) {
                best = Some((p.mode, label));
            }
        }
    }
    best
}

fn matches(p: &NetProfile, n: &Network) -> bool {
    if p.network.trim().is_empty() && p.category.trim().is_empty() {
        return false;
    }
    let name_ok = p.network.trim().is_empty() || p.network.trim().eq_ignore_ascii_case(n.name.trim());
    let cat_ok = p.category.trim().is_empty() || p.category.trim().eq_ignore_ascii_case(n.category.trim());
    name_ok && cat_ok
}

/// Je höher, desto vorsichtiger.
pub fn strictness(m: Mode) -> u8 {
    match m {
        Mode::Off => 0,
        Mode::Learn => 1,
        Mode::AllowMost => 2,
        Mode::Ask => 3,
        Mode::Lockdown => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prof(network: &str, category: &str, mode: Mode) -> NetProfile {
        NetProfile { id: network.into(), network: network.into(), category: category.into(), mode, enabled: true }
    }
    fn net(name: &str, category: &str) -> Network {
        Network { name: name.into(), category: category.into() }
    }

    #[test]
    fn picks_matching_and_strictest() {
        let profiles = vec![prof("Heim-WLAN", "", Mode::AllowMost), prof("", "public", Mode::Ask), prof("Café", "", Mode::Lockdown)];
        assert_eq!(pick(&profiles, &[net("heim-wlan", "private")]), Some((Mode::AllowMost, "heim-wlan".into())));
        assert_eq!(pick(&profiles, &[net("Bahnhof", "public")]), Some((Mode::Ask, "Bahnhof".into())));
        assert_eq!(pick(&profiles, &[net("Heim-WLAN", "private"), net("Bahnhof", "public")]).unwrap().0, Mode::Ask);
        assert_eq!(pick(&profiles, &[net("Café", "public")]).unwrap().0, Mode::Lockdown);
        assert_eq!(pick(&profiles, &[net("Büro", "domain")]), None);
        assert_eq!(pick(&profiles, &[]), None);
    }

    #[test]
    fn empty_and_disabled_profiles_never_match() {
        let mut p = prof("Heim", "", Mode::Off);
        p.enabled = false;
        assert_eq!(pick(&[p, prof("", "", Mode::Lockdown)], &[net("Heim", "private")]), None);
    }
}
