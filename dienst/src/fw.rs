//! Windows-Firewall über die COM-Schnittstelle `INetFwPolicy2`.
//!
//! Jeder Thread, der diese Funktionen nutzt, muss COM initialisiert haben ([`com_init`]).

use std::collections::HashMap;
use std::sync::Mutex;
use torwacht_core::model::*;
use torwacht_core::{LOCKDOWN_NAME, LOCKDOWN_TW_ID, RULE_GROUP};
use windows::core::{Interface, BSTR, PCWSTR};
use windows::Win32::Foundation::{VARIANT_BOOL, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, IDispatch, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_DISPATCH};
use windows::Win32::UI::Shell::SHLoadIndirectString;

pub type Result<T> = std::result::Result<T, String>;

fn e(err: windows::core::Error) -> String {
    format!("{} (0x{:08X})", err.message(), err.code().0)
}

/// COM für diesen Thread einschalten (mehrfach aufrufen ist unschädlich).
pub fn com_init() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
}

const PROFILES: [NET_FW_PROFILE_TYPE2; 3] = [NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC];

pub struct Firewall {
    policy: INetFwPolicy2,
}

fn vb(b: bool) -> VARIANT_BOOL {
    if b {
        VARIANT_TRUE
    } else {
        VARIANT_FALSE
    }
}

fn s(b: windows::core::Result<BSTR>) -> String {
    b.map(|x| x.to_string()).unwrap_or_default()
}

fn opt(b: windows::core::Result<BSTR>) -> Option<String> {
    Some(s(b)).filter(|x| !x.trim().is_empty())
}

/// `@FirewallAPI.dll,-25000` → lesbarer Text (zwischengespeichert).
pub fn resolve_indirect(text: &str) -> String {
    static CACHE: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);
    if !text.starts_with('@') {
        return text.to_string();
    }
    let mut guard = CACHE.lock().unwrap();
    let cache = guard.get_or_insert_with(HashMap::new);
    if let Some(v) = cache.get(text) {
        return v.clone();
    }
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 1024];
    let out = unsafe {
        match SHLoadIndirectString(PCWSTR(wide.as_ptr()), &mut buf, None) {
            Ok(()) => {
                let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                String::from_utf16_lossy(&buf[..n])
            }
            Err(_) => text.to_string(),
        }
    };
    cache.insert(text.to_string(), out.clone());
    out
}

impl Firewall {
    pub fn open() -> Result<Firewall> {
        com_init();
        let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(e)?;
        Ok(Firewall { policy })
    }

    /// Ist die Firewall in allen aktiven Profilen eingeschaltet?
    pub fn enabled(&self) -> bool {
        unsafe {
            let current = self.policy.CurrentProfileTypes().unwrap_or(NET_FW_PROFILE2_ALL.0);
            PROFILES
                .iter()
                .filter(|p| current & p.0 != 0)
                .all(|p| self.policy.get_FirewallEnabled(*p).map(|v| v.as_bool()).unwrap_or(false))
        }
    }

    pub fn default_outbound_blocked(&self) -> bool {
        unsafe {
            PROFILES
                .iter()
                .all(|p| self.policy.get_DefaultOutboundAction(*p).map(|a| a == NET_FW_ACTION_BLOCK).unwrap_or(false))
        }
    }

    pub fn set_default_outbound(&self, block: bool) -> Result<()> {
        let action = if block { NET_FW_ACTION_BLOCK } else { NET_FW_ACTION_ALLOW };
        for p in PROFILES {
            unsafe {
                self.policy.put_DefaultOutboundAction(p, action).map_err(e)?;
                // Eingehend bleibt immer „blockieren“ (Windows-Standard).
                self.policy.put_DefaultInboundAction(p, NET_FW_ACTION_BLOCK).map_err(e)?;
            }
        }
        Ok(())
    }

    pub fn set_block_all_inbound(&self, block: bool) -> Result<()> {
        for p in PROFILES {
            unsafe { self.policy.put_BlockAllInboundTraffic(p, vb(block)).map_err(e)? };
        }
        Ok(())
    }

    fn rules_obj(&self) -> Result<INetFwRules> {
        unsafe { self.policy.Rules().map_err(e) }
    }

    /// Alle Regeln als COM-Objekte (in der Reihenfolge der Firewall).
    fn raw_rules(&self) -> Result<Vec<INetFwRule>> {
        let rules = self.rules_obj()?;
        let mut out = Vec::new();
        unsafe {
            let en: IEnumVARIANT = rules._NewEnum().map_err(e)?.cast().map_err(e)?;
            loop {
                let mut buf = [VARIANT::default(), VARIANT::default(), VARIANT::default(), VARIANT::default(),
                    VARIANT::default(), VARIANT::default(), VARIANT::default(), VARIANT::default()];
                let mut fetched = 0u32;
                let hr = en.Next(&mut buf, &mut fetched);
                for v in buf.iter_mut().take(fetched as usize) {
                    let inner = &v.Anonymous.Anonymous;
                    if inner.vt == VT_DISPATCH {
                        if let Some(d) = (*inner.Anonymous.pdispVal).as_ref() {
                            let d: &IDispatch = d;
                            if let Ok(r) = d.cast::<INetFwRule>() {
                                out.push(r);
                            }
                        }
                    }
                    let _ = VariantClear(v);
                }
                if hr.is_err() || fetched == 0 || hr.0 == 1 {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn convert(r: &INetFwRule) -> Rule {
        unsafe {
            let name = s(r.Name());
            let group = s(r.Grouping());
            let description = s(r.Description());
            let tw_id = if group == RULE_GROUP { parse_tw_token(&description) } else { None };
            let owner = if group == RULE_GROUP {
                Owner::Torwacht
            } else if name.starts_with('@') || group.starts_with('@') {
                Owner::System
            } else {
                Owner::Other
            };
            let package = r.cast::<INetFwRule3>().ok().and_then(|r3| opt(r3.LocalAppPackageId()));
            Rule {
                id: String::new(),
                display: resolve_indirect(&name),
                name,
                tw_id,
                description: resolve_indirect(&description),
                group_display: resolve_indirect(&group),
                group,
                app: opt(r.ApplicationName()),
                service: opt(r.ServiceName()),
                package,
                direction: if r.Direction().map(|d| d == NET_FW_RULE_DIR_IN).unwrap_or(false) { Direction::In } else { Direction::Out },
                action: if r.Action().map(|a| a == NET_FW_ACTION_BLOCK).unwrap_or(false) { Action::Block } else { Action::Allow },
                enabled: r.Enabled().map(|v| v.as_bool()).unwrap_or(false),
                protocol: Protocol::from_number(r.Protocol().unwrap_or(256)),
                local_ports: s(r.LocalPorts()),
                remote_ports: s(r.RemotePorts()),
                remote_addresses: s(r.RemoteAddresses()),
                profiles: r.Profiles().unwrap_or(PROFILE_ALL as i32) as u32,
                owner,
                expires: None,
                created: None,
            }
        }
    }

    /// Alle Regeln mit vergebenen Kennungen.
    pub fn list(&self) -> Result<Vec<Rule>> {
        let raw = self.raw_rules()?;
        let mut rules: Vec<Rule> = raw.iter().map(Self::convert).collect();
        assign_ids(&mut rules);
        Ok(rules)
    }

    /// COM-Objekt zu einer Kennung.
    fn find(&self, id: &str) -> Result<(INetFwRule, Rule)> {
        let raw = self.raw_rules()?;
        let mut rules: Vec<Rule> = raw.iter().map(Self::convert).collect();
        assign_ids(&mut rules);
        rules
            .into_iter()
            .zip(raw)
            .find(|(r, _)| r.id == id)
            .map(|(r, o)| (o, r))
            .ok_or_else(|| torwacht_core::l10n::t("Regel nicht gefunden – wurde sie inzwischen geändert?", "Rule not found – has it been changed in the meantime?").to_string())
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<Rule> {
        let (o, mut r) = self.find(id)?;
        unsafe { o.SetEnabled(vb(enabled)).map_err(e)? };
        r.enabled = enabled;
        Ok(r)
    }

    /// Regel löschen. Weil `Remove` nur Namen kennt und Namen doppelt vorkommen, wird die Regel vorher auf einen
    /// eindeutigen Namen umbenannt.
    pub fn remove(&self, id: &str) -> Result<Rule> {
        let (o, r) = self.find(id)?;
        let temp = format!("Torwacht-Löschen-{}-{}", std::process::id(), unique());
        unsafe {
            o.SetName(&BSTR::from(temp.as_str())).map_err(e)?;
            self.rules_obj()?.Remove(&BSTR::from(temp.as_str())).map_err(e)?;
        }
        Ok(r)
    }

    /// Neue Regel anlegen. `tw_id` = Torwacht-Nummer (landet in der Beschreibung).
    pub fn add(&self, n: &NewRule, tw_id: u64) -> Result<()> {
        let desc = format!("{} {}", n.description.trim(), tw_token(tw_id)).trim().to_string();
        self.add_raw(&RawRule {
            name: if n.name.trim().is_empty() { "Torwacht-Regel".into() } else { n.name.trim().to_string() },
            description: desc,
            group: RULE_GROUP.into(),
            app: n.app.clone().filter(|a| !a.trim().is_empty()),
            service: n.service.clone().filter(|a| !a.trim().is_empty()),
            package: None,
            direction: n.direction,
            action: n.action,
            enabled: n.enabled,
            protocol: n.protocol,
            local_ports: n.local_ports.clone(),
            remote_ports: n.remote_ports.clone(),
            remote_addresses: n.remote_addresses.clone(),
            profiles: if n.profiles == 0 { PROFILE_ALL } else { n.profiles },
        })
    }

    /// Regel genau so wiederherstellen, wie sie war (Regel-Wächter „rückgängig“, Import).
    pub fn restore(&self, r: &Rule) -> Result<()> {
        self.add_raw(&RawRule {
            name: r.name.clone(),
            description: r.description.clone(),
            group: r.group.clone(),
            app: r.app.clone(),
            service: r.service.clone(),
            package: r.package.clone(),
            direction: r.direction,
            action: r.action,
            enabled: r.enabled,
            protocol: r.protocol,
            local_ports: r.local_ports.clone(),
            remote_ports: r.remote_ports.clone(),
            remote_addresses: r.remote_addresses.clone(),
            profiles: r.profiles,
        })
    }

    fn add_raw(&self, r: &RawRule) -> Result<()> {
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).map_err(e)?;
            rule.SetName(&BSTR::from(r.name.as_str())).map_err(e)?;
            if !r.description.is_empty() {
                rule.SetDescription(&BSTR::from(r.description.as_str())).map_err(e)?;
            }
            if !r.group.is_empty() {
                rule.SetGrouping(&BSTR::from(r.group.as_str())).map_err(e)?;
            }
            if let Some(a) = &r.app {
                rule.SetApplicationName(&BSTR::from(a.as_str())).map_err(e)?;
            }
            if let Some(svc) = &r.service {
                rule.SetServiceName(&BSTR::from(svc.as_str())).map_err(e)?;
            }
            if let Some(p) = &r.package {
                if let Ok(r3) = rule.cast::<INetFwRule3>() {
                    let _ = r3.SetLocalAppPackageId(&BSTR::from(p.as_str()));
                }
            }
            rule.SetDirection(if r.direction == Direction::In { NET_FW_RULE_DIR_IN } else { NET_FW_RULE_DIR_OUT }).map_err(e)?;
            rule.SetAction(if r.action == Action::Block { NET_FW_ACTION_BLOCK } else { NET_FW_ACTION_ALLOW }).map_err(e)?;
            // Protokoll vor den Ports setzen, sonst lehnt Windows die Ports ab.
            rule.SetProtocol(r.protocol.number()).map_err(e)?;
            if r.protocol.has_ports() {
                let lp = norm_ports(&r.local_ports);
                let rp = norm_ports(&r.remote_ports);
                if !lp.is_empty() {
                    rule.SetLocalPorts(&BSTR::from(lp.as_str())).map_err(|x| torwacht_core::tx!("Lokale Ports: {}", "Local ports: {}", e(x)))?;
                }
                if !rp.is_empty() {
                    rule.SetRemotePorts(&BSTR::from(rp.as_str())).map_err(|x| torwacht_core::tx!("Ziel-Ports: {}", "Remote ports: {}", e(x)))?;
                }
            }
            let ra = r.remote_addresses.trim();
            if !ra.is_empty() && ra != "*" {
                rule.SetRemoteAddresses(&BSTR::from(ra)).map_err(|x| torwacht_core::tx!("Adressen: {}", "Addresses: {}", e(x)))?;
            }
            rule.SetProfiles(r.profiles as i32).map_err(e)?;
            rule.SetEnabled(vb(r.enabled)).map_err(e)?;
            self.rules_obj()?.Add(&rule).map_err(e)?;
        }
        Ok(())
    }

    /// Not-Aus-Regel setzen oder entfernen.
    pub fn set_lockdown_rule(&self, on: bool) -> Result<()> {
        let existing: Vec<String> = self.list()?.into_iter().filter(|r| r.is_lockdown()).map(|r| r.id).collect();
        if on && existing.is_empty() {
            self.add(
                &NewRule {
                    name: LOCKDOWN_NAME.into(),
                    description: torwacht_core::l10n::t("Torwacht: alles Ausgehende sperren (Not-Aus).", "Torwacht: block all outbound traffic (emergency stop).").into(),
                    direction: Direction::Out,
                    action: Action::Block,
                    enabled: true,
                    profiles: PROFILE_ALL,
                    ..Default::default()
                },
                LOCKDOWN_TW_ID,
            )?;
        } else if !on {
            for id in existing {
                self.remove(&id)?;
            }
        }
        Ok(())
    }
}

struct RawRule {
    name: String,
    description: String,
    group: String,
    app: Option<String>,
    service: Option<String>,
    package: Option<String>,
    direction: Direction,
    action: Action,
    enabled: bool,
    protocol: Protocol,
    local_ports: String,
    remote_ports: String,
    remote_addresses: String,
    profiles: u32,
}

fn norm_ports(s: &str) -> String {
    let t = s.trim();
    if t == "*" {
        return String::new();
    }
    t.split(',').map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(",")
}

fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed) ^ (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0))
}
