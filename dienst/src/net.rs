//! Verbundene Netzwerke (Netzwerklisten-Manager) und Rückwärtsauflösung von Adressen.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use torwacht_core::dns::NameCache;
use torwacht_core::model::Network;
use windows::Win32::Networking::NetworkListManager::*;
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};

/// Mit dem Rechner verbundene Netzwerke.
pub fn networks() -> Vec<Network> {
    crate::fw::com_init();
    let mut out = Vec::new();
    unsafe {
        let Ok(nlm) = CoCreateInstance::<_, INetworkListManager>(&NetworkListManager, None, CLSCTX_ALL) else {
            return out;
        };
        let Ok(en) = nlm.GetNetworks(NLM_ENUM_NETWORK_CONNECTED) else { return out };
        loop {
            let mut items: [Option<INetwork>; 1] = [None];
            let mut fetched = 0u32;
            if en.Next(&mut items, Some(&mut fetched)).is_err() || fetched == 0 {
                break;
            }
            if let Some(n) = items[0].take() {
                let name = n.GetName().map(|b| b.to_string()).unwrap_or_default();
                let category = match n.GetCategory() {
                    Ok(c) if c == NLM_NETWORK_CATEGORY_PRIVATE => "private",
                    Ok(c) if c == NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED => "domain",
                    _ => "public",
                };
                out.push(Network { name, category: category.into() });
            }
        }
    }
    out
}

/// Von Programmen selbst angefragte Namen (ETW, siehe `torwacht_core::dns`).
static NAMES: std::sync::LazyLock<Mutex<NameCache>> = std::sync::LazyLock::new(|| Mutex::new(NameCache::default()));

pub fn record_name(app: &str, name: &str, ips: &[IpAddr]) {
    NAMES.lock().unwrap().record(app, name, ips, crate::win::now_ms().max(0) as u64);
}

/// Name, den das Programm (oder zuletzt irgendein Programm) für diese Adresse angefragt hat. Rein passiv.
pub fn seen_name(app: &str, addr: &str) -> Option<String> {
    let ip: IpAddr = match addr.parse().ok()? {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    NAMES.lock().unwrap().get(app, ip).map(String::from)
}

/// Name zur Gegenstelle: zuerst der angefragte Name, sonst Rückwärtsauflösung (DNS-PTR).
pub fn host(app: &str, addr: &str) -> Option<String> {
    seen_name(app, addr).or_else(|| RESOLVER.lookup(addr))
}

/// Hintergrund-Auflöser mit Zwischenspeicher. Anfragen landen in einer Warteschlange,
/// Ergebnisse stehen beim nächsten Abruf bereit.
pub struct Resolver {
    state: Mutex<ResolverState>,
    wake: Condvar,
}

#[derive(Default)]
struct ResolverState {
    cache: HashMap<String, Option<String>>,
    queue: VecDeque<String>,
    queued: HashSet<String>,
}

pub static RESOLVER: std::sync::LazyLock<Resolver> =
    std::sync::LazyLock::new(|| Resolver { state: Mutex::new(ResolverState::default()), wake: Condvar::new() });

impl Resolver {
    /// Bekannter Name oder `None`; unbekannte Adressen werden zum Auflösen vorgemerkt.
    pub fn lookup(&self, addr: &str) -> Option<String> {
        if addr.is_empty() || crate::conns::is_local(addr) {
            return None;
        }
        let mut s = self.state.lock().unwrap();
        if let Some(v) = s.cache.get(addr) {
            return v.clone();
        }
        if s.queued.insert(addr.to_string()) && s.queue.len() < 500 {
            s.queue.push_back(addr.to_string());
            self.wake.notify_one();
        }
        None
    }

    pub fn start(&'static self) {
        unsafe {
            let mut data = WSADATA::default();
            let _ = WSAStartup(0x0202, &mut data);
        }
        for i in 0..2 {
            let _ = std::thread::Builder::new().name(format!("dns{i}")).spawn(move || loop {
                let addr = {
                    let mut s = self.state.lock().unwrap();
                    while s.queue.is_empty() {
                        s = self.wake.wait(s).unwrap();
                    }
                    s.queue.pop_front().unwrap()
                };
                let name = reverse(&addr);
                let mut s = self.state.lock().unwrap();
                s.queued.remove(&addr);
                if s.cache.len() > 20_000 {
                    s.cache.clear();
                }
                s.cache.insert(addr, name);
            });
        }
    }
}

/// Name für die PTR-Abfrage: `4.3.2.1.in-addr.arpa` bzw. Halbbytes rückwärts `….ip6.arpa`.
fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(72);
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xF, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// Rückwärtsauflösung nur über DNS. Bewusst nicht `GetNameInfoW`: Findet DNS keinen Namen, fragt Windows dort
/// ersatzweise per NetBIOS direkt bei der Zieladresse nach (UDP 137, verschickt vom Prozess „System“) – Torwacht
/// würde so selbst Pakete an fremde Server schicken, auch an solche von der Blockliste.
fn reverse(addr: &str) -> Option<String> {
    use windows::Win32::NetworkManagement::Dns::*;
    let ip: IpAddr = addr.parse().ok()?;
    let name = windows::core::HSTRING::from(ptr_name(ip));
    let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
    unsafe {
        let r = DnsQuery_W(&name, DNS_TYPE_PTR, DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST, None, &mut results, None);
        if r.0 != 0 || results.is_null() {
            return None;
        }
        let mut host = None;
        let mut rec = results as *mut DNS_RECORDW;
        while let Some(rr) = rec.as_ref() {
            if rr.wType == DNS_TYPE_PTR.0 && !rr.Data.PTR.pNameHost.is_null() {
                host = rr.Data.PTR.pNameHost.to_string().ok();
                break;
            }
            rec = rr.pNext;
        }
        DnsFree(Some(results as *const _), DnsFreeRecordList);
        host.map(|h| h.trim_end_matches('.').to_string()).filter(|s| !s.is_empty() && s != addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_names() {
        assert_eq!(ptr_name("1.2.3.4".parse().unwrap()), "4.3.2.1.in-addr.arpa");
        assert_eq!(
            ptr_name("2001:db8::567:89ab".parse().unwrap()),
            "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn resolves_via_dns_only() {
        // Öffentlicher DNS-Server mit bekanntem Namen; ohne Netz ist `None` in Ordnung.
        if let Some(h) = reverse("8.8.8.8") {
            assert_eq!(h, "dns.google");
        }
    }
}
