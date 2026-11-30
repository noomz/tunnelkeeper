//! DNS through SCDynamicStore (§C.arch T18): one service per Tunnel
//! interface, `IPv4`/`IPv6` + `DNS` keys written and cleared together.

use std::net::IpAddr;

use objc2_core_foundation::{CFArray, CFDictionary, CFNumber, CFRetained, CFString, CFType};
use objc2_system_configuration::SCDynamicStore;

use crate::{DnsConfig, DnsScope, PlatformError};

type Result<T> = std::result::Result<T, PlatformError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Str(String),
    Int(i32),
    Strs(Vec<String>),
}

pub(crate) type Dict = Vec<(&'static str, Value)>;

pub(crate) fn keys(iface: &str) -> [String; 3] {
    let base = format!("State:/Network/Service/tunnelkeeper-{iface}");
    [
        format!("{base}/IPv4"),
        format!("{base}/IPv6"),
        format!("{base}/DNS"),
    ]
}

/// The service for `dns`, whose interface has `addrs`. Full holds
/// `OverridePrimary`; Split carries `SupplementalMatchDomains` only.
pub(crate) fn entities(dns: &DnsConfig, addrs: &[IpAddr]) -> Vec<(String, Dict)> {
    let [k4, k6, kdns] = keys(&dns.iface);
    let full = matches!(dns.scope, DnsScope::Primary);
    // Link-local never listed: an IPv4-only Full tunnel's blackhole link-local
    // (B8) must not make configd see an IPv6 service.
    let fam = |v6: bool| -> Vec<String> {
        addrs
            .iter()
            .filter(|a| a.is_ipv6() == v6)
            .filter(|a| !matches!(a, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            .map(ToString::to_string)
            .collect()
    };
    let ip = |list: Vec<String>| -> Dict {
        let mut d: Dict = vec![("InterfaceName", Value::Str(dns.iface.clone()))];
        if full {
            if let Some(first) = list.first() {
                d.push(("Router", Value::Str(first.clone())));
            }
            d.push(("OverridePrimary", Value::Int(1)));
        }
        d.push(("Addresses", Value::Strs(list)));
        d
    };
    let (v4, v6) = (fam(false), fam(true));
    let mut out = Vec::new();
    if !v4.is_empty() || v6.is_empty() {
        out.push((k4, ip(v4)));
    }
    if !v6.is_empty() {
        out.push((k6, ip(v6)));
    }
    let mut d: Dict = vec![(
        "ServerAddresses",
        Value::Strs(dns.servers.iter().map(ToString::to_string).collect()),
    )];
    if let DnsScope::Match { domains } = &dns.scope {
        d.push(("SupplementalMatchDomains", Value::Strs(domains.clone())));
        d.push(("SupplementalMatchDomainsNoSearch", Value::Int(1)));
    }
    out.push((kdns, d));
    out
}

enum Cf {
    Str(CFRetained<CFString>),
    Num(CFRetained<CFNumber>),
    Arr(CFRetained<CFArray<CFString>>),
    Dict(CFRetained<CFDictionary<CFString, CFType>>),
}

impl Cf {
    fn of(v: &Value) -> Self {
        match v {
            Value::Str(s) => Self::Str(CFString::from_str(s)),
            Value::Int(n) => Self::Num(CFNumber::new_i32(*n)),
            Value::Strs(list) => {
                let items: Vec<CFRetained<CFString>> =
                    list.iter().map(|s| CFString::from_str(s)).collect();
                let refs: Vec<&CFString> = items.iter().map(|s| &**s).collect();
                Self::Arr(CFArray::from_objects(&refs))
            }
        }
    }

    fn as_type(&self) -> &CFType {
        match self {
            Self::Str(v) => v.as_ref(),
            Self::Num(v) => v.as_ref(),
            Self::Arr(v) => v.as_ref(),
            Self::Dict(v) => v.as_ref(),
        }
    }
}

fn dict(entries: &[(&'static str, Value)]) -> CFRetained<CFDictionary<CFString, CFType>> {
    let keys: Vec<CFRetained<CFString>> =
        entries.iter().map(|(k, _)| CFString::from_str(k)).collect();
    let values: Vec<Cf> = entries.iter().map(|(_, v)| Cf::of(v)).collect();
    let key_refs: Vec<&CFString> = keys.iter().map(|k| &**k).collect();
    let value_refs: Vec<&CFType> = values.iter().map(Cf::as_type).collect();
    CFDictionary::from_slices(&key_refs, &value_refs)
}

fn store() -> Result<CFRetained<SCDynamicStore>> {
    // SAFETY: no callout and no context: the session is only used for writes.
    unsafe {
        SCDynamicStore::new(
            None,
            &CFString::from_str("tunnelkeeper"),
            None,
            std::ptr::null_mut(),
        )
    }
    .ok_or_else(|| PlatformError::Os("SCDynamicStoreCreate failed".into()))
}

/// Sets `set` and removes `remove` in one configd transaction.
fn apply(set: &[(String, Dict)], remove: &[String]) -> Result<bool> {
    let store = store()?;
    let set_keys: Vec<CFRetained<CFString>> =
        set.iter().map(|(k, _)| CFString::from_str(k)).collect();
    let set_values: Vec<Cf> = set.iter().map(|(_, d)| Cf::Dict(dict(d))).collect();
    let key_refs: Vec<&CFString> = set_keys.iter().map(|k| &**k).collect();
    let value_refs: Vec<&CFType> = set_values.iter().map(Cf::as_type).collect();
    let to_set = CFDictionary::<CFString, CFType>::from_slices(&key_refs, &value_refs);
    let rm: Vec<CFRetained<CFString>> = remove.iter().map(|k| CFString::from_str(k)).collect();
    let rm_refs: Vec<&CFString> = rm.iter().map(|k| &**k).collect();
    let to_remove = CFArray::from_objects(&rm_refs);
    // SAFETY: keys are CFStrings, values CFDictionaries / CFArrays of CFStrings,
    // as SCDynamicStoreSetMultiple expects.
    Ok(unsafe {
        SCDynamicStore::set_multiple(
            Some(&store),
            (!set.is_empty()).then(|| to_set.as_opaque()),
            (!remove.is_empty()).then(|| to_remove.as_opaque()),
            None,
        )
    })
}

pub(crate) fn set(dns: &DnsConfig, addrs: &[IpAddr]) -> Result<()> {
    let set = entities(dns, addrs);
    let remove: Vec<String> = keys(&dns.iface)
        .into_iter()
        .filter(|k| !set.iter().any(|(s, _)| s == k))
        .collect();
    if apply(&set, &remove)? {
        Ok(())
    } else {
        Err(PlatformError::Os(format!(
            "SCDynamicStoreSetMultiple: DNS for {}",
            dns.iface
        )))
    }
}

pub(crate) fn clear(iface: &str) -> Result<()> {
    let keys = keys(iface);
    if apply(&[], &keys)? || !present(&keys)? {
        return Ok(());
    }
    Err(PlatformError::Os(format!(
        "SCDynamicStoreSetMultiple: clear DNS for {iface}"
    )))
}

fn present(keys: &[String]) -> Result<bool> {
    let store = store()?;
    Ok(keys
        .iter()
        .any(|k| SCDynamicStore::value(Some(&store), &CFString::from_str(k)).is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(scope: DnsScope) -> DnsConfig {
        DnsConfig {
            iface: "utun9".into(),
            servers: vec!["10.9.0.53".parse().unwrap()],
            scope,
        }
    }

    fn get<'a>(e: &'a [(String, Dict)], suffix: &str) -> Option<&'a Dict> {
        e.iter().find(|(k, _)| k.ends_with(suffix)).map(|(_, d)| d)
    }

    fn val<'a>(d: &'a Dict, key: &str) -> Option<&'a Value> {
        d.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    #[test]
    fn full_overrides_primary() {
        let addrs = ["10.9.0.2".parse().unwrap()];
        let e = entities(&cfg(DnsScope::Primary), &addrs);
        let ipv4 = get(&e, "tunnelkeeper-utun9/IPv4").expect("IPv4");
        assert_eq!(val(ipv4, "OverridePrimary"), Some(&Value::Int(1)));
        assert_eq!(val(ipv4, "Router"), Some(&Value::Str("10.9.0.2".into())));
        assert_eq!(
            val(ipv4, "InterfaceName"),
            Some(&Value::Str("utun9".into()))
        );
        assert!(get(&e, "/IPv6").is_none());
        let dns = get(&e, "/DNS").expect("DNS");
        assert_eq!(
            val(dns, "ServerAddresses"),
            Some(&Value::Strs(vec!["10.9.0.53".into()]))
        );
        assert_eq!(val(dns, "SupplementalMatchDomains"), None);
    }

    #[test]
    fn split_only_matches_domains() {
        let addrs = ["10.9.0.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        let e = entities(
            &cfg(DnsScope::Match {
                domains: vec!["corp.example".into()],
            }),
            &addrs,
        );
        for fam in ["/IPv4", "/IPv6"] {
            let d = get(&e, fam).expect(fam);
            assert_eq!(val(d, "OverridePrimary"), None, "{fam}");
            assert_eq!(val(d, "Router"), None, "{fam}");
        }
        let dns = get(&e, "/DNS").expect("DNS");
        assert_eq!(
            val(dns, "SupplementalMatchDomains"),
            Some(&Value::Strs(vec!["corp.example".into()]))
        );
        assert_eq!(
            val(dns, "SupplementalMatchDomainsNoSearch"),
            Some(&Value::Int(1))
        );
    }

    #[test]
    fn link_local_never_listed() {
        let addrs = ["10.9.0.2".parse().unwrap(), "fe80::1".parse().unwrap()];
        let e = entities(&cfg(DnsScope::Primary), &addrs);
        assert!(
            get(&e, "/IPv6").is_none(),
            "only link-local IPv6: no IPv6 entity"
        );
    }

    #[test]
    fn keys_are_ours() {
        for k in keys("utun3") {
            assert!(
                k.starts_with("State:/Network/Service/tunnelkeeper-utun3/"),
                "{k}"
            );
        }
    }

    #[test]
    fn cf_dict_builds() {
        let e = entities(&cfg(DnsScope::Primary), &["10.9.0.2".parse().unwrap()]);
        for (_, d) in &e {
            assert_eq!(dict(d).len(), d.len());
        }
    }
}
