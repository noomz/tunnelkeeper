//! Admission (§C.arch concurrency, §C.route, V18).
//!
//! Effective routes = pushed routes, replaced by Profile `routes` if set,
//! minus `exclude` by CIDR subtraction. A default route among them makes a
//! Full tunnel; Full/Split is decided before subtraction, so Full stays Full.
//!
//! Rules: ≤1 Full tunnel; a Tunnel whose routes or match-domains overlap
//! another live Tunnel's is refused. Overlap is CIDR range or domain-suffix
//! overlap, never string equality. Default routes, and what is left of them
//! after `exclude`, never count, so Split Tunnels run alongside a Full one.
//! Every check is symmetric, so the outcome never depends on connect order.

use ipnet::IpNet;

/// Why admission refused a Tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    FullTunnelActive,
    RouteOverlap,
}

/// What a Tunnel routes and resolves, as admission sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    pub full: bool,
    /// Every effective route, as applied.
    pub routes: Vec<IpNet>,
    /// Effective routes minus default routes and their remainders: the part
    /// the overlap check compares.
    pub specific: Vec<IpNet>,
    /// Match-domains, normalized. Empty for a Full tunnel (its DNS is primary).
    pub domains: Vec<String>,
}

impl Shape {
    /// `routes` = Profile `routes` if set, else pushed routes; `domains` =
    /// pushed split-DNS domains ∪ Profile `dns_domains`.
    pub fn new(routes: &[IpNet], exclude: &[IpNet], domains: &[String]) -> Self {
        let full = routes.iter().any(is_default);
        let specific: Vec<IpNet> = routes.iter().filter(|n| !is_default(n)).copied().collect();
        let mut domains: Vec<String> = if full {
            Vec::new()
        } else {
            domains
                .iter()
                .map(|d| normalize_domain(d))
                .filter(|d| !d.is_empty())
                .collect()
        };
        domains.sort();
        domains.dedup();
        Self {
            full,
            routes: subtract(routes, exclude),
            specific: subtract(&specific, exclude),
            domains,
        }
    }
}

/// Admit `candidate` next to `others` (every other live Tunnel with a known shape).
pub fn admit<'a>(
    candidate: &Shape,
    others: impl IntoIterator<Item = &'a Shape>,
) -> Result<(), Refusal> {
    for other in others {
        if candidate.full && other.full {
            return Err(Refusal::FullTunnelActive);
        }
        let routes = candidate
            .specific
            .iter()
            .any(|a| other.specific.iter().any(|b| nets_overlap(a, b)));
        let domains = candidate
            .domains
            .iter()
            .any(|a| other.domains.iter().any(|b| domains_overlap(a, b)));
        if routes || domains {
            return Err(Refusal::RouteOverlap);
        }
    }
    Ok(())
}

pub fn is_default(net: &IpNet) -> bool {
    net.prefix_len() == 0
}

/// Two prefixes share an address. Different families never overlap.
pub fn nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

/// Lower case, no surrounding space, no trailing dot.
pub fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Equal, or one is a subdomain of the other. Takes normalized names.
pub fn domains_overlap(a: &str, b: &str) -> bool {
    a == b || is_subdomain(a, b) || is_subdomain(b, a)
}

fn is_subdomain(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.ends_with(parent)
        && child.as_bytes()[child.len() - parent.len() - 1] == b'.'
}

/// `nets` minus every prefix in `exclude`, as the fewest covering prefixes.
pub fn subtract(nets: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    let mut left: Vec<IpNet> = nets.iter().map(IpNet::trunc).collect();
    for ex in exclude.iter().map(IpNet::trunc) {
        let mut next = Vec::with_capacity(left.len());
        for net in left {
            minus(net, &ex, &mut next);
        }
        left = next;
    }
    IpNet::aggregate(&left)
}

fn minus(net: IpNet, ex: &IpNet, out: &mut Vec<IpNet>) {
    if !nets_overlap(&net, ex) {
        out.push(net);
    } else if !ex.contains(&net) {
        // `net` strictly contains `ex`, so it has a longer prefix to split into.
        let halves = net
            .subnets(net.prefix_len() + 1)
            .expect("prefix shorter than ex's");
        for half in halves {
            minus(half, ex, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().expect("net")).collect()
    }

    #[test]
    fn subtract_splits_into_covering_prefixes() {
        assert_eq!(
            subtract(&nets(&["10.0.0.0/8"]), &nets(&["10.0.0.0/9"])),
            nets(&["10.128.0.0/9"])
        );
        assert_eq!(
            subtract(&nets(&["10.0.0.0/30"]), &nets(&["10.0.0.1/32"])),
            nets(&["10.0.0.0/32", "10.0.0.2/31"])
        );
        assert_eq!(
            subtract(&nets(&["10.1.0.0/16"]), &nets(&["10.0.0.0/8"])),
            nets(&[])
        );
        assert_eq!(
            subtract(
                &nets(&["10.0.0.0/8", "fd00::/8"]),
                &nets(&["192.168.0.0/16"])
            ),
            nets(&["10.0.0.0/8", "fd00::/8"])
        );
    }

    #[test]
    fn full_stays_full_after_exclude() {
        let shape = Shape::new(&nets(&["0.0.0.0/0"]), &nets(&["192.168.0.0/16"]), &[]);
        assert!(shape.full);
        assert!(shape.specific.is_empty());
        assert_eq!(shape.routes.len(), 16);
    }

    #[test]
    fn domain_suffix_not_string_equality() {
        assert!(domains_overlap("corp.example", "eu.corp.example"));
        assert!(domains_overlap("corp.example", "corp.example"));
        assert!(!domains_overlap("example.com", "myexample.com"));
        assert_eq!(normalize_domain(" Corp.Example. "), "corp.example");
    }
}
