//! Host names, IP addresses and server addresses as Profiles write them.

use std::net::{IpAddr, Ipv6Addr};

/// An IP address or a DNS name.
pub(crate) fn check_host(s: &str) -> Result<(), String> {
    if s.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    check_dns_name(s).map_err(|why| format!("`{s}` is not an IP address or host name: {why}"))
}

/// A DNS name (not an IP address), such as a split-DNS domain.
pub(crate) fn check_domain(s: &str) -> Result<(), String> {
    if s.parse::<IpAddr>().is_ok() {
        return Err(format!("`{s}` is an IP address, not a domain"));
    }
    check_dns_name(s).map_err(|why| format!("`{s}` is not a domain: {why}"))
}

fn check_dns_name(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 253 {
        return Err("must be 1 to 253 characters");
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("each dot-separated label must be 1 to 63 characters");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("only letters, digits, - and . are allowed");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("a label must not start or end with -");
        }
    }
    Ok(())
}

/// A server for openconnect: `host`, `host:port`, `[v6]:port` or an
/// `https://` URL. Returns the host.
pub(crate) fn server_host(s: &str) -> Result<&str, String> {
    let (rest, url) = match s.strip_prefix("https://") {
        Some(rest) => (rest, true),
        None if s.contains("://") => return Err(format!("`{s}`: only https:// URLs")),
        None => (s, false),
    };
    let end = if url {
        rest.find(['/', '?', '#']).unwrap_or(rest.len())
    } else if rest.contains(['/', '?', '#']) {
        return Err(format!(
            "`{s}`: expected host, host:port or an https:// URL"
        ));
    } else {
        rest.len()
    };
    let (authority, tail) = rest.split_at(end);
    if tail.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("`{s}`: URL holds whitespace"));
    }
    if authority.contains('@') {
        return Err(format!("`{s}`: no user name in a server address"));
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (v6, after) = inner
            .split_once(']')
            .ok_or_else(|| format!("`{s}`: unclosed [ in IPv6 address"))?;
        if v6.parse::<Ipv6Addr>().is_err() {
            return Err(format!("`{s}`: `{v6}` is not an IPv6 address"));
        }
        match after {
            "" => (v6, None),
            _ => match after.strip_prefix(':') {
                Some(port) => (v6, Some(port)),
                None => return Err(format!("`{s}`: expected :port after ]")),
            },
        }
    } else if authority.parse::<Ipv6Addr>().is_ok() {
        (authority, None)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if let Some(port) = port
        && !matches!(port.parse::<u16>(), Ok(p) if p > 0)
    {
        return Err(format!("`{s}`: port must be 1 to 65535"));
    }
    check_host(host)?;
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_forms() {
        for (s, host) in [
            ("vpn.example.com", "vpn.example.com"),
            ("vpn.example.com:10443", "vpn.example.com"),
            ("https://vpn.example.com/global-protect", "vpn.example.com"),
            ("https://[2001:db8::1]:443/x", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
            ("192.0.2.7:443", "192.0.2.7"),
        ] {
            assert_eq!(server_host(s), Ok(host), "{s}");
        }
        for s in [
            "http://vpn.example.com",
            "vpn.example.com/path",
            "https://user@vpn.example.com",
            "vpn.example.com:0",
            "vpn.example.com:99999",
            "bad_host",
            "",
        ] {
            assert!(server_host(s).is_err(), "{s}");
        }
    }

    #[test]
    fn domains() {
        assert!(check_domain("corp.example.com").is_ok());
        assert!(check_domain("intranet").is_ok());
        for s in ["10.0.0.1", "-bad.example", "a..b", "a b", "x.example.com."] {
            assert!(check_domain(s).is_err(), "{s}");
        }
    }
}
