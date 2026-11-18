# Routing, kill-switch and DNS-leak semantics

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz

## Question

What does v1 promise about traffic that should not leave outside a Tunnel?

- **Kill-switch.** When a full Tunnel (0.0.0.0/0) drops or reconnects, does the Daemon block non-Tunnel traffic? Is it off, opt-in per Profile, or on by default? If it exists, how is it built (PF anchor on macOS, nftables table on Linux) and how is it undone by the state journal ("Daemon architecture and privilege model")?
- **DNS leaks.** For a full Tunnel, are the Tunnel's resolvers exclusive, or may the system resolvers still answer? For split Tunnels, which domains go where when the Gateway pushes no split-DNS domains?
- **Gateways that route nothing.** KWI pushes no split networks yet routes no internet traffic, so a 0.0.0.0/0 Tunnel leaves the machine offline except for KWI ("Probe KWI with Homebrew strongSwan"). Does the Profile override the pushed routes (user-given split networks), does the Daemon detect it, or neither?
- **Pre-login and always-on.** Both are ruled out for v1, because they need a Daemon-owned secret store ("Credential storage and secret flows"). Confirm that "always-on" is also out as an auto-reconnect-at-boot mode, or name what remains of it.

Already fixed, not reopened here ("Daemon ↔ Client API"): a full tunnel may run alongside split Tunnels, split routes win by longest prefix and match-domain, and the Daemon pins host routes to each Gateway. The answer sets which routing and DNS fields a Profile needs ("Profile format and import").

## Answer

Resolved on 2026-11-18 (HITL grilling with the maintainer). New glossary terms: **Full tunnel**, **Split Tunnel**, **Effective routes**.

1. **Effective routes decide full vs. split.** The Gateway's pushed routes are the default. A Profile's `routes = [CIDR…]` replaces them, and `exclude = [CIDR…]` subtracts from them. A Tunnel is a Full tunnel when the default route is among its effective routes, whatever the exclusions; otherwise it is a Split Tunnel. Admission ("Daemon ↔ Client API", point 13) checks effective routes. The local LAN stays reachable in a full tunnel with no setting, because its on-link route wins by longest prefix.
2. **No kill-switch in v1.** No PF/nftables layer. The default stays fail-open-but-clean ("Daemon architecture and privilege model", point 5). A firewall kill-switch is a post-v1 opt-in (Out of scope).
3. **IPv6 under an IPv4-only full tunnel is blackholed.** The Daemon routes `::/0` into the Tunnel interface, which has no IPv6 address, so IPv6 is dropped instead of leaking. This is a route, journalled and reverted like any other. The Profile flag `ipv6_leak = "allow"` turns it off. Split Tunnels never touch IPv6.
4. **Full-tunnel DNS is exclusive by routing, not by firewall.** The Tunnel's resolvers become primary (macOS `OverridePrimary`; systemd-resolved per-link DNS with `~.` and default-route on). Exact match-domains of split Tunnels still win over `~.`.
5. **Split-Tunnel DNS uses match-domains only.** Domains = pushed split-DNS domains ∪ Profile `dns_domains`. If the set is empty, the Daemon installs no DNS and raises a `dns_unused` warning on the Tunnel, so the Tunnel's resolvers never silently take over system DNS. KWI's Profile must list its internal domain(s).
6. **Auto-connect is a GUI feature.** Profile flag `autoconnect = true`. The per-user GUI connects at login, answering from the keychain silently and prompting only for OTP/SAML. The Daemon and CLI ignore it. Boot-time and pre-login connect stay out (no Daemon secret store, per "Credential storage and secret flows").
7. **Routes must fit the negotiated policy.** For IPsec, after phase 2 the Daemon checks every effective route against the negotiated traffic selectors. If any falls outside, the Tunnel fails with `routes_outside_policy`, naming the routes; nothing is silently trimmed. (For KWI, the selector is `VIP/32 === 0.0.0.0/0`, so any subnet list fits; the IPsec policy matches only VIP-sourced traffic, so routing alone narrows the Tunnel.)
8. **No detection of Gateways that route nothing.** No probing from the Daemon. Profile import and docs can suggest `routes` for FortiGate IPsec Profiles.
9. **Pushed DNS servers are used by default.** The Profile's `dns_servers = […]` replaces them, in the same way as `routes`.
10. **Routes and DNS stay up while `reconnecting`.** Traffic stalls instead of leaking during the backoff window. On a network change, the pinned Gateway host route moves to the new physical gateway. On `failed`, everything is reverted; `disconnect`/Ctrl-C reverts at once.

**Profile fields this adds** (for "Profile format and import"): `routes`, `exclude`, `dns_servers`, `dns_domains`, `ipv6_leak`, `autoconnect`.
**API additions** (for "Daemon ↔ Client API"): the `dns_unused` warning and the `routes_outside_policy` failure reason.
