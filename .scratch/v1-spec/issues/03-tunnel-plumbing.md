# Tunnel plumbing per OS

Labels: wayfinder:research
Type: research
Status: resolved

## Question

How does each platform create the tunnel interface, set routes and DNS, and grant privilege? macOS: utun, NetworkExtension system extension vs root LaunchDaemon, signing/notarization/entitlement needs for distribution outside the App Store. Linux: tun vs kernel XFRM, systemd-resolved, NetworkManager coexistence, capabilities vs root.

## Research

Findings: branch `research/tunnel-plumbing` (never merged), file `research/tunnel-plumbing.md`, worktree `../tunnelkeeper-worktrees/research-tunnel-plumbing`.

## Answer

Detail: `research/tunnel-plumbing.md` on branch `research/tunnel-plumbing` (bd86ff9).

**macOS**
- **A. Root LaunchDaemon + utun.** This is how Tunnelblick, openconnect+vpnc-script, open-source tailscaled and wg-quick do it.
  - No Apple account is needed. It works at L3 only.
  - DNS goes through the SystemConfiguration dynamic store via `scutil`: `OverridePrimary` for a full tunnel, `SupplementalMatchDomains` for split. `/etc/resolver/<domain>` files also work.
  - Routes go through PF_ROUTE.
  - Install with `SMAppService.daemon` (macOS 13+). That needs an app bundle and user approval; otherwise a legacy plist.
  - Costs: the tunnel does not appear in the VPN settings pane, and there is no MDM support.
  - Unverified: whether an ad-hoc-signed daemon registers cleanly on Apple Silicon.
- **B. NEPacketTunnelProvider as a system extension.** The OS owns the interface, routes and DNS.
  - Requires a paid Apple Developer Program account (no waiver for individuals), a Developer ID NE `-systemextension` entitlement, notarization and user approval.
  - People who build from source cannot reuse the maintainer's entitlement.
  - Spawned Engines don't fit; it needs library or own-code Engines.
- **C. Built-in `NEVPNProtocolIPSec`.** Already rejected in "IKEv1 Aggressive+XAuth on macOS": no control over aggressive mode, DH18 or Mode Config.

**Linux**
- Interface: `/dev/net/tun` for userspace Engines; XFRM interfaces for kernel IPsec.
- Routes: netlink.
- DNS: systemd-resolved per link (`SetLinkDNS` over D-Bus, `revert`), falling back to resolvconf, then `resolv.conf`. Debian 13 does not install resolved by default; Omarchy uses NetworkManager.
- NetworkManager: mark our devices unmanaged and never write `resolv.conf`. No NM plugin in v1: NM-vpnc and NM-fortisslvpn are end-of-life, and NM-openconnect is maintained outside the NM team.
- Privilege: `CAP_NET_ADMIN`, plus `CAP_NET_BIND_SERVICE` for UDP 500, under a hardened systemd unit.

**Researcher's leaning, not decided:** macOS A for v1 with B as a later paid-account upgrade; on Linux a standalone systemd daemon. The decision belongs to "Daemon architecture and privilege model".
