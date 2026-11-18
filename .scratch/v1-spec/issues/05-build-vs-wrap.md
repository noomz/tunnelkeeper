# Build vs. wrap per protocol

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Blocked by: 01, 02

## Question

For each Protocol, does tunnelkeeper wrap an existing Engine (spawn or link) or implement it itself — and specifically, who speaks IKEv1 on macOS?

## Answer

Decided in a grilling session on 2026-11-14. Rationale: [ADR 0001](../../../docs/adr/0001-wrap-spawned-bundled-engines.md).

1. **Wrap everything in v1.** tunnelkeeper writes no protocol code. Its own code is the Daemon, the Clients, Profiles, secrets, prompts and SAML hosting, routes/DNS, and status.
2. **Spawn, don't link.** Each Engine is a supervised child process of the Daemon, driven through its control channel:
   - openvpn2: management socket;
   - strongSwan charon: VICI;
   - openconnect: CLI with auth split from connect (`--authenticate` → cookie → `--cookie-on-stdin`), plus our own `--script` hook for routes and DNS.
   This keeps GPL/LGPL code at arm's length and stops an Engine crash from taking down the Daemon. It fits the root-daemon + utun path and rules out NetworkExtension for v1.
3. **Engines:**
   - OpenVPN → openvpn2;
   - GlobalProtect → openconnect `gp`, with SAML handled by our GUI or a browser and the cookie handed to openconnect;
   - Forti SSL-VPN → openconnect `fortinet`;
   - FortiGate IPsec IKEv1 + IKEv2 → strongSwan charon.
   No openfortivpn and no openvpn3.
4. **One install, Engines included.** _(Amended by "Engine build pipeline": no `kernel-libipsec`, no DNS/route plugins, no system-binary override.)_ The user installs only tunnelkeeper. Pinned Engine builds ship inside the package. strongSwan is built with `--enable-ikev1` plus openssl (modp8192), xauth-generic and unity, and on macOS kernel-libipsec + kernel-pfkey/pfroute. For openvpn2 and openconnect only, a system binary may be used as an override.
5. **IKEv1 countdown.** When upstream removes IKEv1, the IKEv1 Engine freezes on the last IKEv1-capable strongSwan release and gets only security backports. IKEv2 keeps tracking upstream, which may mean two charon builds. Our own Rust IKEv1 Engine is out of scope for v1.
6. **Conditional on the probe.** If "Probe KWI with Homebrew strongSwan" shows a Fortinet-specific XAuth round that charon can't complete, this decision reopens for FortiGate IPsec only.
