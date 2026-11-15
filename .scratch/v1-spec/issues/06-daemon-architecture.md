# Daemon architecture and privilege model

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz
Blocked by: 03, 05

## Question

What is the Daemon's process model (single privileged process vs privileged helper + unprivileged core, Engine subprocess supervision), and how is privilege obtained and contained on macOS and Linux?

## Answer

Decided in a grilling session on 2026-11-15. Rationale for 2, 4 and 6: [ADR 0002](../../../docs/adr/0002-single-privileged-daemon.md).

**Privilege**
1. **macOS: root LaunchDaemon + utun.** Routes go through PF_ROUTE, DNS through the scutil dynamic store. NetworkExtension is out of scope for v1 (it needs library or own-code Engines and a paid Apple account).
2. **One privileged Daemon process.** There is no helper + unprivileged core split. The trust boundary is the Daemon ↔ Client API. Untrusted input (gateway HTML, SAML pages) is handled only in unprivileged Clients. The Daemon parses only Profiles, its API messages and Engine control channels.
3. **Linux: root uid, bounded.** A systemd system unit with `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID`, `ProtectSystem=strict`, `ReadWritePaths` limited to the state dir and the resolv.conf fallback, and `NoNewPrivileges`. A dedicated non-root user with ambient caps is possible later hardening, not v1.

**Engine supervision**
4. **Engines live and die with the Daemon.** Every Engine is a Daemon child. There is no reattach after a Daemon restart. On every start, the Daemon reads its state journal (routes, DNS entries, interfaces it applied), reverts leftovers, and starts with zero Tunnels.
   Invariant: after the Daemon starts, nothing it applied in an earlier run remains.
5. **Engine crash policy.** If an Engine exits unexpectedly, its Tunnel goes to failed and the Daemon reverts its routes and DNS at once. Auto-reconnect with backoff only after transport or network failures (unreachable gateway, DPD timeout, network change). Never after an auth failure, and never after an unclassified Engine failure. Without a kill-switch, the default is fail-open-but-clean.
6. **Only the Daemon touches routes and DNS.** Engine hooks only report:
   - openvpn2: `--route-noexec`/`--ifconfig-noexec`, with push data read through the management socket;
   - openconnect: `--script` is our hook, which sends its environment to the Daemon;
   - charon: virtual IP and DNS read over VICI.
   openvpn2 (`--user/--group`) and openconnect (`-U`) drop privileges after setup; charon stays root. To verify while building: on macOS, utun stays usable with the `-noexec` modes.
7. **charon: at most one instance per strongSwan build.** The frozen IKEv1 build, plus the IKEv2 build if they split. Each is started lazily on the first IPsec Tunnel and stopped after the last one. Connections are loaded and unloaded per Tunnel over VICI. A second concurrent build uses alternate `charon.port`/`port_nat_t`; if a gateway rejects that, v1 allows only one build active at a time. A charon crash fails every IPsec Tunnel on that build, and Clients show it as one Engine failure.

**Secrets boundary**
8. The Daemon has no access to user-session secret stores (login keychain, libsecret). Any secret it uses was handed over through the API or lives in a store the Daemon owns. Where secrets are stored is decided in "Credential storage and secret flows".

**Install and lifecycle**
9. **Obtaining privilege.**
   - macOS: the GUI bundle registers the Daemon with `SMAppService.daemon` and the user approves it once. A CLI-only install uses `sudo tunnelkeeper daemon install`, which writes a `/Library/LaunchDaemons` plist. Both paths install the same binary and the same state layout.
   - Linux: the package installs and enables the systemd unit; there is no self-install.
10. **Always on.** launchd `RunAtLoad` + `KeepAlive`; systemd enabled with `Restart=on-failure`. No socket activation and no idle exit, because a Daemon exit kills every Tunnel (point 4).
11. **Tunnels outlive Clients.** Quitting the GUI, ending a CLI command or logging out disconnects nothing. If an Engine needs a prompt mid-life (OTP on rekey, expired SAML cookie, XAuth re-prompt) and no Client answers before a timeout, the Tunnel fails with "auth needed" and is not retried. The Daemon never stores a one-time answer to replay.
12. **Several Tunnels at once, refuse on conflict.**
    - At most one Tunnel per Profile.
    - At most one full-tunnel (default-route) Tunnel; a second one is refused and does not replace the first.
    - A split Tunnel whose routes or DNS match-domains overlap an existing Tunnel is refused.
    Finer split and DNS semantics belong to the kill-switch/split-tunnel fog.

Consequence: upgrading or restarting the Daemon drops every Tunnel.
