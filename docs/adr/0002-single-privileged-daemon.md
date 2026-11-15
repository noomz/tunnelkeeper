# One privileged Daemon that owns Engines, routes and DNS

Status: accepted · 2026-11-15

The Daemon is a single privileged process: a root LaunchDaemon on macOS, and root uid with a bounded capability set under a hardened systemd unit on Linux. It spawns every Engine as its own child. It alone applies routes and DNS, and it records each change in a state journal. Engine hooks only report what the gateway pushed. Engines never outlive the Daemon: on every start it reverts whatever the journal shows and starts with zero Tunnels. Untrusted input such as gateway web pages and SAML is handled only in unprivileged Clients.

## Considered options

- **Privileged helper + unprivileged core.** A smaller root surface on paper. But Engines need privilege themselves (charon needs PF_KEY on macOS, openvpn2 and openconnect open tun), so the core would proxy every spawn through the helper over a second internal IPC protocol. The real trust boundary, unprivileged Clients handling untrusted content, exists either way.
- **Engines survive Daemon restarts and the Daemon reattaches.** Upgrades would not drop Tunnels, but the Daemon would rebuild state from Engine control channels, and a Daemon would stop being the single source of truth. Leftover routes or DNS after a crash would be hard to tell apart from live ones.
- **Engines apply their own routes and DNS** (vpnc-script, openvpn up scripts). Less code for us, but three different code paths per OS, and the crash-cleanup journal could never be complete.

## Consequences

- Restarting or upgrading the Daemon drops every Tunnel.
- The Daemon must be always on (no idle exit), and it must keep its own parsing surface small.
- One cleanup path per OS can guarantee that no route, DNS change or interface from an earlier run remains.
