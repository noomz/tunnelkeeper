# Profiles live in one Daemon-owned store, with no Engine passthrough

Status: accepted · 2026-11-18

Profiles are TOML files in one root-owned, system-wide directory. Only the Daemon writes them, after it validates the content. Clients change them through the API (`profile_put`, `tunnelkeeper profile edit` in the style of `visudo`), and root may edit them directly. A Profile holds nothing per-user (no secrets, no username) and nothing that reaches an Engine unchecked: v1 has no raw-option passthrough, the Profile names no file paths, unknown keys are errors, and an OpenVPN config is filtered against a directive allowlist. Foreign formats are parsed by unprivileged Clients, never by the Daemon.

## Considered options

- **Per-user Profiles in `~/.config`**, read by the Daemon or sent with `connect`. This is the usual layout for a user-facing tool. It conflicts with group-wide control, where any group member sees every Tunnel but couldn't see a Profile that another user owns. It also means a root process reads user-writable files, and on macOS a root Daemon reading home directories runs into TCC.
- **A passthrough field for Engine options** (as in NetworkManager plugins and raw `.ovpn` files). It covers every Gateway quirk at no cost, but the Engines run as root, so `up`, `plugin`, `--script` or `updown` would let any group member run code as root.
- **The Daemon parses imports.** Simpler wiring, but it puts untrusted plist, XML and `.ovpn` parsing in the root process.

## Consequences

- Every new Engine option needs a typed Profile field or an allowlist entry, so a Gateway quirk can need a release.
- Two users of one Gateway share one Profile; their usernames and secrets stay in their own keychains.
- Renaming a Profile orphans keychain items named after it, so there is no rename command.
