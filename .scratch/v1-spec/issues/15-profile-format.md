# Profile format and import

Labels: wayfinder:grilling
Type: grilling
Status: open
Assignee: noomz
Blocked by: 14

## Question

What is a Profile on disk, where does it live, and which foreign formats does v1 import?

- **Native format and location.** File format (TOML?), per-user vs. system-wide Profiles, who may read them (the Daemon is root; Clients run as the user), and how the Daemon learns of changes.
- **Imports.** `.ovpn` (an inline key moves into the user's keychain on import, never into the Profile); FortiClient XML/`.conf` exports and FortiClient's `vpn.plist` (settings only, never its `AuthInfo` secrets, per "Credential storage and secret flows"); GlobalProtect portal URLs (is the Profile just the portal URL, with gateways discovered at connect?).
- **Per-Protocol fields.** A FortiGate IPsec Profile must carry the Gateway's exact phase 2 proposals: KWI refused a mixed one ("Probe KWI with Homebrew strongSwan"). Routing/DNS fields come from "Routing, kill-switch and DNS-leak semantics".
- **API.** The Profile discovery messages that "Daemon ↔ Client API" reserved: list, validate, profiles-changed. Who validates (Daemon or Client), and what an import command looks like on the CLI.

No GUI Profile editor in v1 (out of scope): Profiles are edited as files or through the CLI.
