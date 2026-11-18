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

## Working notes (grilling in progress, 2026-11-18)

Round 1, accepted as recommended:
1. One system-wide, Daemon-owned store (root-owned dir, one file per Profile); Clients change it only via the API; `tunnelkeeper profile edit` works visudo-style; root may hand-edit.
2. TOML, file name = Profile name slug, `version = 1`, common top-level keys + one per-Protocol table.
3. No raw Engine passthrough, no file references (CA inline PEM), unknown keys are errors.
4. OpenVPN keeps an allowlisted `.ovpn` body; import refuses non-allowlisted directives; tls-auth/tls-crypt keys stay in the Profile.
5. Clients parse foreign formats unprivileged; the Daemon validates every write; one shared crate.
6. Imports: `.ovpn` (community + Access Server), FortiClient `vpn.plist`, FortiClient XML; GlobalProtect via `profile add`; no `.conf`.
