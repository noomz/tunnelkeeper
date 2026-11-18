# Profile format and import

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz
Blocked by: 14

## Question

What is a Profile on disk, where does it live, and which foreign formats does v1 import?

- **Native format and location.** File format (TOML?), per-user vs. system-wide Profiles, who may read them (the Daemon is root; Clients run as the user), and how the Daemon learns of changes.
- **Imports.** `.ovpn` (an inline key moves into the user's keychain on import, never into the Profile); FortiClient XML/`.conf` exports and FortiClient's `vpn.plist` (settings only, never its `AuthInfo` secrets, per "Credential storage and secret flows"); GlobalProtect portal URLs (is the Profile just the portal URL, with gateways discovered at connect?).
- **Per-Protocol fields.** A FortiGate IPsec Profile must carry the Gateway's exact phase 2 proposals: KWI refused a mixed one ("Probe KWI with Homebrew strongSwan"). Routing/DNS fields come from "Routing, kill-switch and DNS-leak semantics".
- **API.** The Profile discovery messages that "Daemon ↔ Client API" reserved: list, validate, profiles-changed. Who validates (Daemon or Client), and what an import command looks like on the CLI.

No GUI Profile editor in v1 (out of scope): Profiles are edited as files or through the CLI.

## Answer

Resolved on 2026-11-18 (HITL grilling with the maintainer, two rounds; every recommendation accepted). Rationale for 1-3: [ADR 0004](../../../docs/adr/0004-daemon-owned-profile-store.md). Glossary: **Profile** sharpened, **Import** added.

**Store and format**
1. **One system-wide store owned by the Daemon.** A root-owned directory (`/etc/tunnelkeeper/profiles/` on Linux, `/Library/Application Support/tunnelkeeper/profiles/` on macOS), one file per Profile. Clients change it only through the API. `tunnelkeeper profile edit <name>` works like `visudo`: `$EDITOR` on a temp copy, then a validated write. Root may also edit the files directly. Per-user Profiles are out: control is group-wide ("Daemon ↔ Client API", point 2), and a root Daemon must not read user-writable files.
2. **TOML.** The file name is the Profile name, a slug `[a-z0-9-]` that `connect <name>` takes. Each file starts with `version = 1`. Common top-level keys are `protocol`, `gateway`, and the routing keys from "Routing, kill-switch and DNS-leak semantics" (`routes`, `exclude`, `dns_servers`, `dns_domains`, `ipv6_leak`, `autoconnect`). Each file has exactly one per-Protocol table: `[ipsec]`, `[openvpn]`, `[globalprotect]` or `[forti_ssl]`.
3. **No raw Engine options and no file references.** v1 has no passthrough or extra-args field, because Engines run as root (OpenVPN `up`/`plugin`, an openconnect `--script` and a strongSwan `updown` would all run code as root). A Profile names no file paths: CA certificates are inline PEM, and client certs/keys are keychain secrets. An unknown key is a validation error.
4. **Nothing per-user in a Profile.** No secrets and **no `username`**. The username is a per-user keychain item (as in "Credential storage and secret flows") or comes from the prompt.

**Per-Protocol tables**
5. **`[openvpn]`** keeps `config = """…"""`: the imported `.ovpn` body, filtered against an allowlist of safe directives. Directives outside the allowlist are refused and listed, never dropped silently. `tls-auth`/`tls-crypt` keys are Profile data (shared by every user of the server, and the store is root-only).
6. **`[ipsec]`**: `ike = "v1" | "v2"`; with v1, `mode = "aggressive" | "main"`; `auth = "psk+xauth"` (v1) or `"psk+eap"` (v2). `ike_proposals` and `esp_proposals` are **required, exact lists in strongSwan proposal grammar**. The Daemon sends exactly these and appends no defaults (KWI refused a mixed phase 2 proposal). Algorithms are checked against an allowlist. `local_id` defaults to the local IP address (FortiClient's default); `remote_id` defaults to any. `dpd_s`, `ike_lifetime_s` and `esp_lifetime_s` are optional.
7. **`[globalprotect]`**: `portal`, an optional `gateway` pin, and `hip = true | false`. Without a pin, gateways are discovered at connect, openconnect chooses, and the `tunnel` event reports the chosen Gateway. `hip = true` runs a fixed hipreport shipped with tunnelkeeper; the script path can't be configured.
8. **`[forti_ssl]`**: `gateway` and an optional `realm`. Both openconnect protocols accept an optional `server_cert_sha256` pin; without it, the system trust store decides. v1 has no "accept on first use" prompt.

**Import**
9. **Clients parse foreign formats without privileges; the Daemon validates every write.** One shared crate does both, so the CLI can also validate without the Daemon.
10. **v1 sources:** `.ovpn` (community and Access Server, user-locked and autologin), FortiClient's macOS `vpn.plist` (settings only, IPsec and SSL Profiles), and FortiClient's XML export. GlobalProtect has no import: `tunnelkeeper profile add <name> --protocol globalprotect --portal <url>`. FortiClient's `.conf` backup is not imported. Each importer takes one file and prints the TOML it produced. An inline key/cert, and the source's username, are offered for the importing user's keychain, never written to the Profile.

**API** (fills the Profile part reserved by "Daemon ↔ Client API", point 3)
11. Requests:
    - `profile_list` returns `{name, protocol, gateway, rev, valid, error?}` for each Profile; the same list is part of `snapshot`.
    - `profile_get {name}` returns `{toml, rev}`.
    - `profile_put {name, toml, base_rev?}` validates, then writes atomically.
    - `profile_delete {name, base_rev?}`.
    - `profile_validate {toml}` is a dry run.

    Event: `profiles_changed {names}`. New errors: `profile_invalid {errors[]}` and `profile_conflict` (a stale `base_rev`). There is no rename command: a rename is a put under the new name plus a delete of the old one.
12. **Changes.** The Daemon watches the directory (FSEvents/inotify) and reloads it. An unparsable file stays in the list with `valid: false`, and `connect` to it fails with `profile_invalid`. A live Tunnel keeps the Profile copy it connected with; the `tunnel` event gains `profile_outdated: true` after an edit. Deleting a Profile that has a live Tunnel is refused with `profile_busy`.
