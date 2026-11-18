# tunnelkeeper v1 spec

Labels: wayfinder:map

## Destination

A v1 `SPEC.md` for tunnelkeeper, ready to hand to `build`: scope, architecture, per-Protocol Engine choice, privilege model, Daemon↔Client API, GUI approach, licence, and key invariants. No implementation code.

## Notes

- Domain: VPN client engineering on macOS + Linux. Vocabulary in `GLOSSARY.md` (Agent, Daemon, Client, Profile, Gateway, Protocol, Engine, Tunnel).
- Origin: KWI's FortiGate uses IKEv1 Aggressive + PSK + XAuth + DH18 + Mode Config; the only maintained OSS Engine for it is strongSwan, whose IKEv1 is opt-in since 6.1 and slated for removal (`charon-xpc` already removed). Homebrew's 6.1.0 still builds with `--enable-ikev1`, which corrects the KWI note's "compiled out". Background note: Obsidian `Clients/KWI/2026-10-27 - FortiClient alternatives for macOS-Linux -- KWI IPsec compatibility.md`. KWI credentials live in `~/Projects/DigiHelix/KWI/docs/local/access/` and must never be copied into this repo.
- v1 Protocols: OpenVPN (community + Access Server profiles), GlobalProtect (portal/gateway incl. SAML), FortiGate IPsec IKEv1 (anchor) and IKEv2; Forti SSL-VPN nice-to-have.
- v1 platforms: macOS (Apple Silicon, current and current−1), Linux (Ubuntu 24.04, Debian 13, Arch/Omarchy).
- v1 shape: Daemon + CLI + tray/menubar GUI (connect/disconnect, status, credential/OTP/XAuth prompts, SAML login host). CLI and GUI are equal Clients of one Daemon API.
- Skills: `grilling` + `domain-modeling` for grilling tickets; `research` for research tickets; `prototype` for the API ticket; `spec` to write the final `SPEC.md`.
- macOS signing: the maintainer's Developer ID Application identity is available (2026-11-17). Release builds are Developer ID signed and can be notarized. Keep the identity and its team details out of this repo.
- Tracker: local markdown under `.scratch/v1-spec/` until the repo is published.

## Decisions so far

- [Daemon architecture and privilege model](issues/06-daemon-architecture.md): one privileged, always-on Daemon (macOS root LaunchDaemon + utun; Linux root uid with bounded caps under systemd). Engines are its children and die with it; a state journal reverts leftovers on start. Only the Daemon applies routes/DNS. One charon per strongSwan build. Tunnels outlive Clients; several may run at once, with conflicts refused ([ADR 0002](../../docs/adr/0002-single-privileged-daemon.md)).
- [Build vs. wrap per protocol](issues/05-build-vs-wrap.md): wrap everything in v1. The Daemon spawns bundled, pinned Engines: openvpn2, openconnect (GP + Forti SSL) and strongSwan (IKEv1 + IKEv2). The user installs only tunnelkeeper. IKEv1 freezes on the last capable strongSwan release; reopen if the KWI probe fails ([ADR 0001](../../docs/adr/0001-wrap-spawned-bundled-engines.md)).
- [Tunnel plumbing per OS](issues/03-tunnel-plumbing.md): macOS has two real paths: a root LaunchDaemon + utun + scutil DNS (free, works with spawned Engines) or a NetworkExtension system extension (paid Apple account, library or own-code Engines only). Linux: tun or XFRM, netlink, per-link systemd-resolved, coexisting with NM (no NM plugin), CAP_NET_ADMIN.
- [IKEv1 Aggressive+XAuth on macOS](issues/02-ikev1-on-macos.md): viable via strongSwan with IKEv1 (Homebrew 6.1.0 already enables it). Long-term options: a pinned fork or our own Rust Engine. NetworkExtension, racoon, libreswan and built-in Cisco IPSec are ruled out. Risks: Fortinet-specific XAuth/OTP rounds and unconfirmed kernel ESP on macOS 26.
- [Engine landscape per protocol](issues/01-engine-landscape.md): openvpn2 (management socket) for OpenVPN; libopenconnect (LGPL) is the only mature library Engine and covers GP + Forti SSL; FortiGate IPsec has no healthy Engine: strongSwan IKEv1 is opt-in and being removed, libreswan has no macOS, and no Rust/Go IKEv1+XAuth client exists.
- [Lab gateways for testing](issues/04-lab-gateways.md): CI-able fakes for OpenVPN (containers), IKEv1 (libreswan responder), GP/Forti-SSL auth (openconnect fake servers); FortiGate-VM trial as one manual lab VM; GP tunnel stage has no free lab; real KWI gateway is acceptance-only, and the Daemon never auto-retries after an auth failure.
- [Implementation language](issues/07-implementation-language.md): Rust (stable, tokio). One `tunnelkeeper` binary for Daemon and CLI. Native OS APIs (PF_ROUTE/SCDynamicStore, netlink/resolved D-Bus). `unsafe` only in a platform crate. Targets: macOS arm64, Linux x86_64 + aarch64 glibc. The GUI language stays open.
- [Daemon ↔ Client API](issues/08-daemon-client-api.md): one root-owned Unix socket (0660, `tunnelkeeper` group) carrying JSON lines, with the caller's uid from peer credentials and group-wide control. A `hello`/`snapshot` handshake, then events with a `seq` number. Every prompt goes to every Client and the first answer wins. Requests carry prompt and Tunnel ids. Secret fields are typed, with `remember`/`forget` reserved. Ctrl-C detaches. A full tunnel may run alongside split Tunnels. Prototype on branch `prototype/daemon-client-api`.
- [GUI toolkit: native vs. cross-platform](issues/09-gui-toolkit.md): Tauri 2 in Rust, reusing `tunnelkeeper-api`. SAML runs in a locked-down, non-persistent webview, with native WebKit hooks for GP response headers and the Forti cookie. A separate per-user menubar/tray app started at login. A menu-only, StatusNotifierItem tray on Linux. Prompt windows take focus only for the GUI's own Tunnels or Daemon-raised prompts. Linux packages split `tunnelkeeper` / `tunnelkeeper-gui`.
- [Licence](issues/10-licence.md): our code is `MIT OR Apache-2.0`. Spawned GPL/LGPL Engines are aggregation. Each release ships Engine sources, patches and build scripts plus `THIRD-PARTY-LICENSES`. Our binaries never link GPL code (a CI invariant). `cargo-deny` uses a permissive allowlist, crates.io only. Contributions use a DCO, no CLA. Vendor names are descriptive only, with a non-affiliation note.
- [Credential storage and secret flows](issues/12-credential-storage.md): the Daemon stores no secrets on disk, Engine files included. Reusable secrets live in tunnelkeeper's own items in the user's keychain or libsecret, written by the Client only after the Gateway accepts them. Clients answer silently from them, and a rejected item is marked stale. The Daemon keeps a Tunnel's secrets in locked memory for its lifetime, so it can reconnect without a Client. OTPs and IdP sessions are never stored. SAML opens in the browser first, with the built-in window as fallback. `remember`/`forget` are dropped. There is no pre-login connect ([ADR 0003](../../docs/adr/0003-no-daemon-secret-store.md)).
- [Check macOS keychain prompts for signed builds](issues/13-macos-keychain-acl.md): with Developer ID, items are written with an ACL that trusts both the CLI and the GUI. Reads are then silent across upgrades and moves (matching is by identifier + team). Ad-hoc builds prompt on every rebuild, so dev builds use a stable certificate. The data-protection keychain is out for a bare CLI (AMFI kills it without a provisioning profile).

## Not yet specified

- Profile format and import: `.ovpn` (an inline key moves into the user's keychain on import), FortiClient XML/`.conf` exports and FortiClient's `vpn.plist` (settings only, never its `AuthInfo` secrets, per "Credential storage and secret flows"), GlobalProtect portal URLs; plus the API's Profile discovery messages (list, validate, profiles-changed), reserved by "Daemon ↔ Client API".
- Kill-switch and split-tunnel semantics; DNS leak behaviour. Any always-on or pre-login connect would need a Daemon-owned secret store ("Credential storage and secret flows" rules one out for v1). Fixed by "Daemon ↔ Client API": a full tunnel may run alongside split Tunnels, split routes win by longest prefix and match-domain, and the Daemon pins host routes to each Gateway.
- Packaging and distribution: Homebrew cask, .deb, AUR, macOS signing/notarization (the GUI app bundle and its LaunchAgent / login item too); the Linux split into `tunnelkeeper` + `tunnelkeeper-gui` is fixed by "GUI toolkit: native vs. cross-platform"; Developer ID signing and notarization (the identity is available; notarytool credentials, a Developer ID Installer certificate if we ship a .pkg, and `SMAppService.daemon` registration of a Developer-ID-signed bundle are unverified); constraint from "Check macOS keychain prompts for signed builds": a keychain item must trust both the CLI and the GUI, so both binaries must be on disk when a Client writes it (for example, the CLI inside the GUI bundle), and dev builds need a stable signing identity; the Engine build pipeline (pinned versions, build flags, security-update tracking, a frozen IKEv1 strongSwan, possibly two charon builds, emitting the per-release source tarballs and `THIRD-PARTY-LICENSES` that "Licence" requires).
- Testing strategy: build on the lab findings in "Lab gateways for testing" (CI fakes vs. manual FortiGate-VM vs. KWI acceptance; the GP tunnel-stage gap).

## Out of scope

- Windows, iOS, Android.
- macOS NetworkExtension (system extension) path: needs library or own-code Engines (a paid Apple account is now available, so only the Engine reason remains); v1 uses a root LaunchDaemon + utun (see "Daemon architecture and privilege model").
- Cisco AnyConnect, WireGuard, generic IKEv2 to non-Forti gateways (even if an Engine offers them free).
- GUI profile editor (v1 edits Profiles via files/CLI).
- Our own Rust IKEv1 Engine: a post-v1 hedge, triggered when upstream removes IKEv1 and backports to the frozen strongSwan become impractical (see "Build vs. wrap per protocol").
- openfortivpn and openvpn3 as Engines ("Build vs. wrap per protocol" chose openconnect and openvpn2).
