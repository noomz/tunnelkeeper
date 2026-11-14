# tunnelkeeper v1 spec

Labels: wayfinder:map

## Destination

A v1 `SPEC.md` for tunnelkeeper, ready to hand to `build`: scope, architecture, per-Protocol Engine choice, privilege model, Daemon↔Client API, GUI approach, licence, and key invariants. No implementation code.

## Notes

- Domain: VPN client engineering on macOS + Linux. Vocabulary in `GLOSSARY.md` (Agent, Daemon, Client, Profile, Gateway, Protocol, Engine, Tunnel).
- Origin: KWI's FortiGate uses IKEv1 Aggressive + PSK + XAuth + DH18 + Mode Config; no maintained OSS client covers it on macOS (strongSwan ≥6.1 compiles IKEv1 out, `charon-xpc` removed). Background note: Obsidian `Clients/KWI/2026-10-27 - FortiClient alternatives for macOS-Linux -- KWI IPsec compatibility.md`. KWI credentials live in `~/Projects/DigiHelix/KWI/docs/local/access/` and must never be copied into this repo.
- v1 Protocols: OpenVPN (community + Access Server profiles), GlobalProtect (portal/gateway incl. SAML), FortiGate IPsec IKEv1 (anchor) and IKEv2; Forti SSL-VPN nice-to-have.
- v1 platforms: macOS (Apple Silicon, current and current−1), Linux (Ubuntu 24.04, Debian 13, Arch/Omarchy).
- v1 shape: Daemon + CLI + tray/menubar GUI (connect/disconnect, status, credential/OTP/XAuth prompts, SAML login host). CLI and GUI are equal Clients of one Daemon API.
- Skills: `grilling` + `domain-modeling` for grilling tickets; `research` for research tickets; `prototype` for the API ticket; `spec` to write the final `SPEC.md`.
- Tracker: local markdown under `.scratch/v1-spec/` until the repo is published.

## Decisions so far

- [Engine landscape per protocol](issues/01-engine-landscape.md): openvpn2 (management socket) for OpenVPN; libopenconnect (LGPL) is the only mature library Engine and covers GP + Forti SSL; FortiGate IPsec has no healthy Engine: strongSwan IKEv1 is opt-in and being removed, libreswan has no macOS, and no Rust/Go IKEv1+XAuth client exists.
- [Lab gateways for testing](issues/04-lab-gateways.md): CI-able fakes for OpenVPN (containers), IKEv1 (libreswan responder), GP/Forti-SSL auth (openconnect fake servers); FortiGate-VM trial as one manual lab VM; GP tunnel stage has no free lab; real KWI gateway is acceptance-only, and the Daemon never auto-retries after an auth failure.

## Not yet specified

- Credential storage and secret flows: keychain / libsecret, OTP and XAuth prompts, SAML hand-off between Daemon and GUI.
- Profile format and import: `.ovpn`, FortiClient XML/`.conf` exports, GlobalProtect portal URLs.
- Kill-switch and split-tunnel semantics; DNS leak behaviour.
- Packaging and distribution: Homebrew cask, .deb, AUR, macOS signing/notarization.
- Testing strategy: build on the lab findings in "Lab gateways for testing" (CI fakes vs. manual FortiGate-VM vs. KWI acceptance; the GP tunnel-stage gap).

## Out of scope

- Windows, iOS, Android.
- Cisco AnyConnect, WireGuard, generic IKEv2 to non-Forti gateways (even if an Engine offers them free).
- GUI profile editor (v1 edits Profiles via files/CLI).
