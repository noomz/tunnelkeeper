# §T done — tasks with status x

Moved from SPEC.md §T; rows verbatim. Open rows stay in SPEC.md.

| id | status | task | cites |
|---|---|---|---|
| T1 | x | Cargo workspace (crates per §C.lang) + `daemon_crate_graph` check; CI lint: fmt, clippy, `forbid(unsafe_code)` check, `cargo-deny` (licences + sources), `cargo-audit`; DCO check | V8,V9,V10,V14,V35,I.ci |
| T2 | x | Spike: first CI job probes hosted `macos-26` root utun + PF_ROUTE + SCDynamicStore. Fail → L2 tier on 26 moves to local Tart VM, hosted runs L0 only | I.ci,I.os |
| T3 | x | Spike: utun usable with openvpn2 `--route-noexec`/`--ifconfig-noexec` on macOS | V2,I.engine |
| T4 | x | Spike: `SMAppService` daemon + mainApp from Rust (objc2 or Swift shim) in a Tauri bundle | I.os |
| T5 | x | Spike: register `globalprotectcallback:` scheme from Tauri on macOS + Linux. Fail → built-in window only for GP | I.os |
| T6 | x | Spike (manual): FortiGate-VM eval licence allows IKEv1 Aggressive+XAuth dial-up. Fail → L3 tier = libreswan fake + REFGW for IKEv1, Forti SSL auth-only | I.ci |
| T7 | x | Decide + record `?` values: socket path, state/journal dir, log location, frame/queue bounds, prompt deadlines, backoff schedule, crate names, `status` CLI shape, snapshot/tunnel field names marked `?` | I.api,I.cli |
| T8 | x | Platform trait (tun/utun, routes, DNS, interfaces) + in-memory fake | V11,I.os |
| T9 | x | State journal: record every apply; revert all on start and on stop | V1,V2 |
| T10 | x | `tunnelkeeper-api`: wire types, hello/snapshot, events with epoch/seq, typed errors, Rust client with resync | V26,V27,I.api |
| T11 | x | Daemon socket listener: root 0660 group socket, peer creds, schema validation, frame + queue bounds, slow-Client drop | V24,V27,I.api |
| T12 | x | Tunnel state machine + failure classification + backoff + admission (effective routes, CIDR/suffix overlap) | V3,V4,V18,V19,V31,V34 |
| T13 | x | Prompt broker: broadcast, first-answer-wins, deadlines, `requested_by`, `unsupported_input` | V25,V31,I.api |
| T14 | x | Secret store in Daemon: locked zeroizing memory per Tunnel, wipe rules, redaction in logs/events | V5,V6,V7 |
| T15 | x | `tunnelkeeper-profile`: TOML schema v1, validation, IPsec algorithm allowlist, `.ovpn` directive allowlist | V15,V16,I.profile |
| T16 | x | Daemon Profile store: root dir, watch + reload, `profile_*` API, rev/`base_rev`, `profiles_changed`, `profile_outdated`, `profile_busy` on delete | V17,I.api,I.profile |
| T17 | x | `tunnelkeeper-import` (Clients only): `.ovpn`, FortiClient `vpn.plist`, FortiClient XML; keychain offers for key/cert/username | V14,V15,I.import |
| T18 | x | macOS platform impl: utun socket, PF_ROUTE, SCDynamicStore (`OverridePrimary`, `SupplementalMatchDomains`), Gateway host pin + move on network change | V2,V10,I.os |
| T19 | x | Linux platform impl: tun, netlink routes, resolved D-Bus per link (`~.`, match-domains), resolvconf/resolv.conf fallback, NM unmanaged | V2,I.os |
| T20 | x | Routing/DNS semantics: effective routes, full vs split, IPv6 blackhole, `dns_unused`, hold during reconnect | V19,V21,V22,V23 |
| T21 | x | `engines/`: `engines.lock`, `build.sh` + patches for strongSwan, openvpn2, openconnect, OpenSSL + static deps; `engines` workflow, hashed bundle, no-`.so` check, licence fragment | V13,I.ci |
| T22 | x | Engine launcher: locate relative to own exe, signature check, spawn as child, crash detection | V12,V34 |
| T23 | x | charon adapter: per-start `strongswan.conf` + `STRONGSWAN_CONF`, lazy start/stop, VICI load-conn/load-shared, VIP/DNS from events, traffic-selector check | V2,V5,V16,V20,V34,I.engine |
| T24 | x | openvpn2 adapter: mgmt socket, `-noexec`, push data, auth via mgmt, cert/key inline over config pipe, priv drop; Engine `hold` across reconnect; Profile `client_cert` | V2,V3,V5,V6,V23,V34,I.engine,I.profile,I.api |
| T25 | x | openconnect adapter: `--authenticate` → cookie → `--cookie-on-stdin`, `--passwd-on-stdin`, cert fd, `-U`, `engine-hook` + `hip-report` subcommands, GP gateway report; login as nobody, OTP rounds, SAML Daemon side, client cert, in-process reconnect, patches 0001/0002 | V2,V3,V5,V6,V14,V23,V34,V36,V37,I.engine,I.profile,I.api,I.cli |
| T26 | x | CLI Client: connect (own prompts, Ctrl-C detach), disconnect, status, profile cmds incl. visudo-style `edit` and GP `add`, uninstall, group hint | V24,I.cli |
| T27 | x | `tunnelkeeper-keychain` (Clients only): macOS SecAccess ACL trusting CLI + GUI; libsecret; save-after-accept, stale marking, silent answer; CLI `forget <profile>` (moved from T26); CLI save question + `--save`/`--no-save`; `profile import` → connect in same run saving offers; pkcs12 → PEM | V10,V33,V35,I.keychain,I.cli,I.import |
| T28 | x | L1 harness: Linux netns per test + fakes (OpenVPN containers, libreswan IKEv1, strongSwan IKEv2, openconnect fake servers); nightly arm + Debian 13 + Arch KVM; every L1 test §V names except V38 (T41) incl. B18 hooks as nobody | V1,V2,V3,V5,V20,V21,V23,V34,V36,I.ci |
| T29 | x | L2 harness: hosted `macos-26` (native fakes) + local macOS 27 script (Tart VM; host Mac by flag) | V1,V2,V3,V5,V21,V23,V34,V36,I.ci |
| T30 | x | Invariant xref check: every V id → named test/checklist item | V30 |
| T31 | x | GUI (Tauri): tray/menubar menu, icon states, notifications, prompt windows, focus rules, Start at login, Forget, view-model L0 tests | V28,I.api |
| T32 | x | GUI SAML built-in window: locked-down incognito webview, WebKit hooks (GP headers / HTML comment, Forti `SVPNCOOKIE`) on macOS + Linux, `saml_server` on SAML prompt (Daemon + API), `caps:["saml"]` (user 2026-12-03: browser-first split to T46) | V32,V27,V10,I.api |
| T33 | x | GUI macOS lifecycle: `SMAppService` register + approval guide, socket health, `/Applications` move, Install CLI symlink; `tunnelkeeper` group + user membership on macOS (B29: Daemon creates) | V28,I.os |
| T34 | x | macOS packaging: bundle layout, inside-out signing, frozen ids, notarized `.dmg`, cask (`binary`, `uninstall`, `zap`) | V12,V29,I.pkg |
| T36 | x | Release workflow: GitHub Release assets, `SHA256SUMS`, attestations, `THIRD-PARTY-LICENSES`, Engine sources, binary link check; apt signing key (public key → `packaging/linux/tunnelkeeper-archive-keyring.asc`; §C.pkg), first signed apt publish to `gh-pages`, `TK_PIN_REQUIRED=1` in release context (T35) | V8,V29,I.pkg |
| T37 | x | Weekly OSV/advisory scan over `engines.lock` → issue | I.ci |
| T38 | x | Gate openconnect OpenSSL backend: fake servers (L1); Forti SSL DTLS unverified until L3 lab or first user report. Fail → GnuTLS build | I.engine |
| T39 | x | Optional L3 checklist doc (real FortiGate: IKEv1, IKEv2 `psk+eap`, Forti SSL DTLS) + L4 REFGW runbook with bundled charon + GUI manual checklist | V28,V32,I.ci |
| T40 | x | Docs: README (non-affiliation, unverified labels: GP tunnel, Forti SSL tunnel, FortiGate IKEv2), AppIndicator on Debian GNOME, keychain item removal, `routes` hint for FortiGate IPsec, dev signing identity | I.cli |
| T41 | x | Daemon SIGTERM teardown: disconnect every Tunnel, stop Engines, revert journal, exit; then CLI `uninstall` = unregister only | V1,V23,V38,I.os |
| T35 | x | Linux packaging: `.deb` split, hardened systemd unit, group postinst, prerm/purge, xdg autostart, signed apt repo, AUR `-bin` | I.pkg,I.os |
| T43 | x | L0 red on hosted runners (pre-T28): `child::tests::swapped_numbers_do_not_clobber` redirects a 2-digit fd in `/bin/sh` → dash (ubuntu-24.04) "Bad fd number" → run it with bash or a 1-digit fd; `launcher::tests::self_signed_engine_verifies_and_runs` needs a code-signing identity → macos-26 "no identity found" → CI creates a throwaway self-signed identity in a temp keychain, test never skips | V12,I.ci |
| T47 | x | Design pass before first release: app icon set (`.icns`, Linux PNGs) + tray template icons, styled dmg window (background, size, icon positions, Applications arrow) in `build.sh`, all GUI windows (prompt, Move, Forget, result, SAML, approval guide) light + dark; mockups → user OK → code; screenshot checklist | I.pkg,I.os |
| T49 | x | Linux GUI: second local window loads WebKitGTK error page (B44): find cause (incognito ephemeral context vs `tauri://` handler?), fix, `local_windows_load_together` on Ubuntu 24.04 + macOS; also check whether closed windows stay in macOS window list (seen off screen in T47 run) | V39,V32,I.os |
| T50 | x | GUI: non-affiliation note in the app (§C.lic: Fortinet, Palo Alto Networks, OpenVPN Inc.; README has it since T40, app has none): place (About window / menu item `?`), text = README's "Not affiliated"; visual check macOS + Linux; decide whether it blocks v0.1.0 | I.os |
| T57 | x | IKE fragmentation (B47): Profile `[ipsec] fragmentation` (`yes` `accept` `force` `no`; default v1 `no`, v2 `yes`, §C.profile), Daemon passes it in `load-conn`, importer maps FortiClient `EnableIkeFragmentation`; §C.arch load-conn list + §C.profile schema amended (spec skill); Profile details (T56) shows it | V42,I.profile,I.import,I.engine |
| T53 | x | charon XAuth re-ask (B45): repeated `CPRQ(X_USER X_PWD)` in one IKE_SA after an answer → Auth at once (stop attempt, `failed auth_failed`, no 30 s wait); §C.arch IKEv1 failure mapping amended (spec skill); L0 test | V40,I.engine |
| T54 | x | openvpn restart with changed push (B46): `Pulled options changed … reopen TUN` / `Cannot open utun device` after `RECONNECTING` → Transport + respawn (not FATAL → Crashed), or keep utun by other means (pick + record in §C.engine; `--user nobody` stays, §C.arch); L1 fake server pushes new `ifconfig` on reconnect; check same on Linux `tkN` | V41,V34,I.engine |
| T59 | x | L0 flake (cli): `ctrl_c_detaches_without_disconnect` exit `None` (killed by signal) not 130 (`crates/tunnelkeeper/tests/cli.rs:250`); hosted l0 ubuntu-24.04, pr run attempt 1, 2026-12-11; passed on attempt 2; `ctrl_c()` registers on first `select!` poll, before "connecting to" line → cause (B50): `ctrl_c()` registers at first poll; a `connect` reply already queued ends the request on that poll, so with random `select!` order SIGINT stays default until the next `select!`, after the line; fix = `signal(SignalKind::interrupt())` before the first `select!`; L0 `ctrl_c_while_answering_after_instant_reply_detaches` (16 rounds) fails old code 5/5 runs, passes 10/10 | V43,I.ci |
| T58 | x | OpenSSL 3.5.9 → 3.5.10 (T37 scan 2026-12-10: OSV lists 14 advisories vs `openssl-3.5.9`, published 2026-11-10..12-01, 9 with CVSS 3.1 High vectors, effect on our build unchecked; 0 vs `openssl-3.5.10`): `engines.lock` row (version, URL, sha256, `.asc` vs `engines/keys/openssl.gpg`) → `engines` workflow publishes new `engines-<hash>` → `packaging/engines-pin.sh` → patch release (next version) via §C.pkg Releases flow; §C.pkg 7-day window already passed → done 2026-12-11: bundle `engines-877c6b2e3d78dbef` (all 9 binaries OpenSSL 3.5.10), v0.1.1 published (GitHub Release, cask, apt `gh-pages`); AUR PKGBUILD stamped, not uploaded (as 0.1.0); CI side fixes B48, B49 | V13,I.engine,I.pkg,I.ci |
| T56 | x | Merged into T60 Settings › Profiles section (user 2026-12-11), no own work. Was: GUI Profile details window (§C.gui, user 2026-12-10): read-only per-Profile settings in plain words (IPsec phase 1/2 like FortiClient Advanced), edit hint; mockups first; extend V39's window list (spec skill); macOS + Linux run | V39,I.profile,I.api |
