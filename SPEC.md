# tunnelkeeper — SPEC v1

Source: wayfinder map `.scratch/v1-spec/map.md` (tickets 01–19), ADRs `docs/adr/0001`–`0004`, vocabulary `GLOSSARY.md`. Items marked `?` are not decided by any ticket: `build` picks a value and records it here via the spec skill.

## §G — goal

Open-source VPN Agent for macOS + Linux. One privileged Daemon owns every Tunnel. CLI + tray/menubar GUI are equal Clients of one Daemon API. Protocols: OpenVPN, GlobalProtect, FortiGate IPsec (IKEv1 Aggressive + PSK + XAuth + Mode Config = anchor case; IKEv2), Forti SSL-VPN (nice-to-have). User installs only tunnelkeeper; Engines ship inside.

## §C — constraints and decisions

One file per area; each is spec, not history (same authority as this file).

- §C.scope — scope → [spec/C.scope.md](spec/C.scope.md)
- §C.engine — Engine per Protocol (ADR 0001 + amendment) → [spec/C.engine.md](spec/C.engine.md)
- §C.arch — Daemon architecture and privilege (ADR 0002) → [spec/C.arch.md](spec/C.arch.md)
- §C.lang — implementation → [spec/C.lang.md](spec/C.lang.md)
- §C.api — Daemon↔Client API (ticket 08 + amendments) → [spec/C.api.md](spec/C.api.md)
- §C.secret — credentials (ADR 0003, ticket 12, 13) → [spec/C.secret.md](spec/C.secret.md)
- §C.route — routing and DNS (ticket 14) → [spec/C.route.md](spec/C.route.md)
- §C.profile — Profiles (ADR 0004, ticket 15) → [spec/C.profile.md](spec/C.profile.md)
- §C.gui — GUI (ticket 09 + amendments) → [spec/C.gui.md](spec/C.gui.md)
- §C.pkg — packaging and distribution (ticket 16, 17, 18) → [spec/C.pkg.md](spec/C.pkg.md)
- §C.lic — licence (ticket 10) → [spec/C.lic.md](spec/C.lic.md)
- §C.test — test levels L0–L4 (ticket 19; ticket calls them T0–T4, renamed to avoid clash with §T ids) → [spec/C.test.md](spec/C.test.md)

## §I — interfaces

- I.cli — `tunnelkeeper` subcommands: `daemon run`; `connect <profile> [--save|--no-save]`; `disconnect <tunnel-id>`; `status [--json]` (table `ID PROFILE STATE DETAIL`, DETAIL = reason, retry/attempt, prompt kind, warnings; `--json` = snapshot `tunnels` array; Daemon unreachable → non-zero exit + hint); `profile list|show <name>|add|edit|delete|validate|import <file> [--name N] [--print] [--connect|--no-connect]` (`show` prints TOML; `import` validates locally then `profile_put`, `--print` prints TOML only, no Daemon); `forget <profile>`; `uninstall`; internal `engine-hook` (openconnect `--script`: allowlisted env → one JSON line on fd `TUNNELKEEPER_HOOK_FD`), `hip-report` (openconnect HIP argv dispatched to it, T25). Missing group → print `usermod -aG` (macOS: `dseditgroup -o edit -a`). Socket unreachable on macOS → "open Tunnelkeeper.app".
- I.api — Unix socket, JSON lines, messages per §C.api. Rust types + client in `tunnelkeeper-api`.
- I.profile — TOML schema per §C.profile; store paths per OS.
- I.import — `.ovpn`, FortiClient `vpn.plist`, FortiClient XML → Profile TOML (stdout) + keychain offers.
- I.keychain — macOS login keychain (legacy file keychain, no data-protection) generic-password items / libsecret (Secret Service, default collection) items, service `space.noomz.tunnelkeeper.<profile>`, one item per prompt field, account = field name (`username` `password` `psk` `passphrase` `cert` `key`); `one_time` fields never stored. Stale marker: macOS `kSecAttrComment = "stale"`, libsecret attribute `stale = "1"`; absent = fresh. Replace = delete + re-add. `forget` deletes every item of the service. List (T60): field names + stale flag per Profile, never values (macOS attributes-only query, libsecret search without secret).
- I.engine — openvpn2 mgmt socket; charon VICI at `unix:///var/run/tunnelkeeper/charon.vici` + `STRONGSWAN_CONF`; openconnect CLI flags + `engine-hook` env over private fd.
- I.os — macOS: `SMAppService` daemon + mainApp, launchd plist, utun, PF_ROUTE, SCDynamicStore. Linux: systemd unit, `tunnelkeeper` group, `/dev/net/tun`, netlink, resolved D-Bus, NM unmanaged, `/etc/xdg/autostart` entry.
- I.pkg — `.dmg`, Homebrew cask, `.deb` × 2 × 2 arch, apt repo, AUR `tunnelkeeper-bin`, GitHub Release assets.
- I.ci — workflows: PR (L0, `l1` job, `l2` job on `macos-26` (native fakes), lint (+ `engines_pin_test`, `osv_scan_test` (T37, offline: fixtures + `gh` stub); T36: `release_assets_test`, `release_engine_sources_test`, `release_workflow_test` (yq), `release_licenses_test` (pinned `cargo-about`), `actionlint` (pinned, sha256-checked)), `macos_package`, `linux_package` on `ubuntu-24.04` + `ubuntu-24.04-arm` (T35: maintscripts + apt repo tests, `packaging/linux/build.sh`, `ci/linux_package_test.sh`, artifacts; T36: `release_publish_local_test`), `cargo-deny`, `cargo-audit`, invariant xref), `nightly.yml` (L1 on `ubuntu-24.04-arm`; Debian 13 + Arch KVM via `ci/l1/vm.sh`), `engines`, `release.yml` (T36, §C.pkg Releases: tag `v*` → `check`, `linux`, `common`, `draft`; `workflow_dispatch` from the tag → `finalize` on `macos-26`; actions pinned by commit SHA; not run on GitHub yet), `osv.yml` (T37, §C.pkg Security: weekly + dispatch, `issues: write` on its one job; not run on GitHub yet). L1 Engines: cache → release `engines-<hash>` → build.
- I.ids — frozen identifiers per §C.pkg.

## §V — invariants

Each invariant names its test (automated) or checklist item (manual). V30 enforces the mapping. After `test:`: backticked name = test fn (with test attribute) or CI workflow step; "quoted" = checklist item (heading or `- [ ]` line in `docs/**/*.md`); parentheses = levels (every listed L0–L2 must exist for that name) + description. `pending Tn` = not written yet: allowed only while §T row Tn is not `x` and cites the V id; stale once it exists → remove (T30, user 2026-12-02).

- V1: After Daemon start, nothing it applied in an earlier run (route, DNS entry, interface, IPv6 blackhole, Gateway host pin) remains; Tunnels = 0. test: `journal_cleanup_after_kill9` (L1/L2: kill -9 mid-Tunnel, restart, routes + DNS clean).
- V2: Only Daemon applies routes, DNS, VIP. Engines run with route/DNS side effects off (openvpn `-noexec` + `--dns-updown disable`, charon `install_routes = no` + no DNS/route plugins, openconnect `--script` = `engine-hook` that only forwards). test: `engines_apply_nothing` (L1: Engine up with Daemon apply stubbed → no route/DNS change).
- V3: Never auto-retry after `auth_failed` or unclassified Engine failure; exactly one attempt. test: `no_retry_after_auth_failure` (fake rejects once).
- V4: Reconnect with backoff only after transport/network failure. test: `reconnect_only_on_transport_failure` (L0).
- V5: No secret on disk: no Engine config/temp file, journal, log or Profile holds one. test: `no_secrets_on_disk` (L1: grep every Daemon-written file for injected values).
- V6: Secrets never in events, replies, journal, logs. test: `no_secrets_in_wire_or_logs` (L0).
- V7: `one_time` values never retained after use; reusable answers in locked, zeroizing memory, wiped at `failed`/`tunnel_removed`/exit. test: `secret_lifetime` (L0).
- V8: Our binaries never link GPL code (static or dynamic). test: `cargo_deny_licences` + `binary_link_check` (Mach-O/ELF deps; skips `Contents/Helpers`, `/usr/libexec/tunnelkeeper`).
- V9: Rust deps only from crates.io unless listed in `deny.toml`. test: `cargo_deny_sources`.
- V10: `#![forbid(unsafe_code)]` in every crate except `tunnelkeeper-platform`, `tunnelkeeper-keychain` (root `#![deny(unsafe_code)]`, `#[allow(unsafe_code)]` only on `src/macos/` module, T27) and `tunnelkeeper-gui` (same rule, module `src/macos_webview/`, T32: WebKit must not link into Daemon via platform). test: `forbid_unsafe_check` (CI lint).
- V11: Platform layer behind a trait with an in-memory fake; whole Daemon runs unprivileged in tests. test: `daemon_runs_on_fake_platform` (L0).
- V12: Daemon spawns only bundled Engines found relative to its own executable, never via PATH, and only after a check: macOS = valid signature (strict) + identifier `space.noomz.tunnelkeeper.engine.<name>` + leaf certificate equal to the Daemon's own (unsigned/ad-hoc Daemon → every Engine refused), checked on and run from a root-only copy; Linux = Engine file + every ancestor dir root-owned, not group/other-writable, regular file, + sha256 match when the build embeds Engine hashes. test: `refuse_unsigned_engine` (L0: unsigned, ad-hoc, wrong identifier/leaf, user-owned path, hash mismatch refused; positive controls pass).
- V13: charon build produces no plugin `.so`. test: `charon_no_shared_objects` (engines CI).
- V14: Daemon never parses HTML or foreign formats (`.ovpn` import, plist, XML); only Profiles TOML, API messages, Engine control channels, own state journal. test: `daemon_crate_graph` (CI: `cargo tree -p tunnelkeeper-daemon` contains no `tunnelkeeper-import`, no HTML/plist/XML parser crate).
- V15: Profile holds no secret, no `username`, no file path, no raw Engine option; unknown key → `profile_invalid`; `.ovpn` directive outside allowlist → refused + listed. test: `profile_validation_rejects` (L0).
- V16: IPsec proposals sent exactly as Profile lists, no appended defaults. test: `ipsec_exact_proposals` (L0 VICI fake).
- V17: Only Daemon writes the Profile store, after validation, atomically; `base_rev` mismatch → `profile_conflict`. test: `profile_store_writes` (L0).
- V18: Admission: ≤1 Tunnel/Profile, ≤1 Full tunnel, split overlap refused; overlap = CIDR / domain-suffix overlap, never string equality; independent of connect order. test: `admission_rules` (L0).
- V19: Tunnel reports `up` only after routes + DNS applied. test: `up_after_apply` (L0).
- V20: IPsec effective route outside negotiated traffic selectors → `failed routes_outside_policy`, no trim. test: `routes_outside_policy` (L0 + L1).
- V21: IPv4-only Full tunnel blackholes `::/0` unless `ipv6_leak = "allow"`; Split Tunnels never touch IPv6. test: `ipv6_blackhole` (L1).
- V22: Split Tunnel with DNS servers but empty match-domain set (or OS without split DNS) installs no DNS and carries `dns_unused`; no servers → no warning. test: `split_dns_unused` (L0).
- V23: Routes + DNS stay applied while `reconnecting`; reverted on `failed` and on `disconnect`. test: `reconnect_holds_routes` (L0 + L1).
- V24: Closing a Client socket never cancels or disconnects a Tunnel. test: `socket_close_no_cancel` (L0).
- V25: Prompt: first valid answer wins atomically; later answers → `prompt_closed`; answer bound to prompt id. test: `prompt_first_answer_wins` (L0).
- V26: Ids from an earlier epoch refused; events `seq` strictly rising within epoch; snapshot + subscribe atomic. test: `epoch_seq_rules` (L0).
- V27: `caps` never change what a Client may do; authorization = socket group + peer uid only. test: `caps_grant_nothing` (L0).
- V28: Daemon health on macOS judged by socket connect, never `SMAppService.status`. test: GUI checklist item "approval + moved bundle" (L4) + view-model test `health_by_socket` (L0).
- V29: Frozen identifiers (§C.pkg) unchanged. test: `identifier_freeze_check` (CI step, `macos_package` job: sources + built bundle Info.plist/Daemon plist/codesign ids vs list; `identifier_freeze_check_test` mutations fail).
- V30: Every §V id maps to a named test or checklist item. test: `invariant_xref` (CI fails on unmapped id).
- V31: Daemon never stores one-time answers for replay; mid-life prompt unanswered by deadline → `failed auth_needed`, no retry. test: `unanswered_prompt_fails` (L0).
- V32: SAML built-in window: non-persistent data store, no JS bridge, https-only except final Gateway redirect; Client checks scheme/origin/redirects; Daemon receives cookie only. test: GUI checklist "SAML window" (L4) + `saml_url_checks` (L0).
- V33: Keychain items written only after Gateway accepts; rejected saved item marked stale, not deleted; `one_time` never saved. test: `keychain_save_rules` (L0 with fake store).
- V34: Engine crash → its Tunnel(s) `failed engine_crashed` and routes/DNS reverted at once; charon crash → one `engine` event listing all its Tunnels. test: `engine_crash_cleanup` (L0 + L1).
- V35: Daemon never touches user-session secret stores (keychain, libsecret). test: `daemon_crate_graph` (CI: `cargo tree -p tunnelkeeper-daemon` contains no `tunnelkeeper-keychain`, no keychain/libsecret crate).
- V36: Profile `server_cert_sha256` set → Engine accepts only a Gateway whose SPKI SHA-256 equals it: no CA fallback, no prefix match, no trust-on-first-use. test: `servercert_pin_spki` (L0 argv + L1 openconnect fake server: other key refused, same key with new cert accepted).
- V37: Answer bound for an Engine control line (openvpn mgmt, openconnect stdin) holding CR, LF or NUL → refused, never written; Tunnel fails. test: `answer_line_injection` (L0; openvpn side `quoting`).
- V38: Daemon stop (SIGTERM) → every Tunnel torn down (Engines stopped, routes + DNS reverted, journal emptied) before exit. test: `sigterm_teardown` (L0 fake platform + L1 kill -TERM + L2 `launchctl bootout`).
- V39: Every local window (prompt, forget, move, result, about, status, settings) loads its own page, whatever other local or SAML windows are open in the GUI, and whichever was opened or closed before. test: `local_windows_load_together` (manual GUI run, 2026-12-08: About, then Forget beside it, both closed, each again, on Ubuntu 24.04; About + Forget together on macOS 27.2; with a prompt window and with a SAML window first: pending T51; T55 2026-12-11: status window beside prompt window, Ubuntu 24.04 KVM + macOS 27.2 mac_jr, real packages, fake OpenVPN Gateway; T60: Settings beside status + prompt windows, Ubuntu 24.04 KVM 2026-12-11 + macOS 27.2 mac_jr 2026-12-12).
- V40: IKEv1 XAuth request repeated in one IKE_SA after charon answered (Gateway re-asks `CPRQ(X_USER X_PWD)`, no `CFG_SET` OK) = Gateway rejected credentials → Tunnel `failed auth_failed`, never `engine_crashed`. test: `xauth_reask_is_auth_failed` (L0 charon log/event fixture).
- V41: openvpn restart whose pushed options change (new `ifconfig`, routes, DNS) never ends Tunnel: no `>FATAL` from tun reopen as `nobody`; Engine respawned (fresh utun), Tunnel `reconnecting` → `up` with new address, routes + DNS re-applied, old ones reverted. test: `pushed_change_on_restart_respawns` (L0 mgmt fixture + L1 openvpn fake pushing new `ifconfig` on reconnect).
- V42: IKE fragmentation is a Profile choice charon gets verbatim (`[ipsec] fragmentation`); FortiClient import keeps the source's choice (`EnableIkeFragmentation = 0` → `no`); IKEv1 Quick Mode with PFS `modp8192` reaches a FortiGate that refuses IKEv1 fragments. test: `ike_fragmentation_setting` (L0 load-conn + importer).
- V43: `connect`: SIGINT at any point after the CLI sends its `connect` request detaches: exit 130, prints the id + disconnect line, sends no `disconnect`; never killed by the signal (handler installed before the first `select!`, not at first poll). test: `ctrl_c_detaches_without_disconnect`, `ctrl_c_while_answering_after_instant_reply_detaches` (L0).
- V44: GUI Settings never hide what needs the user: a prompt always opens its window; a failure of this GUI's own Connect click always reaches the user (status window, else a notification) even with progress window + failure notifications off. test: `settings_never_hide_prompts_or_own_failures` (L0).
- V45: GUI Connect (menu, Settings, status-window Try again, notification Retry, Import Connect now) of a Profile whose Tunnel is live (not `failed`, not `disconnecting`) sends no `connect`, shows no "Connecting" note: opens that Tunnel's status window, which keeps watching it. Daemon `profile_busy` on `connect` (mirror behind) = same: no failure, window points at the live Tunnel. A refused `connect` never replaces a window that watches a live Tunnel. Other connect refusals in plain words, never a wire code (`engine_busy`, `route_overlap`, …). Settings Connect/Disconnect button: after this GUI's click it waits for the state change (max 3 s), then 1 s more before it acts again (a repeat click never undoes a fast connect). test: `connect_with_live_tunnel_opens_its_window`, `connect_refusal_in_plain_words` (L0; Settings button: manual GUI run macOS 27.2 mac_jr 2026-12-12, real clicks: second click 1.1 s, 1.3 s, 1.6 s after Connect ignored, Tunnel stays up).

## §T — tasks

Status: `.` todo · `~` in progress · `x` done. Spikes first; each spike records its fallback outcome in §C via the spec skill.

Order (user 2026-12-10, 2026-12-11, 2026-12-12): T57 T53 T54 T58 T55 T60 T61 T62 T63 T64 T51 T45 T52 T42 T48 T44 T46 T59. `build --next` = first id here with status `.` or `~`; open rows not listed come after, lowest number first. New rows → place them here (spec skill).

Done rows (53: T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20 T21 T22 T23 T24 T25 T26 T27 T28 T29 T30 T31 T32 T33 T34 T35 T36 T37 T38 T39 T40 T41 T43 T47 T49 T50 T53 T54 T55 T56 T57 T58 T59 T60) → [spec/T.done.md](spec/T.done.md).

| id | status | task | cites |
|---|---|---|---|
| T42 | . | Launcher: refused signal/kill (EPERM etc.) = error: logged loud, Engine kept as running (no exit report while it lives), stop retried; L0 test with a child the Daemon may not signal (B26) | V34,V38,I.engine |
| T44 | . | L2 local macOS 27: IPsec (V20, V34 charon, ESP data both ways) + openvpn-as vs L1 images on a Gateway host the Mac under test can reach: pick one (bridged Tart, Linux test box, other); start from `.scratch/t44/` (IKEv2 up, VIP, routes, V20, charon crash passed vs OrbStack container; ESP data and AS not); Gateway pin reverted after kill -9 (V1; L2 fakes are local → pin skipped) | V1,V20,V34,I.ci |
| T46 | . | GUI SAML browser-first: GP own prelogin with browser flag → default browser → `globalprotectcallback:` bound to one open GP SAML prompt (none / several → `?`); Forti `redirect=1` → `http://127.0.0.1:8020/?id=` → `/remote/saml/auth_id` → `SVPNCOOKIE` (Profile flag `?`, GUI-side pin trust `?`; flow from memory, verify vs source/Gateway); Linux argv callback exposure mitigation; fallback = T32 window | V32,I.profile,I.api |
| T45 | . | L0 flake on macOS (pre-T29): `child::tests::swapped_numbers_do_not_clobber` child dies with SIGKILL (wait status 9, no output); 10 of 60 runs at 49d3736, 18 of 60 with T29 changes; 2026-12-06 same signature on `child::tests::fds_reach_child_at_target_numbers` (same `run` helper): 1 failure in 3 full workspace runs, 0 of 40 runs of the module alone → at least 2 tests hit, maybe every test through `run`; seen only in full workspace runs so far (cause unknown; not T43's dash "Bad fd number"); 2026-12-08, helper = `/bin/bash` since T43: both tests failed in the same full workspace run (wait status 9, stdout + stderr empty), 1 of 4 runs → not specific to the shell, both can die together; find cause, no retry/skip | I.ci |
| T48 | . | Linux DNS fallbacks without resolved, under the real unit: direct `/etc/resolv.conf` write survives the file being replaced by rename while a Tunnel is up (restore at stop, other program's edit kept or reported; B40); openresolv refusing a `resolv.conf` without its signature line → clear failure reason; resolvconf Full not exclusive (LAN resolver first on Arch); VM runs via `ci/linux_package_vm.sh` `TK_PKG_DNS` modes + one real reboot | V1,V23,I.os |
| T51 | ~ | GUI follow-ups from the T49/T50 runs (2026-12-08): (a) x 2026-12-08: `xdg-utils` gui `.deb` Recommends + AUR optdepends; no opener → window shows URL; "Website" never clicked on Linux (no pointer input in VM); (b) Linux: SAML window opened before a local window, then local window loads (V39; argued from source only: different data-directory key) → run with a SAML fake that reaches the browser step; (c) macOS: closed local windows stay in the window-server list (off screen, layer 5; 3 closed → 3 entries; WebContent + Networking processes do exit) → find what keeps the `NSWindow`, release it or show it is bounded; (d) x 2026-12-08: cause = BTM disallows identity change without team id → exit 78; guide shows Approve, approve → Daemon up (§C.gui quirks); dev-only | V39,V32,I.os,I.pkg |
| T52 | . | L0 flake (gui): `agent::tests::saml_prompt_without_server_uses_the_form` waited for `Show(p1.2)`, got `Show(p1.1)` first (`agent/tests.rs:504`); hosted l0 ubuntu-24.04-arm, 2026-12-08, 1 failure, passed on re-run and on the run before (same code); likely event-order race in the test rig (an earlier prompt's window event); find cause, no retry/skip | I.ci |
| T61 | . | Auto-update 1/4, macOS GUI + Linux section (§C.gui Auto-update; split user 2026-12-12): Sparkle 2 (≥ 2.10.1, macOS 26 fix) loaded at runtime from `Contents/Frameworks` (no link; absent = dev build → section says updates off); shim under `src/macos_webview/` (V10: one unsafe module); own `SPUUserDriver` → Settings Updates section per `.planning/t55/ui/set-updates*.html` (up to date + Check Now + last check / available + notes + warning naming live Tunnels / Later, Install and Relaunch); feed https only (http localhost under test cfg); `SUEnableAutomaticChecks` on, `SUAllowsAutomaticUpdates` off; Install → record live Profiles → unregister Daemon, wait for teardown (V38; B12: never swap bundle under live Daemon) → Sparkle installs → relaunch → register → reconnect recorded Profiles once; Linux: install source (apt / AUR) + upgrade command + switch "Tell me when a new version is out" (user 2026-12-12: in; GitHub releases API ≤ 1/day, only while on) | V10,V38,I.os,I.pkg |
| T62 | . | Auto-update 2/4, packaging: Sparkle release tarball pinned (version + sha256, cached like Engines); `Sparkle.framework` → `Contents/Frameworks`, XPC services dropped (app not sandboxed), Autoupdate + Updater.app + framework signed inside-out, same leaf + hardened runtime; `build.sh` verify loop + `dmg-check.sh` cover Frameworks; Info.plist `SUFeedURL` = `https://noomz.github.io/tunnelkeeper/appcast.xml` + `SUPublicEDKey` (production key in login keychain, account named via env var, never in tracked files; user 2026-12-12: Claude generates it); `THIRD-PARTY-LICENSES` gains Sparkle (MIT); cask `auto_updates true` | V8,V12,V29,I.pkg,I.ci |
| T63 | . | Auto-update 3/4, appcast: `publish-local.sh <tag> appcast` (release machine only, never CI): dmg at versioned release URL = attested `SHA256SUMS` line → `sign_update` (keychain account from env) → item in gh-pages root `appcast.xml`; dry run unless `TK_PUBLISH=1`; test account refused for real feed; re-run same version + bytes converges (no 2nd enclosure); missing file / digest mismatch / duplicate build → feed unchanged; L0 shell test (stub `sign_update`, local HTTP); docs: 0.1.0 / 0.1.1 lack updater → one manual upgrade (brew) | I.pkg,I.ci |
| T64 | . | Auto-update 4/4, VM run mac_jr: builds n + n+1 with test key + isolated HTTPS feed; checks on / off (off → no appcast GET), Check Now, nothing installs without approval, tampered `edSignature` refused, install with live Tunnel → teardown before swap, Daemon registered from new bundle, Tunnel reconnects; Linux notice on Ubuntu 24.04 VM | V38,I.pkg |

## §B — bugs

Short rows; full cause + fix per bug → [spec/B.md](spec/B.md). New bug: full row there, short row here.

| id | date | cause (short) | refs |
|---|---|---|---|
| B1 | 2026-11-18 | Xcode 27.2 ld breaks proc-macros under `cargo tauri build` | §C.pkg |
| B2 | 2026-11-18 | Tauri deb `.desktop` lacked `%u` → GP callback URL not passed | T35,§C.gui |
| B3 | 2026-11-18 | Linux unit `ProtectSystem=strict` blocked Profile store writes | §C.arch,T35,V17 |
| B4 | 2026-11-30 | `.ovpn` inline block close mismatch hid directives from validation | V15 |
| B5 | 2026-11-30 | Profile cap overflowed Daemon frame after JSON escaping; no disk-error code | §C.api,§C.profile,V17 |
| B6 | 2026-11-30 | Gateway pin move add-first hit `EEXIST` | §C.arch,V1 |
| B7 | 2026-11-30 | `network_changes` subscribed late → early change lost | - |
| B8 | 2026-11-30 | inet6 route into IPv4-only utun refused (`ENETUNREACH`) | §C.arch,V21 |
| B9 | 2026-11-30 | new tun `disable_ipv6=1` → inet6 route `EACCES` | T35,§C.arch,V21 |
| B10 | 2026-11-30 | MSRV broken by `notify-types` 2.3.1 | - |
| B11 | 2026-11-30 | openconnect links OS libiconv → self-contained check failed | §C.engine |
| B12 | 2026-11-30 | macOS Engine copy unlinked after exec → SIGKILL | §C.arch,V12 |
| B13 | 2026-12-01 | charon XAuth reject left Tunnel connecting forever | §C.arch,V3 |
| B14 | 2026-12-01 | transport-failure stop → fresh macOS utun, plan skipped (V23) | §C.arch,V23 |
| B15 | 2026-12-01 | openvpn `Verification Failed` on every AUTH_FAILED → token expiry = auth_failed | §C.engine,V3,V4 |
| B16 | 2026-12-01 | openconnect respawn = fresh utun (B14 again) | §C.arch,§C.engine,V23 |
| B17 | 2026-12-01 | `--servercert sha256:` hashes SPKI, not whole cert | §C.engine,§C.profile,V36 |
| B18 | 2026-12-01 | engine-hook re-opened `/dev/fd` → EACCES after `-U` | §C.engine,V2 |
| B19 | 2026-12-01 | openconnect rules missing: stdin CR/LF, `::/0`, SAML `data:` URL, GP gateway sort | §C.engine,V37 |
| B20 | 2026-12-01 | Forti SAML tunnel trust, GP gateway-stage SAML, fresh-tun signal unspecified | §C.engine,V36,V23 |
| B21 | 2026-12-01 | CA-check line misread as pin failure; `--usergroup` needs pathless URL | §C.engine,V36 |
| B22 | 2026-12-01 | Forti HTML-form 2FA read as login form re-shown | §C.engine,V3 |
| B23 | 2026-12-01 | `daemon run` had no SIGTERM teardown | V38,T41,T26,§C.pkg |
| B24 | 2026-12-01 | test file missed `forbid(unsafe_code)`; local verify skipped CI scripts | T27,V10 |
| B25 | 2026-12-01 | Client silent-answer rule duplicated Daemon guard → good credentials marked stale | V33 |
| B26 | 2026-12-01 | Linux unit lacked CAP_CHOWN + CAP_KILL | §C.arch,T35,V34,V38 |
| B27 | 2026-12-01 | wrong openconnect pin-mismatch line | §C.engine,V3,V36 |
| B28 | 2026-12-02 | macOS pin to uplink's own router → `EADDRNOTAVAIL` | §C.arch,V1 |
| B29 | 2026-12-02 | nothing created the `tunnelkeeper` group on macOS | T33,§C.pkg |
| B30 | 2026-12-03 | SAML window: hooks after first load, navigate in closure, parent-domain cookie | §C.gui,T32,V32 |
| B31 | 2026-12-04 | SMAppService `register` right after own `unregister` → brief EPERM | §C.gui |
| B32 | 2026-12-04 | cask `postflight_steps` `open` sandboxed → LaunchServices error, GUI not started | §C.pkg,T34 |
| B33 | 2026-12-04 | Linux unit `KillMode=control-group` → `systemctl stop` SIGTERMs Engines with Daemon → `engine_crashed` before teardown | §C.arch,§C.test,T35,V38 |
| B34 | 2026-12-04 | postinst enable gate false on first install → unit never started | §C.pkg,T35 |
| B35 | 2026-12-04 | unit `/tmp` read-only → openvpn `--tmp-dir` EROFS | §C.arch,T35 |
| B36 | 2026-12-04 | deb upgrade / reinstall / abort left Daemon down | §C.pkg,T35 |
| B37 | 2026-12-04 | AUR upgrade under running Daemon → V12 refuses Engines | §C.pkg,V12,T35 |
| B38 | 2026-12-04 | resolvconf = systemd shim with resolved stopped → Full Tunnel failed | §C.arch,T35 |
| B39 | 2026-12-04 | resolvconf fallback could not write under `ProtectSystem=strict` | §C.arch,T35 |
| B40 | 2026-12-04 | resolv.conf replaced by rename while Tunnel up → restore fails until next start | §C.arch,T48,V1 |
| B41 | 2026-12-04 | Engine tarball checksum came from the same release as the tarball | §C.pkg,V12,T35 |
| B42 | 2026-12-04 | OrbStack LXC drop-in switched unit sandboxing off in local L1 | §C.test,T41 |
| B43 | 2026-12-05 | Linux local window kept wrong height: hidden WebKitGTK measured narrow, GTK never shrinks a fixed window | §C.gui,T47 |
| B44 | 2026-12-05 | Linux second local window in one GUI process shows "The URL can't be shown" | §C.gui,V39,T49 |
| B45 | 2026-12-10 | IKEv1 XAuth rejected by re-ask (no explicit fail) → `engine_crashed`, not `auth_failed` | §C.arch,V40,T53 |
| B46 | 2026-12-10 | openvpn ping-restart with new pushed `ifconfig` → tun reopen as `nobody` EPERM → Tunnel dies | §C.engine,V41,T54 |
| B47 | 2026-12-10 | IKEv1 Quick Mode (PFS modp8192, 1260 B) split into IKE fragments → FortiGate never answers phase 2 | §C.arch,V42,T57 |
| B48 | 2026-12-11 | CI `macos_package` hung in first `codesign`: `ci/l2/sign.sh` keychain auto-locks after 300 s, build runs longer before signing | §C.pkg,T58 |
| B49 | 2026-12-11 | `ci/l1/run.sh` Engine build fallback stdout landed in `TK_L1_ENGINES` (289 KB) → `Argument list too long` | §C.test,T58 |
| B50 | 2026-12-11 | CLI `connect` killed by Ctrl-C (exit by signal, not 130): tokio `ctrl_c()` installs SIGINT handler at first poll only | V43,T59 |
| B51 | 2026-12-12 | GUI Connect of a Profile with a live Tunnel: status window replaced by "Could not connect" + raw `profile_busy` over the live Tunnel | V45,T60 |
| B52 | 2026-12-12 | Settings header button turned Connect → Disconnect under the pointer after a ~1 s connect; a repeat click disconnected | V45,T60 |
