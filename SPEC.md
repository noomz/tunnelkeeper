# tunnelkeeper — SPEC v1

Source: v1 planning tickets 01–19, ADRs `docs/adr/0001`–`0004`, vocabulary `GLOSSARY.md`. Items marked `?` are not decided by any ticket: `build` picks a value and records it here via the spec skill.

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
- I.ci — workflows: PR (L0, `l1` job, `l2` job on `macos-26` (native fakes), lint (+ `engines_pin_test`, `osv_scan_test` (T37, offline: fixtures + `gh` stub); T36: `release_assets_test`, `release_engine_sources_test`, `release_workflow_test` (yq), `release_licenses_test` (pinned `cargo-about`), `actionlint` (pinned, sha256-checked)), `macos_package` (+ `release_appcast_test`, T63), `linux_package` on `ubuntu-24.04` + `ubuntu-24.04-arm` (T35: maintscripts + apt repo tests, `packaging/linux/build.sh`, `ci/linux_package_test.sh`, artifacts; T36: `release_publish_local_test`), `cargo-deny`, `cargo-audit`, invariant xref), `nightly.yml` (L1 on `ubuntu-24.04-arm`; Debian 13 + Arch KVM via `ci/l1/vm.sh`), `engines`, `release.yml` (T36, §C.pkg Releases: tag `v*` → `check`, `linux`, `common`, `draft`; `workflow_dispatch` from the tag → `finalize` on `macos-26`; actions pinned by commit SHA; not run on GitHub yet), `osv.yml` (T37, §C.pkg Security: weekly + dispatch, `issues: write` on its one job; not run on GitHub yet). L1 Engines: cache → release `engines-<hash>` → build.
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
- V39: Every local window (prompt, forget, move, result, about, status, settings) loads its own page, whatever other local or SAML windows are open in the GUI, and whichever was opened or closed before. test: GUI checklist "Local windows load together" (L4, manual GUI run, 2026-12-08: About, then Forget beside it, both closed, each again, on Ubuntu 24.04; About + Forget together on macOS 27.2; T51 2026-12-13: SAML window first, About + Settings beside it, all closed, each again, SAML again, Ubuntu 24.04 KVM, real packages, Forti SAML fake; T55 2026-12-11: status window beside prompt window, Ubuntu 24.04 KVM + macOS 27.2 VM, real packages, fake OpenVPN Gateway; T60: Settings beside status + prompt windows, Ubuntu 24.04 KVM 2026-12-11 + macOS 27.2 VM 2026-12-12; T67 2026-12-13 (Tauri 2.12.7): SAML window first, About + Settings beside it, macOS 27.2 VM + Ubuntu 24.04 KVM; Linux also all closed, SAML again, About + Settings beside it).
- V40: IKEv1 XAuth request repeated in one IKE_SA after charon answered (Gateway re-asks `CPRQ(X_USER X_PWD)`, no `CFG_SET` OK) = Gateway rejected credentials → Tunnel `failed auth_failed`, never `engine_crashed`. test: `xauth_reask_is_auth_failed` (L0 charon log/event fixture).
- V41: openvpn restart whose pushed options change (new `ifconfig`, routes, DNS) never ends Tunnel: no `>FATAL` from tun reopen as `nobody`; Engine respawned (fresh utun), Tunnel `reconnecting` → `up` with new address, routes + DNS re-applied, old ones reverted. test: `pushed_change_on_restart_respawns` (L0 mgmt fixture + L1 openvpn fake pushing new `ifconfig` on reconnect).
- V42: IKE fragmentation is a Profile choice charon gets verbatim (`[ipsec] fragmentation`); FortiClient import keeps the source's choice (`EnableIkeFragmentation = 0` → `no`); IKEv1 Quick Mode with a large PFS group reaches a FortiGate that refuses IKEv1 fragments. test: `ike_fragmentation_setting` (L0 load-conn + importer).
- V43: `connect`: SIGINT at any point after the CLI sends its `connect` request detaches: exit 130, prints the id + disconnect line, sends no `disconnect`; never killed by the signal (handler installed before the first `select!`, not at first poll). test: `ctrl_c_detaches_without_disconnect`, `ctrl_c_while_answering_after_instant_reply_detaches` (L0).
- V44: GUI Settings never hide what needs the user: a prompt always opens its window; a failure of this GUI's own Connect click always reaches the user (status window, else a notification) even with progress window + failure notifications off. test: `settings_never_hide_prompts_or_own_failures` (L0).
- V45: GUI Connect (menu, Settings, status-window Try again, notification Retry, Import Connect now) of a Profile whose Tunnel is live (not `failed`, not `disconnecting`) sends no `connect`, shows no "Connecting" note: opens that Tunnel's status window, which keeps watching it. Daemon `profile_busy` on `connect` (mirror behind) = same: no failure, window points at the live Tunnel. A refused `connect` never replaces a window that watches a live Tunnel. Other connect refusals in plain words, never a wire code (`engine_busy`, `route_overlap`, …). Settings Connect/Disconnect button: after this GUI's click it waits for the state change (max 3 s), then 1 s more before it acts again (a repeat click never undoes a fast connect). test: `connect_with_live_tunnel_opens_its_window`, `connect_refusal_in_plain_words` (L0; Settings button: manual GUI run macOS 27.2 VM 2026-12-12, real clicks: second click 1.1 s, 1.3 s, 1.6 s after Connect ignored, Tunnel stays up).
- V46: browser SAML (T46): callback (GP `globalprotectcallback:`, Forti `http://127.0.0.1:8020/?id=`) answers only the one SAML prompt this GUI opened the default browser for, while that prompt is open + unexpired; ≤ 1 pending browser login per GUI (other SAML prompt meanwhile → built-in window); unbound callback dropped, length logged only; Linux cold launch with callback in argv → dropped + GUI re-execs without argv; 8020 listener bound only while a Forti browser login is pending, `127.0.0.1` only, closed after first `id`. Every HTTPS request the GUI makes itself to a Gateway (GP prelogin, Forti `auth_id`) follows V36: Profile pin → SPKI SHA-256 match only, no CA fallback; no pin → OS roots. Residual, not checkable: callback origin (any web page or local process can fire one while a login is pending = login-CSRF; browser leg unpinned). test: `browser_callback_binding`, `gui_https_pin_spki` (L0).
- V47: GUI `register` of the Daemon within 30 s (`EPERM_WINDOW`) after any own `unregister` of this process (Repair, Daemon stop before an update) retries code 1 (≤ 10 × 500 ms) before reading it as disallowed. test: `v47_register_retries_after_any_own_unregister` (L0).
- V48: update install failing after GUI quit (Sparkle no relaunch) → app reopened: GUI starts detached watchdog (own process group, outside bundle) at quit for install; waits while this app's installer (`…/Autoupdate <bundle id>`) runs (30 min cap, then nothing: never opens under running install, B12), 10 s for Sparkle's relaunch, then opens app if no GUI of this user runs → normal start registers Daemon + reconnects recorded Profiles; success path unchanged. test: `v48_watchdog_reopens_only_after_the_installer_ends_and_no_gui_runs` (L0).
- V49: GUI "needs input" notification for another Client's prompt only if that prompt is still open 3 s after it appeared (`NOTE_GRACE`); prompt answered or closed sooner (CLI `connect` answering from saved values) → no notification; opened from the menu → none. Own and Daemon-raised prompts unchanged (window). test: `other_clients_prompt_answered_at_once_is_not_announced` (L0).

- V50: One-time REFGW standalone acceptance (T70 only, not recurring L4) requires macOS 27 never provisioned with FortiClient, bundled charon, fresh internal TCP via IPsec + expected DNS, Keychain reconnect, post-reboot connect and disconnect cleanup. `up` alone or quitting the GUI ≠ proof. test: "REFGW standalone acceptance" (L4, docs/l4-refgw.md).
- V51: Engine log lines never carry the username a Tunnel logs in with (charon, openvpn, openconnect redactors hold it per session, beside the secrets). test: `redactor_hides_username` (L0).
- V52: Gateway host pin removed when its last Tunnel stops, also with the Gateway on the uplink subnet (kernel keeps a scoped ARP host route for it beside the pin); remove never reports ok while the pin stays. test: `gateway_pin_onlink_reverted` (L2 local, bridged macOS guest + LAN Gateway: `ci/l2/local.sh --bridged`).
- V53: IKEv1 Aggressive start without `local_id` and with no source address towards the Gateway (wake before the network is back, no route) = transport failure: charon survives, Tunnel → `reconnecting`, retried; never `engine_crashed`. test: `ipsec_without_source_address_retries` (L2).
- V54: Nothing private in what the repo publishes: no scratch, planning or agent folder, no home directory of a real user, no public IP outside the documentation ranges, no tailnet host in any file version, path or message reachable from any ref; built macOS binaries hold no home directory of the build machine. Client and site names cannot be listed in public: private deny list, see `docs/development.md`. test: `public_tree_check` (CI step, all history; `public_tree_check_test` = each kind fails), `package` (CI step: `packaging/macos/build.sh` refuses the app).

## §T — tasks

Status: `.` todo · `~` in progress · `x` done. Spikes first; each spike records its fallback outcome in §C via the spec skill.

Order (REFGW standalone): T69 T71 T72 T70.

Done rows (71: T1–T69, T71–T72) → [spec/T.done.md](spec/T.done.md). Read only for a specific completed task.

| id | status | task | cites |
|---|---|---|---|
| T70 | . | After T69, operator-authorized one-time V50 run per `docs/l4-refgw.md`. Append dated sanitized results to `docs/evidence/refgw-standalone.md`. Coexistence diagnostic only, never gates. `x` requires clean cases pass + `bash ci/invariant_xref.sh`; missing clean evidence or failure → stop. | V2,V3,V5,V6,V12,V19,V20,V22,V23,V33,V35,V42,V50,I.cli,I.profile,I.engine,I.os,I.keychain,I.pkg |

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
| B47 | 2026-12-10 | IKEv1 Quick Mode with a large PFS group split into IKE fragments → a FortiGate may never answer phase 2 | §C.arch,V42,T57 |
| B48 | 2026-12-11 | CI `macos_package` hung in first `codesign`: `ci/l2/sign.sh` keychain auto-locks after 300 s, build runs longer before signing | §C.pkg,T58 |
| B49 | 2026-12-11 | `ci/l1/run.sh` Engine build fallback stdout landed in `TK_L1_ENGINES` (289 KB) → `Argument list too long` | §C.test,T58 |
| B50 | 2026-12-11 | CLI `connect` killed by Ctrl-C (exit by signal, not 130): tokio `ctrl_c()` installs SIGINT handler at first poll only | V43,T59 |
| B51 | 2026-12-12 | GUI Connect of a Profile with a live Tunnel: status window replaced by "Could not connect" + raw `profile_busy` over the live Tunnel | V45,T60 |
| B52 | 2026-12-12 | Settings header button turned Connect → Disconnect under the pointer after a ~1 s connect; a repeat click disconnected | V45,T60 |
| B53 | 2026-12-13 | macOS Forti SAML with IP-literal gateway: wry `cookies_for_url` drops every cookie (`Url::domain()` None) → window never closes | V32,T67,T68 |
| B54 | 2026-12-14 | Restore after failed install re-registered Daemon without B31 retry (unregister done earlier by `stop_daemon`) → EPERM, Daemon left down | V47,T66,§C.gui |
| B55 | 2026-12-14 | install failing after GUI quit (root swap refused) → Sparkle never relaunches → Daemon unregistered, Tunnels down until user opens app | V48,T66,§C.gui |
| B56 | 2026-12-14 | GUI announced another Client's prompt at once → "needs input… Answer it from the menu" for prompts the CLI answered from saved values in ms | V49,§C.gui |
| B57 | 2026-12-14 | GUI agent slept `RETRY` after a Daemon error without serving commands → Settings / menu waited 2–10 s while Daemon down (flaky L0) | §C.gui |
| B58 | 2026-12-18 | Gateway pin leaks on disconnect with Gateway on client LAN: RTM_GET returns scoped ARP clone → ownership check fails → Ok, no delete, journal entry dropped | V1,V23,V52,T72 |
| B59 | 2026-12-18 | charon redactor never held the XAuth/EAP username → charon lines log it in clear (`launchd.log`) | V6,V51,T71 |
| B60 | 2026-12-18 | `docs/l4-refgw.md` named `/var/run/tunnelkeeper/engines/charon` and `daemon.log`; real: `charon.<daemon pid>.<n>`, `launchd.log` | T70 |
| B61 | 2026-12-28 | charon NULL deref in IKEv1 Aggressive without `local_id` when the kernel has no source address (reconnect on wake) → `engine_crashed`, no retry | V4,V34,V53,I.engine |
| B62 | 2026-12-28 | Linux: `resolvconf` that exits before it reads stdin → EPIPE reported instead of its own error, child not reaped | I.os |
| B63 | 2026-12-28 | macOS binaries held source paths of the build machine | V54 |
