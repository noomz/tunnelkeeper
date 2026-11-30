# tunnelkeeper — SPEC v1

Source: wayfinder map `.scratch/v1-spec/map.md` (tickets 01–19), ADRs `docs/adr/0001`–`0004`, vocabulary `GLOSSARY.md`. Items marked `?` are not decided by any ticket: `build` picks a value and records it here via the spec skill.

## §G — goal

Open-source VPN Agent for macOS + Linux. One privileged Daemon owns every Tunnel. CLI + tray/menubar GUI are equal Clients of one Daemon API. Protocols: OpenVPN, GlobalProtect, FortiGate IPsec (IKEv1 Aggressive + PSK + XAuth + Mode Config = anchor case; IKEv2), Forti SSL-VPN (nice-to-have). User installs only tunnelkeeper; Engines ship inside.

## §C — constraints and decisions

### C.scope — scope
- Platforms: macOS Apple Silicon, current (27) + current−1 (26); deployment target 26.0. Linux Ubuntu 24.04, Debian 13, Arch/Omarchy; x86_64 + aarch64 glibc (floor glibc 2.39). No Intel Mac, no musl.
- Out: Windows, iOS, Android; firewall kill-switch (PF anchor / nftables); macOS NetworkExtension; Cisco AnyConnect, WireGuard, generic IKEv2 to non-Forti Gateways; GUI Profile editor; own Rust IKEv1 Engine (post-v1 hedge); CLI-only macOS install, `.pkg`, in-app updater, RPM/Fedora; system-binary Engine override; openfortivpn, openvpn3.
- No boot-time / pre-login connect (needs Daemon secret store, ADR 0003). No always-on-at-boot mode.

### C.engine — Engine per Protocol (ADR 0001 + amendment)
- Wrap, never implement. Spawn, never link. Each Engine = supervised child of Daemon, driven over its control channel.

| Protocol | Engine | control channel |
|---|---|---|
| OpenVPN (community + Access Server) | openvpn2 2.7.9 | management unix socket + `--management-hold` (re-armed each restart → Daemon paces reconnect); macOS `--dev tun --dev-node utunN` (Daemon picks N); `--route-noexec` `--ifconfig-noexec` `--dns-updown disable`; push data = `>LOG` `PUSH_REPLY` (verb ≥3) + VIP in `>STATE` |
| GlobalProtect | openconnect 9.21 `gp` | CLI: `--authenticate` → cookie → `--cookie-on-stdin`; `--script` = `tunnelkeeper engine-hook` |
| Forti SSL-VPN | openconnect 9.21 `fortinet` | same as GP |
| FortiGate IPsec IKEv1 + IKEv2 | strongSwan charon 6.1.0 | VICI |

- T3 spike (hosted macos-26, openvpn 2.7.8/2.7.9; local macOS 27.2.1 26B131, openvpn 2.7.9): utun + `-noexec` usable, Daemon applies addr + routes, data both ways. openvpn 2.7 default `--dns-updown` writes DNS despite `-noexec` → always pass `disable`. `--persist-tun --persist-key` keep utun + Daemon apply across SIGUSR1 under `--user nobody`.
- Only bundled Engines run. Self-contained: link only OS libs dynamically, all else static. OpenSSL 3.5.x LTS shared crypto for all three. Pins in `engines/engines.lock` (version, URL, sha256, upstream signing key per Engine + static dep: OpenSSL, lz4, lzo 2.10, libxml2, zlib).
- strongSwan: one monolithic static charon (`--enable-monolithic --enable-static --disable-shared`, `--enable-ikev1`, `--with-piddir=/var/run/tunnelkeeper`) serves IKEv1 + IKEv2. Plugins: `ikev1 ikev2 openssl nonce random vici socket-default xauth-generic unity eap-identity eap-mschapv2` + `kernel-pfkey kernel-pfroute` (macOS) / `kernel-netlink` (Linux). Not built: `osx-attr resolve attr updown kernel-libipsec pubkey x509 pkcs11 stroke`. Daemon writes root-only 0600 `strongswan.conf` in `/var/run/tunnelkeeper/` each start, passed via `STRONGSWAN_CONF`: `load_modular = no`, plugin list, VICI `unix:///var/run/tunnelkeeper/charon.vici` (0600), `install_routes = no`. charon reads no `ipsec.conf`/`swanctl.conf`/`/etc/strongswan*`.
- IKEv1 countdown: when an upstream release drops IKEv1 → split into frozen IKEv1 charon (backports only, by maintainer) + current IKEv2 charon. Backports impractical → triggers out-of-scope Rust IKEv1 Engine.
- openvpn2: OpenSSL + lz4 + lzo, no pkcs11-helper. openconnect: `--without-gnutls`, static libxml2 + zlib, no libp11/TPM/stoken; switches to GnuTLS only if an OpenSSL gate (§T) fails.
- IKE ports 500/4500 must be free: no other IKE daemon (FortiClient, Sophos Connect charon) may hold them.
- Lock bump PR before each release (latest stable patch/minor). Major Engine bump needs lab pass (§C.test).

### C.arch — Daemon architecture and privilege (ADR 0002)
- One privileged Daemon process. No helper/core split. Trust boundary = Daemon↔Client API. Untrusted input (Gateway HTML, SAML pages, foreign Profile formats) handled only in unprivileged Clients.
- macOS: root LaunchDaemon (label `space.noomz.tunnelkeeper.daemon`) registered via `SMAppService.daemon` from GUI bundle, one System Settings approval; utun; routes via PF_ROUTE; DNS via SCDynamicStore (`OverridePrimary` full, `SupplementalMatchDomains` split).
- Linux: root uid under systemd unit: `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID`, `ProtectSystem=strict`, `ReadWritePaths` = state dir + Profile store `/etc/tunnelkeeper/profiles` + resolv.conf fallback only, `StateDirectory=tunnelkeeper`, `RuntimeDirectory=tunnelkeeper` (`RuntimeDirectoryMode=0750`; strict makes `/run` read-only), `NoNewPrivileges`. tun for userspace Engines, XFRM via charon kernel-netlink, routes via netlink, DNS via systemd-resolved per link (D-Bus `SetLinkDNS`, `revert`) → fallback resolvconf → `resolv.conf`. Coexist with NetworkManager: our devices unmanaged, never write `resolv.conf` while resolved/NM own it. No NM plugin.
- Always on: launchd `RunAtLoad` + `KeepAlive`; systemd enabled + `Restart=on-failure`. No socket activation, no idle exit.
- Engines live and die with Daemon. No reattach. Daemon restart/upgrade drops every Tunnel. On start: read state journal, revert leftovers, start with zero Tunnels.
- Only Daemon applies routes, DNS, VIP. Engine hooks only report. openvpn2 drops privs (`--user/--group`), openconnect `-U`; charon stays root.
- charon: ≤1 instance per strongSwan build; lazy start on first IPsec Tunnel, stop after last; connections loaded/unloaded per Tunnel over VICI. charon crash fails every Tunnel on it → one `engine` event. Two concurrent builds (future) use alternate `charon.port`/`port_nat_t`; if a Gateway rejects that, only one build active at a time.
- Engine crash → Tunnel `failed engine_crashed`, routes/DNS reverted at once. Auto-reconnect with growing backoff only after transport/network failure (unreachable Gateway, DPD timeout, network change). Never after auth failure or unclassified Engine failure. Backoff: 2, 4, 8, 16, 32 s, then 60 s cap, ±20 % jitter; network change resets counter + retries at once. 15 min of failed attempts while a network is up → `failed reconnect_exhausted`, routes/DNS reverted. (T12: transport failure before first `up` also → `reconnecting`, same backoff; unclassified Engine failure → `failed engine_crashed`, no retry; 15 min = network-up time only, network change resets counter + clock.)
- No kill-switch: fail-open-but-clean.
- Tunnels outlive Clients (GUI quit, CLI exit, logout disconnect nothing). Mid-life prompt with no answer before deadline → `failed auth_needed`, no retry. (T13: connect-time prompt too; `notice` timeout fails nothing.)
- Concurrency: ≤1 Tunnel per Profile; ≤1 Full tunnel; Split Tunnels alongside a Full tunnel allowed, admission independent of connect order; split Tunnel overlapping another Tunnel's effective routes or match-domains refused. Overlap = CIDR range / domain-suffix overlap, never string equality. (T12: overlap check skips default routes `0.0.0.0/0` `::/0`, rest of a Full tunnel's routes count; `connect` on Profile with live Tunnel → `profile_busy`, failed Tunnel replaced silently; Profile `routes` make it Full while a Full is live → `full_tunnel_active` at `connect`; Full known only from pushed routes at `configuring` → `failed route_overlap`.) Daemon pins host route to each Gateway via physical interface; on network change the pin moves.
- Paths: socket `/var/run/tunnelkeeper/tunnelkeeper.sock` (0660 `root:tunnelkeeper`). Runtime dir `/var/run/tunnelkeeper` (0750 `root:tunnelkeeper`; Daemon creates it + sets group at start, macOS boot clears it; `charon.vici` + `strongswan.conf` inside stay 0600 root). State + journal dir, persistent (resolv.conf edits survive reboot, V1), 0700 root, journal file `journal` 0600 (T9: JSON lines; header `{"journal":1}`; `{"id":N,"apply":<Applied>}` fsynced before the add (tun: right after create, fd-owned so crash leaks nothing); `{"done":N}` after revert or failed add; torn tail ignored, corrupt line skipped + logged; compact = tmp + fsync + rename + dir fsync; failed revert kept for next start): Linux `/var/lib/tunnelkeeper`, macOS `/Library/Application Support/tunnelkeeper/state`. Logs: Linux stderr → journald (`SyslogIdentifier=tunnelkeeper`, no files); macOS `/Library/Logs/tunnelkeeper/daemon.log`, daily rotation, keep 7 (`tracing-appender`), launchd `StandardOutPath`/`StandardErrorPath` = `/Library/Logs/tunnelkeeper/launchd.log` (pre-init panics). Engine output logged by Daemon under target `engine.<name>`, redacted (V7).

### C.lang — implementation
- Rust stable, `tokio`. One binary `tunnelkeeper`: `daemon run` = launchd/systemd entry; other subcommands = CLI Client, API only, never in-process.
- Native OS APIs (PF_ROUTE socket, SCDynamicStore, utun socket; netlink via `rtnetlink`, resolved via `zbus`). Shelling out (`route`, `scutil`, `ip`, `resolvectl`) only as documented fallback.
- Cargo workspace: `tunnelkeeper` (bin: thin dispatch, Daemon + CLI), `tunnelkeeper-daemon` (lib: Daemon logic, one Engine-adapter module per Engine), `tunnelkeeper-api` (wire types + client), `tunnelkeeper-platform` (OS layer, only crate with `unsafe`), `tunnelkeeper-profile` (TOML schema + validation; Daemon + Clients), `tunnelkeeper-import` (foreign-format parsers; Clients only), `tunnelkeeper-keychain` (keychain/libsecret; Clients only), `tunnelkeeper-gui`. `tunnelkeeper-daemon` never depends on `tunnelkeeper-import` or `tunnelkeeper-keychain` (V14, V35). Crate names final (created by T1). Departs from ticket 15.9 "one shared crate does both": validation shared, parsing of foreign formats split out so the Daemon's dependency graph proves it parses none. Finer splits → build.
- MSRV 1.88: `time` ≥ 0.3.47 + `plist` ≥ 1.10 (RUSTSEC-2026-0009/0194/0195).
- Hooks are subcommands of the signed binary: `tunnelkeeper engine-hook …` (openconnect `--script`; forwards env over private fd, changes nothing), `tunnelkeeper hip-report` (fixed GP HIP report). No shell scripts shipped.

### C.api — Daemon↔Client API (ticket 08 + amendments)
- One Unix socket, root-owned, mode 0660, group `tunnelkeeper`. Newline-delimited JSON. Caller uid from `getpeereid`/`SO_PEERCRED`. Group-wide control: any member sees + controls every Tunnel, answers any prompt.
- Handshake: Client `hello {v:1, caps}` → Daemon `snapshot {api, epoch, seq, conn, uid, tunnels, prompts, profiles}`, `profiles: [{name, valid, protocol?}]` (metadata only; TOML via `profile_get`). Snapshot + subscribe atomic. Unsupported `v` or command before `hello` refused. Bounds: Client→Daemon frame ≤ 1 MiB, Daemon→Client ≤ 4 MiB; per-Client outbound queue 1024 messages; ≤ 64 connections (more → `too_many_clients` + close); no `hello` within 10 s → close. Queue overflow = Client too far behind → dropped, re-attaches + resyncs.
- Requests carry Client-chosen `id` (per connection); reply `{type:"reply", re, ok, error?}` + optional typed fields (T10): `tunnel` (connect), `toml` + `rev` (profile_get), `rev` (profile_put), `profiles` (profile_list), `errors` (profile_validate). `error` = `{code, detail?, errors?}`, `code` ∈ Errors list. Ids of Tunnels/prompts belong to one `epoch`; old-epoch id refused. Ids opaque strings `t<epoch>.<n>` (Tunnel) / `p<epoch>.<n>` (prompt), Clients never parse; `epoch` = counter persisted in state dir, bumped each Daemon start (never repeats; T11: file `epoch` in state dir, decimal + newline, 0600; bumped before socket bind, write = tmp + fsync + rename + dir fsync; missing → 1; unreadable/corrupt → Daemon refuses start, never resets).
- Commands: `connect {profile}` (reply carries Tunnel id at once), `disconnect {tunnel}` (also cancels connecting; only cancel path), `answer {prompt, values}`, `profile_list`, `profile_get {name}` → `{toml, rev}`, `profile_put {name, toml, base_rev?}`, `profile_delete {name, base_rev?}`, `profile_validate {toml}`.
- Events (all Clients, rising `seq` per epoch; gap or new epoch → resync): `tunnel {id, profile, state, engine, gateway?, prompt?, reason?, attempt?, retry_in_s?, profile_outdated?, warnings?}` (`gateway` = Gateway in use, incl. GP's chosen one; `warnings` ⊆ [`dns_unused`]), `tunnel_removed {id, reason}`, `prompt {id, tunnel, kind, fields, login_url?, expires_in_s, requested_by?}`, `prompt_closed {id, outcome: answered|timeout|cancelled, by?}`, `engine {engine, state: started|stopped|crashed, tunnels}`, `profiles_changed {names}`.
- Resync (T10) = reconnect + fresh `hello` → new snapshot. In-flight requests fail `disconnected`, never replayed (`connect`/`answer` not idempotent). Client keeps every past `conn` → own `requested_by` prompts still match after resync. Tunnel event for new id may precede its `connect` reply.
- Tunnel states: `connecting` → `needs_input` → `configuring` → `up`; `up` ⇄ `reauth`; live → `reconnecting` (transport failure, counted attempts, growing backoff); `disconnecting` → `tunnel_removed`; `failed {reason}`, reason ∈ `auth_failed auth_needed engine_crashed unsupported_input route_overlap routes_outside_policy reconnect_exhausted`. Failed Tunnel stays listed until replaced or disconnected. Warning: `dns_unused`.
- Errors: `unsupported_version profile_busy full_tunnel_active route_overlap prompt_closed no_such_tunnel profile_invalid {errors[]} profile_conflict bad_frame bad_request {detail} hello_required stale_epoch no_such_profile no_such_prompt answer_invalid {errors[]} too_many_clients`. Unparseable or oversize frame → reply `re: null`, error `bad_frame`, then close (no `id` to answer). Old-epoch id → `stale_epoch`. Listener rules (T11): JSON object w/o integer `id` that is not `hello` → `bad_frame` + close. Bad-shape `hello` → `bad_frame` + close; `hello.v` ≠ 1 → `unsupported_version` (`re: null`) + close; second `hello` → `bad_request` (`re: null`), conn stays. Strict schema: unknown `type`, key outside the type's allowlist, wrong field type → `bad_request {detail}` (`re` = id), conn stays. Malformed Tunnel/prompt id → `no_such_tunnel`/`no_such_prompt`. Rejected frames never logged; only error kind + size (V7).
- Prompts: broadcast to every Client; first answer passing validation wins atomically, closes prompt for all; late answer → `prompt_closed`. Answer names prompt id. Daemon owns deadline (`expires_in_s` remaining). Deadlines, one tunable table: password/XAuth/PSK/passphrase 120 s, OTP 120 s, SAML 300 s, notice 60 s. Engine/Gateway times out first → that outcome wins, adapter classifies it. Engine drives prompts: variable XAuth rounds, info notices, `unsupported_input` ≠ `auth_failed`. Field types `secret` and/or `one_time`; cert/key = typed secret blob. No `remember` flag, no `forget` command. (T13: valid answer = every field present, no unknown field, no empty value; else `answer_invalid {errors}`, prompt stays open. Id issued + not open → `prompt_closed`; never issued → `no_such_prompt`. ≤1 open prompt per Tunnel; each XAuth round = new id. `prompt_closed` emitted before Tunnel's `failed`/`tunnel_removed`; disconnect, Engine failure/crash, Engine moving on → `cancelled`; Daemon deadline → `timeout`. Non-notice timeout (connect-time too) → `failed auth_needed`; `notice` timeout → `timeout`, Engine told dismissed, Tunnel goes on. `requested_by` = conn of `connect` that made Tunnel, on every prompt incl. mid-life. Request broker cannot represent (SAML w/o `login_url`, non-notice w/o fields, duplicate field names) → `failed unsupported_input`. Snapshot `expires_in_s` = remaining at attach. Broker keeps no answer values; handed to Engine by move.)
- SAML prompt carries `login_url` + one secret `cookie` field (T13), nothing else. Client hosts login or submits cookie obtained otherwise; Client checks scheme, origin, redirects; cookie bound to prompt id.
- `caps` (e.g. `"saml"`) only describe what a Client can host; never grant/deny.
- CLI: `connect` shows only prompts with its own `requested_by`; Ctrl-C detaches, prints Tunnel id + `tunnelkeeper disconnect <id>`.

### C.secret — credentials (ADR 0003, ticket 12, 13)
- Daemon stores no secret on disk: no Engine config/temp file, journal or log holds one. Secrets reach Engines only via channel: VICI `load-shared`; openvpn2 mgmt socket (+ `--management-external-key` or inherited fd for key); openconnect `--passwd-on-stdin` (+ inherited fd `/dev/fd/N` for cert/key). Exact mechanism → build.
- Daemon keeps a Tunnel's reusable answers (password, PSK, cert/key, SAML/portal cookie) in locked memory, zeroed on drop; reused only for that Tunnel's reconnect/re-auth; wiped at `failed`, `tunnel_removed`, Daemon exit. `one_time` never kept. Cached secret rejected → `auth_failed`, no fallback prompt. (T14: store per Tunnel in Daemon, keyed prompt kind + field name, never in Broker. Each secret own page-aligned, page-rounded allocation: `mlock`, Linux `MADV_DONTDUMP`; drop = zero → `munlock` → free; type `LockedBytes` in `tunnelkeeper-platform` (V10). Lock fails → value not kept, one warning, next reconnect prompts. Reuse = Daemon answers Engine prompt itself, no `prompt` event, only while Tunnel `reconnecting`/`reauth` + every field cached; else full prompt broadcast (first connect; cached mixed with `one_time`). Engine re-asks same fields after cached answer, before `configured`/`resumed`, within one Engine session (restart clears) → rejected: wipe, `failed auth_failed`; transport failure ≠ rejection. Wipe on entry to `failed`, on remove/replace, on drop at exit; killed process → OS reclaims, locked pages never swapped. Linux relies on systemd default `LimitMEMLOCK=8M`, no `CAP_IPC_LOCK`. Transit copies (`AnswerValues`, frame buffer) zeroed on drop, best-effort: serde scratch + socket buffers not covered. Engine output redacted against Tunnel's cached values.)
- Reusable secrets + username live in user's login keychain (macOS) / libsecret (Linux), tunnelkeeper's own items, one set per Profile, service `space.noomz.tunnelkeeper.<profile>`. Written by the prompted Client only after Gateway accepts ("Save" on by default; never for `one_time`). Client answers silently when every field saved + not stale. Rejected saved item → marked stale, not deleted; next connect opens window with field blank; replaced once new value works. CLI + GUI share items. `tunnelkeeper forget <profile>` / GUI "Forget saved credentials" delete only caller's items.
- macOS item ACL: `SecAccessCreate` trusting both CLI and GUI binaries (`SecTrustedApplicationCreateFromPath`); if other binary missing, trust self only. Deprecated APIs isolated in macOS keychain module. No data-protection keychain. Dev builds sign with one stable identity (Developer ID proven; self-signed untested).
- No IdP session stored. Never read other apps' secrets (FortiClient `AuthInfo`).

### C.route — routing and DNS (ticket 14)
- Effective routes = pushed routes, replaced by Profile `routes` if set, minus `exclude`. Default route among them → Full tunnel, else Split Tunnel. (T12: minus = CIDR subtraction, remainder as covering prefixes; Full/Split decided before subtraction, so Full stays Full.) Admission checks effective routes.
- IPv4-only Full tunnel: `::/0` routed into Tunnel interface (blackhole), journalled; `ipv6_leak = "allow"` disables. Split Tunnels never touch IPv6.
- Full-tunnel DNS primary by routing (macOS `OverridePrimary`; resolved per-link `~.` + default-route). Split Tunnels' exact match-domains still win.
- Split DNS: domains = pushed split-DNS ∪ Profile `dns_domains`. Empty → install no DNS + `dns_unused` warning. `dns_servers` replaces pushed servers.
- IPsec: after phase 2, every effective route checked against negotiated traffic selectors; any outside → `failed routes_outside_policy` naming them. No silent trim.
- No detection of Gateways that route nothing; importer/docs suggest `routes` for FortiGate IPsec.
- Routes + DNS stay applied during `reconnecting`; reverted on `failed` and at once on `disconnect`.
- `up` only after routes + DNS applied; pushed routes/DNS conflict-checked during `configuring`.

### C.profile — Profiles (ADR 0004, ticket 15)
- One system-wide, root-owned store: `/etc/tunnelkeeper/profiles/` (Linux), `/Library/Application Support/tunnelkeeper/profiles/` (macOS). One TOML file per Profile; file name = Profile name, slug `[a-z0-9-]`. Only Daemon writes (after validation, atomic); root may edit directly. Daemon watches dir (FSEvents/inotify). Unparsable file listed `valid: false`; `connect` → `profile_invalid`. Live Tunnel keeps its connect-time copy; edit → `profile_outdated: true`. No rename command.
- Schema: `version = 1`; `protocol`, `gateway`, `routes`, `exclude`, `dns_servers`, `dns_domains`, `ipv6_leak`, `autoconnect`; exactly one of `[ipsec]` `[openvpn]` `[globalprotect]` `[forti_ssl]`.
  - `[ipsec]`: `ike = "v1"|"v2"`; v1 `mode = "aggressive"|"main"`; `auth = "psk+xauth"` (v1) / `"psk+eap"` (v2); `ike_proposals`, `esp_proposals` required exact lists in strongSwan grammar, sent as-is (no appended defaults), algorithms allowlisted; `local_id` default local IP; `remote_id` default any; optional `dpd_s`, `ike_lifetime_s`, `esp_lifetime_s`.
  - `[openvpn]`: `config = """…"""` filtered against directive allowlist (list `?` → build); refused directives listed, never dropped silently; `tls-auth`/`tls-crypt` keys are Profile data.
  - `[globalprotect]`: `portal`, optional `gateway` pin, `hip = true|false`; optional `server_cert_sha256`.
  - `[forti_ssl]`: `gateway`, optional `realm`, optional `server_cert_sha256`. No trust-on-first-use.
- Forbidden in Profile: secrets, `username`, file paths (CA certs inline PEM), raw Engine options/passthrough, unknown keys.
- Import (unprivileged Client, `tunnelkeeper-import` emitting TOML validated by `tunnelkeeper-profile`; CLI can validate without Daemon; prints resulting TOML): `.ovpn` (community, Access Server user-locked + autologin), FortiClient macOS `vpn.plist` (settings only; IPsec incl. `Phase2Proposals`/`Phase2DHGroup`, SSL), FortiClient XML export. Not `.conf` backup. Inline key/cert + username offered for importing user's keychain. GP: `tunnelkeeper profile add <name> --protocol globalprotect --portal <url>`.
- `autoconnect = true`: GUI connects at login (silent keychain answers, prompts only OTP/SAML). Daemon + CLI ignore it.

### C.gui — GUI (ticket 09 + amendments)
- Tauri 2, Rust, one codebase, reuses `tunnelkeeper-api`. Separate per-user program: macOS menubar-only app (`ActivationPolicy::Accessory`), Linux `tunnelkeeper-gui`. Started at login (macOS `SMAppService.mainApp`/login item; Linux `/etc/xdg/autostart`), on by default, user can turn off. Daemon never launches GUI.
- Scope: menu of Profiles with connect/disconnect + Tunnel state; icon for any-up / connecting / needs-input; prompt windows from typed fields; SAML login; notifications for up, dropped, reconnecting, failed; settings = "Start at login" only; "Forget saved credentials"; "Install command-line tool". No log viewer, editor, settings window.
- Prompt focus: window takes focus only if `requested_by` = GUI's own connection or Daemon-raised (re-auth, reconnect); else menu badge + notification.
- SAML: default browser first when Gateway supports a browser flow (Forti localhost redirect / `UseExternalBrowser`; GP `globalprotectcallback:`). Fallback / user choice: built-in window — fresh non-persistent data store per login, no JS bridge, https-only (except Gateway's final redirect), closes after cookie submit. Native WebKit hooks via `with_webview`: macOS `WKNavigationDelegate` responses + `WKHTTPCookieStore`; Linux `decide-policy` RESPONSE + `WebKitCookieManager`. Reads GP `prelogin-cookie`/`portal-userauthcookie`/`saml-username` (headers or HTML-comment form) and Forti `SVPNCOOKIE`. `gpauth` (GPL-3.0) reference only, no code copied.
- Linux tray: StatusNotifierItem/AppIndicator only, menu-only interaction. Stock Debian 13 GNOME needs AppIndicator extension (documented). Swap to `ksni` allowed.
- macOS: app runs only from `/Applications` (offers to move itself). Daemon health = socket connect, never `SMAppService.status`. Socket unreachable + app not at registered path → guide unregister → register → approve. `SMAppService` via Rust FFI (objc2 or Swift shim).
- T4 spike (local macOS 27.2.1 26B131, Developer ID + hardened runtime, not notarized): pass. `objc2-service-management` 0.3 in `tunnelkeeper-platform::macos_service` (unsafe stays there, V10). App launched via LaunchServices (`open`) registers `SMAppService.daemon` → after approval launchd runs `BundleProgram` CLI (signing id `space.noomz.tunnelkeeper.cli`, same team) as root; `launchctl print` shows `program identifier` + `parent bundle identifier`, no abs path. `mainApp` register → login item `Enabled`. Bundle runs as `UIElement`.
- SMAppService quirks: never-registered daemon status = `NotFound`, not `NotRegistered`. BTM keeps item disposition across unregister/register; item left disallowed → `register` fails EPERM (code 1), not `RequiresApproval` → T33 guide treats register error 1 as "open Login Items". Hosted CI cannot approve → `ci/macos_smappservice_probe.sh` local only.
- T5 spike (local macOS 27.2.1 ad-hoc signed; Linux Arch + sway Wayland on the Linux test box; URLs sent by `open`/`xdg-open`, not browser click): pass → GP browser-first flow kept. `tauri-plugin-deep-link` 2.4 (`plugins.deep-link.desktop.schemes`) → bundler writes `CFBundleURLTypes` (macOS) + `.desktop` `MimeType=x-scheme-handler/globalprotectcallback` (Linux). macOS: URL cold-launches app → `on_open_url`; next URL → same instance; LaunchServices picks `/Applications/Tunnelkeeper.app` even with GlobalProtect.app installed (claims no scheme). Linux: cold launch → URL in argv, read via `get_current()` in setup; next URL → `tauri-plugin-single-instance` (`deep-link` feature, D-Bus) hands it to running GUI, second process exits. Untested: macOS 26, Developer ID/notarized, Ubuntu 24.04 GNOME, Debian 13, Hyprland.
- Linux desktop entry in every package (`.deb`, AUR, tarball) ! `Exec=… %u` + `MimeType=x-scheme-handler/globalprotectcallback`; `.deb` uses `linux/main.desktop` template (B2). Probes `ci/macos_deeplink_probe.sh`, `ci/linux_deeplink_probe.sh` local only (need desktop session; `xdg-open` on generic desktop blocks until handler exits → probe backgrounds it).
- GP callback payload = prelogin cookie. Linux passes it in argv → readable in `/proc/<pid>/cmdline` of `xdg-open` + GUI by other local users; cold-launched GUI keeps it for its lifetime. T32 treats it as exposed (mitigation `?`, e.g. re-exec without argv). GUI logs callback length only, never payload.

### C.pkg — packaging and distribution (ticket 16, 17, 18)
- Identifiers (frozen from first signed release): GUI bundle `space.noomz.tunnelkeeper`; CLI/Daemon signing id `space.noomz.tunnelkeeper.cli`; launchd label + plist `space.noomz.tunnelkeeper.daemon`; Engines `space.noomz.tunnelkeeper.engine.<name>`; keychain service `space.noomz.tunnelkeeper.<profile>`.
- macOS: one notarized, stapled `.dmg` with `Tunnelkeeper.app`; `Contents/MacOS/tunnelkeeper` (CLI/Daemon), `Contents/Library/LaunchDaemons/space.noomz.tunnelkeeper.daemon.plist` (`BundleProgram`, `ProgramArguments [tunnelkeeper, daemon, run]`, `AssociatedBundleIdentifiers`, RunAtLoad + KeepAlive), `Contents/Helpers/{openvpn,openconnect,charon}`. Signing inside-out, Developer ID, `--options runtime --timestamp`, no `--deep`, Engines no entitlements. Homebrew cask installs same `.dmg`; CLI on PATH only by symlink (cask `binary` or GUI item → `/usr/local/bin/tunnelkeeper`). Updates: `brew upgrade` or manual. No in-app update check.
- macOS uninstall (GUI item, `tunnelkeeper uninstall`, cask `uninstall`): Daemon tears down Tunnels, reverts journal, then unregistered. Keeps Profiles + keychain items. Cask `zap` removes Profile store + logs. Keychain items never auto-deleted; docs explain removal.
- Linux: `.deb` amd64 + arm64 built on Ubuntu 24.04 (also Debian 13), split `tunnelkeeper` (Daemon + CLI + Engines in `/usr/libexec/tunnelkeeper/`, no GUI libs) / `tunnelkeeper-gui`; signed static apt repo (own GPG key). AUR `tunnelkeeper-bin` split package from release tarballs. `postinst` creates `tunnelkeeper` group, adds nobody; CLI/GUI print exact `usermod -aG` when membership missing. Unit enabled + started on install; `prerm` stops it (Daemon reverts journal on stop); `purge` removes Profile store.
- Releases on GitHub Releases: `.dmg`, `.deb`s, Linux tarballs, Engine + static-dep source tarballs, patches, build scripts, `THIRD-PARTY-LICENSES`, `SHA256SUMS`; GitHub artifact attestations (Sigstore).
- Engines CI: separate `engines` workflow on `macos-26`, `ubuntu-24.04` + `ubuntu-24.04-arm` (in `ubuntu:24.04` container); bundle `engines-<hash>` keyed by hash(lock + patches + scripts) holds binaries, sources, patches, scripts, licence fragment. Product release uses a named bundle, never rebuilds. Reproducibility best effort (`SOURCE_DATE_EPOCH`), not a gate.
- Bundle main binary `tunnelkeeper-gui` (Tauri `mainBinaryName`): `Tunnelkeeper` collides with `tunnelkeeper` CLI on case-insensitive APFS. CLI + plist placed by `bundle.macOS.files`; Tauri signing off (`--no-sign`), inside-out re-sign after.
- Xcode 27.2 `ld-27106.1` + `MACOSX_DEPLOYMENT_TARGET` ≥ 15.0 (11.0 ok) → proc-macro dylibs unloadable ("mis-aligned LINKEDIT string pool"); `tauri build` exports it. Build: plain `cargo build` then `cargo tauri bundle`; binary keeps `minos 26.0`. T34 picks final recipe (B1).
- Security: weekly OSV/advisory scan over `engines.lock` → issue on hit. High/Critical CVE in shipped Engine/dep → patch release within 7 days, best effort.

### C.lic — licence (ticket 10)
- Own code `MIT OR Apache-2.0`. Engines = mere aggregation (openvpn2 GPLv2+OpenSSL exception, strongSwan GPLv2+ +OpenSSL exception, openconnect LGPL-2.1). Source duty met by shipping sources with each release; no written offer.
- `cargo-deny` allowlist: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, CC0-1.0, Unicode-3.0, Unicode-DFS-2016, CDLA-Permissive-2.0, MPL-2.0. All else denied; exceptions per crate in `deny.toml` with reason. Sources crates.io only; git dep needs explicit entry.
- DCO `Signed-off-by`, inbound = outbound, no CLA.
- Vendor names descriptive only; README + app carry non-affiliation note (Fortinet, Palo Alto Networks, OpenVPN Inc.); no vendor logos or look-alike branding.
- Repo never holds KWI credentials, Gateway addresses, Developer ID identity/team details, notarytool profile secrets.

### C.test — test levels L0–L4 (ticket 19; ticket calls them T0–T4, renamed to avoid clash with §T ids)
- L0 every PR, no root: unit + Daemon state-machine tests on in-memory platform fake + scripted fake Engines (openvpn mgmt, VICI, openconnect hook). Runners `macos-26`, `ubuntu-24.04` x64 + arm64.
- L1 every PR, root, Linux `ubuntu-24.04` x64: real bundled Engines vs CI fakes (OpenVPN community + `openvpn/openvpn-as` containers, libreswan IKEv1 Aggressive+XAuth+Mode Config responder, strongSwan IKEv2 responder, openconnect `fake-gp-server.py` + `fake-fortinet-server.py`); one netns per test. Nightly: `ubuntu-24.04-arm`, Debian 13 + Arch in KVM VMs.
- L2 every PR, root, hosted `macos-26`: same suite. macOS 27: local per-release script (maintainer Mac or Tart VM) until GitHub ships `macos-27`. Runner labels pinned, never `-latest`.
- L3 optional, manual, not a release gate: real FortiGate with paid/NFR licence when one exists — IKEv1 Aggressive+XAuth, IKEv2 `psk+eap`, Forti SSL + DTLS. None today (T6 fail, 2026-11-18): FortiOS 8.0.2 build0251 eval licence = "low encryption operation only" (product UI; 8.0.2 docs omit it), qemu/KVM trial activation refused (`Invalid serial number`); SSL-VPN tunnel mode gone ≥7.6.3. Coverage meanwhile: IKEv1 = L1 libreswan fake + L4 KWI; IKEv2 `psk+eap` = L1 strongSwan responder only; Forti SSL = L1 `fake-fortinet-server.py` auth-only.
- L4 manual per release: one clean KWI acceptance run on macOS 27 with **bundled** charon (dedicated test user, agreed window, no failed-credential tests) + manual GUI checklist (macOS 27 + Omarchy).
- Gates: normal release = L0–L2 green (incl. nightly) + L4. CVE release = L0–L2 (+L4 if charon changed). Any charon change incl. backport = L0–L2 + L4. Major openconnect/openvpn2/OpenSSL bump = L0–L2 (+L4 if charon; + affected L3 items when an L3 lab exists). Minor/patch = L0–L2.
- No lab for GP tunnel stage (HTTPS + ESP), Forti SSL tunnel + DTLS, FortiGate IKEv2: ship labelled "GP: tunnel unverified", "Forti SSL: tunnel unverified", "FortiGate IKEv2: unverified" until first real-Gateway community report (or L3 lab), which then joins L4.

## §I — interfaces

- I.cli — `tunnelkeeper` subcommands: `daemon run`; `connect <profile>`; `disconnect <tunnel-id>`; `status [--json]` (table `ID PROFILE STATE DETAIL`, DETAIL = reason, retry/attempt, prompt kind, warnings; `--json` = snapshot `tunnels` array; Daemon unreachable → non-zero exit + hint); `profile list|show <name>|add|edit|delete|validate|import <file> [--name N] [--print]` (`show` prints TOML; `import` validates locally then `profile_put`, `--print` prints TOML only, no Daemon); `forget <profile>`; `uninstall`; internal `engine-hook …`, `hip-report`. Missing group → print `usermod -aG`. Socket unreachable on macOS → "open Tunnelkeeper.app".
- I.api — Unix socket, JSON lines, messages per §C.api. Rust types + client in `tunnelkeeper-api`.
- I.profile — TOML schema per §C.profile; store paths per OS.
- I.import — `.ovpn`, FortiClient `vpn.plist`, FortiClient XML → Profile TOML (stdout) + keychain offers.
- I.keychain — macOS login keychain generic-password items / libsecret items, service `space.noomz.tunnelkeeper.<profile>`, fields PSK, username, password, cert/key ?; stale marker representation `?`.
- I.engine — openvpn2 mgmt socket; charon VICI at `unix:///var/run/tunnelkeeper/charon.vici` + `STRONGSWAN_CONF`; openconnect CLI flags + `engine-hook` env over private fd.
- I.os — macOS: `SMAppService` daemon + mainApp, launchd plist, utun, PF_ROUTE, SCDynamicStore. Linux: systemd unit, `tunnelkeeper` group, `/dev/net/tun`, netlink, resolved D-Bus, NM unmanaged, `/etc/xdg/autostart` entry.
- I.pkg — `.dmg`, Homebrew cask, `.deb` × 2 × 2 arch, apt repo, AUR `tunnelkeeper-bin`, GitHub Release assets.
- I.ci — workflows: PR (L0, L1, L2, lint, `cargo-deny`, `cargo-audit`, invariant xref), nightly, `engines`, release, weekly OSV scan.
- I.ids — frozen identifiers per §C.pkg.

## §V — invariants

Each invariant names its test (automated) or checklist item (manual). V30 enforces the mapping.

- V1: After Daemon start, nothing it applied in an earlier run (route, DNS entry, interface, IPv6 blackhole, Gateway host pin) remains; Tunnels = 0. test: `journal_cleanup_after_kill9` (L1/L2: kill -9 mid-Tunnel, restart, routes + DNS clean).
- V2: Only Daemon applies routes, DNS, VIP. Engines run with route/DNS side effects off (openvpn `-noexec` + `--dns-updown disable`, charon `install_routes = no` + no DNS/route plugins, openconnect `--script` = `engine-hook` that only forwards). test: `engines_apply_nothing` (L1: Engine up with Daemon apply stubbed → no route/DNS change).
- V3: Never auto-retry after `auth_failed` or unclassified Engine failure; exactly one attempt. test: `no_retry_after_auth_failure` (fake rejects once).
- V4: Reconnect with backoff only after transport/network failure. test: `reconnect_only_on_transport_failure` (L0).
- V5: No secret on disk: no Engine config/temp file, journal, log or Profile holds one. test: `no_secrets_on_disk` (L1: grep every Daemon-written file for injected values).
- V6: Secrets never in events, replies, journal, logs. test: `no_secrets_in_wire_or_logs` (L0).
- V7: `one_time` values never retained after use; reusable answers in locked, zeroizing memory, wiped at `failed`/`tunnel_removed`/exit. test: `secret_lifetime` (L0).
- V8: Our binaries never link GPL code (static or dynamic). test: `cargo_deny_licences` + `binary_link_check` (Mach-O/ELF deps; skips `Contents/Helpers`, `/usr/libexec/tunnelkeeper`).
- V9: Rust deps only from crates.io unless listed in `deny.toml`. test: `cargo_deny_sources`.
- V10: `#![forbid(unsafe_code)]` in every crate except `tunnelkeeper-platform`. test: `forbid_unsafe_check` (CI lint).
- V11: Platform layer behind a trait with an in-memory fake; whole Daemon runs unprivileged in tests. test: `daemon_runs_on_fake_platform` (L0).
- V12: Daemon spawns only bundled Engines found relative to its own executable, never via PATH, and only after code-signature check (team + identifier on macOS; check on Linux `?`). test: `refuse_unsigned_engine`.
- V13: charon build produces no plugin `.so`. test: `charon_no_shared_objects` (engines CI).
- V14: Daemon never parses HTML or foreign formats (`.ovpn` import, plist, XML); only Profiles TOML, API messages, Engine control channels, own state journal. test: `daemon_crate_graph` (CI: `cargo tree -p tunnelkeeper-daemon` contains no `tunnelkeeper-import`, no HTML/plist/XML parser crate).
- V15: Profile holds no secret, no `username`, no file path, no raw Engine option; unknown key → `profile_invalid`; `.ovpn` directive outside allowlist → refused + listed. test: `profile_validation_rejects` (L0).
- V16: IPsec proposals sent exactly as Profile lists, no appended defaults. test: `ipsec_exact_proposals` (L0 VICI fake).
- V17: Only Daemon writes the Profile store, after validation, atomically; `base_rev` mismatch → `profile_conflict`. test: `profile_store_writes` (L0).
- V18: Admission: ≤1 Tunnel/Profile, ≤1 Full tunnel, split overlap refused; overlap = CIDR / domain-suffix overlap, never string equality; independent of connect order. test: `admission_rules` (L0).
- V19: Tunnel reports `up` only after routes + DNS applied. test: `up_after_apply` (L0).
- V20: IPsec effective route outside negotiated traffic selectors → `failed routes_outside_policy`, no trim. test: `routes_outside_policy` (L0 + L1).
- V21: IPv4-only Full tunnel blackholes `::/0` unless `ipv6_leak = "allow"`; Split Tunnels never touch IPv6. test: `ipv6_blackhole` (L1).
- V22: Split Tunnel with empty match-domain set installs no DNS and carries `dns_unused`. test: `split_dns_unused` (L0).
- V23: Routes + DNS stay applied while `reconnecting`; reverted on `failed` and on `disconnect`. test: `reconnect_holds_routes` (L0 + L1).
- V24: Closing a Client socket never cancels or disconnects a Tunnel. test: `socket_close_no_cancel` (L0).
- V25: Prompt: first valid answer wins atomically; later answers → `prompt_closed`; answer bound to prompt id. test: `prompt_first_answer_wins` (L0).
- V26: Ids from an earlier epoch refused; events `seq` strictly rising within epoch; snapshot + subscribe atomic. test: `epoch_seq_rules` (L0).
- V27: `caps` never change what a Client may do; authorization = socket group + peer uid only. test: `caps_grant_nothing` (L0).
- V28: Daemon health on macOS judged by socket connect, never `SMAppService.status`. test: GUI checklist item "approval + moved bundle" (L4) + view-model test `health_by_socket` (L0).
- V29: Frozen identifiers (§C.pkg) unchanged. test: `identifier_freeze_check` (CI compares bundle/plist/codesign ids to list).
- V30: Every §V id maps to a named test or checklist item. test: `invariant_xref` (CI fails on unmapped id).
- V31: Daemon never stores one-time answers for replay; mid-life prompt unanswered by deadline → `failed auth_needed`, no retry. test: `unanswered_prompt_fails` (L0).
- V32: SAML built-in window: non-persistent data store, no JS bridge, https-only except final Gateway redirect; Client checks scheme/origin/redirects; Daemon receives cookie only. test: GUI checklist "SAML window" (L4) + `saml_url_checks` (L0).
- V33: Keychain items written only after Gateway accepts; rejected saved item marked stale, not deleted; `one_time` never saved. test: `keychain_save_rules` (L0 with fake store).
- V34: Engine crash → its Tunnel(s) `failed engine_crashed` and routes/DNS reverted at once; charon crash → one `engine` event listing all its Tunnels. test: `engine_crash_cleanup` (L0 + L1).
- V35: Daemon never touches user-session secret stores (keychain, libsecret). test: `daemon_crate_graph` (CI: `cargo tree -p tunnelkeeper-daemon` contains no `tunnelkeeper-keychain`, no keychain/libsecret crate).

## §T — tasks

Status: `.` todo · `~` in progress · `x` done. Spikes first; each spike records its fallback outcome in §C via the spec skill.

| id | status | task | cites |
|---|---|---|---|
| T1 | x | Cargo workspace (crates per §C.lang) + `daemon_crate_graph` check; CI lint: fmt, clippy, `forbid(unsafe_code)` check, `cargo-deny` (licences + sources), `cargo-audit`; DCO check | V8,V9,V10,V14,V35,I.ci |
| T2 | x | Spike: first CI job probes hosted `macos-26` root utun + PF_ROUTE + SCDynamicStore. Fail → L2 tier on 26 moves to local Tart VM, hosted runs L0 only | I.ci,I.os |
| T3 | x | Spike: utun usable with openvpn2 `--route-noexec`/`--ifconfig-noexec` on macOS | V2,I.engine |
| T4 | x | Spike: `SMAppService` daemon + mainApp from Rust (objc2 or Swift shim) in a Tauri bundle | I.os |
| T5 | x | Spike: register `globalprotectcallback:` scheme from Tauri on macOS + Linux. Fail → built-in window only for GP | I.os |
| T6 | x | Spike (manual): FortiGate-VM eval licence allows IKEv1 Aggressive+XAuth dial-up. Fail → L3 tier = libreswan fake + KWI for IKEv1, Forti SSL auth-only | I.ci |
| T7 | x | Decide + record `?` values: socket path, state/journal dir, log location, frame/queue bounds, prompt deadlines, backoff schedule, crate names, `status` CLI shape, snapshot/tunnel field names marked `?` | I.api,I.cli |
| T8 | x | Platform trait (tun/utun, routes, DNS, interfaces) + in-memory fake | V11,I.os |
| T9 | x | State journal: record every apply; revert all on start and on stop | V1,V2 |
| T10 | x | `tunnelkeeper-api`: wire types, hello/snapshot, events with epoch/seq, typed errors, Rust client with resync | V26,V27,I.api |
| T11 | x | Daemon socket listener: root 0660 group socket, peer creds, schema validation, frame + queue bounds, slow-Client drop | V24,V27,I.api |
| T12 | x | Tunnel state machine + failure classification + backoff + admission (effective routes, CIDR/suffix overlap) | V3,V4,V18,V19,V31,V34 |
| T13 | x | Prompt broker: broadcast, first-answer-wins, deadlines, `requested_by`, `unsupported_input` | V25,V31,I.api |
| T14 | x | Secret store in Daemon: locked zeroizing memory per Tunnel, wipe rules, redaction in logs/events | V5,V6,V7 |
| T15 | . | `tunnelkeeper-profile`: TOML schema v1, validation, IPsec algorithm allowlist, `.ovpn` directive allowlist | V15,V16,I.profile |
| T16 | . | Daemon Profile store: root dir, watch + reload, `profile_*` API, rev/`base_rev`, `profiles_changed`, `profile_outdated`, `profile_busy` on delete | V17,I.api,I.profile |
| T17 | . | `tunnelkeeper-import` (Clients only): `.ovpn`, FortiClient `vpn.plist`, FortiClient XML; keychain offers for key/cert/username | V14,V15,I.import |
| T18 | . | macOS platform impl: utun socket, PF_ROUTE, SCDynamicStore (`OverridePrimary`, `SupplementalMatchDomains`), Gateway host pin + move on network change | V2,V10,I.os |
| T19 | . | Linux platform impl: tun, netlink routes, resolved D-Bus per link (`~.`, match-domains), resolvconf/resolv.conf fallback, NM unmanaged | V2,I.os |
| T20 | . | Routing/DNS semantics: effective routes, full vs split, IPv6 blackhole, `dns_unused`, hold during reconnect | V19,V21,V22,V23 |
| T21 | . | `engines/`: `engines.lock`, `build.sh` + patches for strongSwan, openvpn2, openconnect, OpenSSL + static deps; `engines` workflow, hashed bundle, no-`.so` check, licence fragment | V13,I.ci |
| T22 | . | Engine launcher: locate relative to own exe, signature check, spawn as child, crash detection | V12,V34 |
| T23 | . | charon adapter: per-start `strongswan.conf` + `STRONGSWAN_CONF`, lazy start/stop, VICI load-conn/load-shared, VIP/DNS from events, traffic-selector check | V2,V5,V16,V20,V34,I.engine |
| T24 | . | openvpn2 adapter: mgmt socket, `-noexec`, push data, auth via mgmt, key via external-key/fd, priv drop | V2,V5,I.engine |
| T25 | . | openconnect adapter: `--authenticate` → cookie → `--cookie-on-stdin`, `--passwd-on-stdin`, cert fd, `-U`, `engine-hook` + `hip-report` subcommands, GP gateway report | V2,V5,I.engine |
| T26 | . | CLI Client: connect (own prompts, Ctrl-C detach), disconnect, status, profile cmds incl. visudo-style `edit` and GP `add`, forget, uninstall, group hint | V24,I.cli |
| T27 | . | `tunnelkeeper-keychain` (Clients only): macOS SecAccess ACL trusting CLI + GUI; libsecret; save-after-accept, stale marking, silent answer | V33,V35,I.keychain |
| T28 | . | L1 harness: Linux netns per test + fakes (OpenVPN containers, libreswan IKEv1, strongSwan IKEv2, openconnect fake servers); nightly arm + Debian 13 + Arch KVM | V1,V3,V5,V21,V23,I.ci |
| T29 | . | L2 harness: hosted `macos-26` + local macOS 27 script (maintainer Mac / Tart) | V1,V5,I.ci |
| T30 | . | Invariant xref check: every V id → named test/checklist item | V30 |
| T31 | . | GUI (Tauri): tray/menubar menu, icon states, notifications, prompt windows, focus rules, Start at login, Forget, view-model L0 tests | V28,I.api |
| T32 | . | GUI SAML: browser-first flows, locked-down built-in window, WebKit hooks (GP headers, Forti `SVPNCOOKIE`) on macOS + Linux | V32 |
| T33 | . | GUI macOS lifecycle: `SMAppService` register + approval guide, socket health, `/Applications` move, Install CLI symlink | V28,I.os |
| T34 | . | macOS packaging: bundle layout, inside-out signing, frozen ids, notarized `.dmg`, cask (`binary`, `uninstall`, `zap`) | V12,V29,I.pkg |
| T35 | . | Linux packaging: `.deb` split, hardened systemd unit, group postinst, prerm/purge, xdg autostart, signed apt repo, AUR `-bin` | I.pkg,I.os |
| T36 | . | Release workflow: GitHub Release assets, `SHA256SUMS`, attestations, `THIRD-PARTY-LICENSES`, Engine sources, binary link check | V8,V29,I.pkg |
| T37 | . | Weekly OSV/advisory scan over `engines.lock` → issue | I.ci |
| T38 | . | Gate openconnect OpenSSL backend: fake servers (L1); Forti SSL DTLS unverified until L3 lab or first user report. Fail → GnuTLS build | I.engine |
| T39 | . | Optional L3 checklist doc (real FortiGate: IKEv1, IKEv2 `psk+eap`, Forti SSL DTLS) + L4 KWI runbook with bundled charon + GUI manual checklist | V28,V32,I.ci |
| T40 | . | Docs: README (non-affiliation, unverified labels: GP tunnel, Forti SSL tunnel, FortiGate IKEv2), AppIndicator on Debian GNOME, keychain item removal, `routes` hint for FortiGate IPsec, dev signing identity | I.cli |

## §B — bugs

| id | date | cause | fix |
|---|---|---|---|
| B1 | 2026-11-18 | `cargo tauri build` exports `MACOSX_DEPLOYMENT_TARGET`; Xcode 27.2 ld (≥15.0) writes unloadable proc-macro dylibs → E0463 "can't find crate" | build with plain cargo, then `cargo tauri bundle` (§C.pkg); no invariant (toolchain, not our code) |
| B2 | 2026-11-18 | Tauri default deb `.desktop` template writes `Exec=tunnelkeeper-gui` without `%u` → launcher need not pass `globalprotectcallback:` URL to GUI | custom `linux/main.desktop` (`Exec={{exec}} %u`), L0 `linux_desktop_template_passes_url`; T35 carries rule to AUR + tarball (§C.gui); no invariant |
| B3 | 2026-11-18 | Spec: unit `ProtectSystem=strict` makes `/etc` read-only, `ReadWritePaths` lacked Profile store → Daemon `profile_put` to `/etc/tunnelkeeper/profiles` fails on Linux (V17) | add store to `ReadWritePaths` (§C.arch); T35 L1 install test `profile_put` under real unit; no new invariant (V17 covers write) |
