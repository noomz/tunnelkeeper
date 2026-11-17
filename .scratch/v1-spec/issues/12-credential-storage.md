# Credential storage and secret flows

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Blocked by: 08
Assignee: noomz

## Question

Given that the Daemon cannot read user-session secret stores ("Daemon architecture and privilege model", point 8), where does each kind of secret live and how does it reach the Engine? The kinds are PSK, XAuth/OpenVPN passwords, OTP, the SAML/portal cookie, and client certs/keys. The options are a per-user keychain/libsecret read by a Client and handed over at connect, or a Daemon-owned store (macOS System keychain, a root-owned file or the Linux kernel keyring). Also: may the Daemon cache a reusable secret in memory for mid-life re-auth, and for how long?

Context from "Daemon ↔ Client API": prompt fields are typed `secret` and/or `one_time`. The API reserves an optional `remember` flag on `answer` and a `forget` command; this ticket decides what they mean. Until then the Daemon re-prompts for every secret after a reconnect. Secrets never appear in events, replies, the journal or logs.

Context from "GUI toolkit: native vs. cross-platform": the GUI's SAML window uses a fresh, non-persistent web data store for each login, so the user does IdP sign-in and MFA every time. Decide here whether an IdP session (web cookies) may persist, where, and for how long. Also decide whether a Client (CLI or GUI) may answer a prompt from a per-user keychain/libsecret entry without showing a window.

## Answer

Decided on 2026-11-17 by grilling. A click-through mock helped the discussion: https://claude.ai/artifact/KFNe8RnGYHu8MRC3PU92Hw. The user accepted every recommendation. Rationale for 1 and 7: [ADR 0003](../../../docs/adr/0003-no-daemon-secret-store.md).

**Where secrets live**
1. **The Daemon stores no secrets on disk.** Reusable secrets (XAuth, OpenVPN and GlobalProtect passwords, the PSK, a client cert/key) live in the user's own login keychain (macOS) or libsecret (Linux). A Client reads them there and hands them over with `answer`. A cert/key travels as a typed secret blob, never as a file path. OTPs are never stored. Consequence: nothing can connect without a logged-in Client, so there is no boot-time or pre-login connect in v1. A Daemon-owned store (TPM-sealed `systemd-creds` on Linux, the System keychain or a root file on macOS) waits until that feature is wanted.
2. **The Daemon keeps a Tunnel's secrets in memory while the Tunnel runs.** It keeps every reusable answer (password, PSK, cert/key, SAML/portal cookie) in locked memory that is zeroed when dropped. It reuses them only for that Tunnel's reconnects and mid-life re-auth, so a network drop with no Client attached still reconnects. It wipes them when the Tunnel reaches `failed` or `tunnel_removed`, or when the Daemon exits. `one_time` fields are never kept. If the Gateway rejects a cached secret, the result is `auth_failed`, which is final, with no fallback prompt. This replaces the interim rule from "Daemon ↔ Client API" (re-prompt for every secret after a reconnect).
3. **No IdP session is ever stored by tunnelkeeper.** The built-in SAML window stays fresh and non-persistent (see 7 for the browser path).

**Saving and reusing in Clients**
4. **"Save in Keychain" writes tunnelkeeper's own items.** There is one set of items per Profile (PSK, username, password, later cert/key), named after the tunnelkeeper Profile, never after a vendor app. The Client that got the prompt writes them only after the Gateway accepts the answers. The checkbox is on by default. `one_time` fields never get a Save option. The API's reserved `remember` flag and `forget` command are **dropped**: saving happens only in the Client, and the Daemon is never told.
5. **A Client answers silently from saved items.** If every field a prompt asks for is saved and not stale, the Client answers with no window. A prompt that needs anything more (OTP, SAML, a missing field) opens the window. If the Gateway rejects a saved secret, the Tunnel ends in `auth_failed`. The Client marks that item stale but does not delete it. The next connect opens the window with that field blank, and the stale item is replaced only once a new value works.
6. **CLI and GUI share the same items.** `tunnelkeeper connect` reads and writes the same keychain items as the GUI. "Forget saved credentials" (a GUI menu item) and `tunnelkeeper forget <profile>` delete only the calling user's items. The Daemon is not involved.

**SAML**
7. **The browser comes first, with the built-in window as fallback.** When the Gateway supports a browser flow (Forti's localhost redirect, FortiClient's `UseExternalBrowser`; GlobalProtect's `globalprotectcallback:` scheme), the GUI opens `login_url` in the user's default browser. The browser keeps its own IdP session, password manager and passkeys, and tunnelkeeper stores none of them. Otherwise, or when the user picks it, the GUI uses the locked-down built-in window. This amends point 3 of "GUI toolkit: native vs. cross-platform". To check while building: registering `globalprotectcallback:` from a Tauri app on macOS and Linux.

**Engines**
8. **No secret ever reaches disk, Engine files included.** This covers Engine config files, temp files, the journal and logs. Secrets reach Engines only through a channel:
   - strongSwan: VICI `load-shared`;
   - openvpn2: the management socket, plus `--management-external-key` or an inherited file descriptor for a key;
   - openconnect: `--passwd-on-stdin`, plus an inherited file descriptor (`/dev/fd/N`) for a cert/key.

   The exact mechanism is a `build` detail; the invariant goes into the spec's invariants section. When a `.ovpn` file with an inline key is imported, the key moves into the user's keychain and the Profile keeps no secret.

**Facts checked** (2026-11-17, this Mac, FortiClient 7.4, read-only; no values read):
- FortiClient keeps no VPN secrets in the login keychain. Its only item there is "FortiClient Safe Storage", an app data key.
- Its saved secrets are one encrypted `AuthInfo` blob per Profile in `/Library/Application Support/Fortinet/FortiClient/conf/vpn.plist` (root:wheel, 0644, so any local user can read it). The KWI Profile has no separate PSK key, so the PSK is likely inside that blob.
- A per-user `CredentialStore` process runs next to its root helper.
- So we import FortiClient settings only, never its secrets. `vpn.plist` carries every IKE parameter, which makes it a good Profile-import source.

**Follow-up:** "Check macOS keychain prompts for ad-hoc-signed builds" (task ticket 13).
