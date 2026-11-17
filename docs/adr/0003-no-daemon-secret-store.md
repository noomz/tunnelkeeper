# The Daemon stores no secrets; Clients keep them in the user's keychain

Status: accepted · 2026-11-17

The Daemon never writes a secret to disk, including Engine config and temp files. Reusable secrets (passwords, PSK, client cert/key) live in each user's own login keychain (macOS) or libsecret (Linux). A Client reads them there and hands them to the Daemon through `answer`. The Daemon keeps them in locked memory only for the lifetime of one Tunnel, so it can reconnect without a Client, and passes them to Engines over channels (VICI, management socket, stdin, an inherited file descriptor). OTPs are never stored, and tunnelkeeper never stores an IdP session.

## Considered options

- **A Daemon-owned store** (root 0600 files, the macOS System keychain, TPM-sealed `systemd-creds` on Linux). It would allow connecting at boot or before login. Against root at runtime, none of these protects more than a file. A shared store would also let any `tunnelkeeper` group member connect with another user's password, and Profiles would need secret references the Daemon resolves. The TPM option is the strongest at rest, and it stays the path forward if a pre-login connect is ever wanted.
- **The Daemon writes secrets into Engine config files** (swanctl `secrets`, openvpn `auth-user-pass` files). The usual wrapper approach, but it leaves secrets on disk and in crash leftovers.
- **Reading another app's saved secrets** (FortiClient's `AuthInfo` blobs). It would mean decrypting undocumented data, so we import settings only.

## Consequences

- No Tunnel can start without a logged-in Client, so v1 has no boot-time or pre-login connect.
- A reconnect after a network drop works without a Client (from Daemon memory). A brand-new connect always needs one.
- The API's reserved `remember` flag and `forget` command are dropped; saving is local to each Client.
- On macOS the keychain access dialogs depend on code signing (Developer ID release builds; see "Check macOS keychain prompts for signed builds").
