# Credential storage and secret flows

Labels: wayfinder:grilling
Type: grilling
Status: open
Blocked by: 08

## Question

Given that the Daemon cannot read user-session secret stores ("Daemon architecture and privilege model", point 8), where does each kind of secret live and how does it reach the Engine? The kinds are PSK, XAuth/OpenVPN passwords, OTP, the SAML/portal cookie, and client certs/keys. The options are a per-user keychain/libsecret read by a Client and handed over at connect, or a Daemon-owned store (macOS System keychain, a root-owned file or the Linux kernel keyring). Also: may the Daemon cache a reusable secret in memory for mid-life re-auth, and for how long?

Context from "Daemon ↔ Client API": prompt fields are typed `secret` and/or `one_time`. The API reserves an optional `remember` flag on `answer` and a `forget` command; this ticket decides what they mean. Until then the Daemon re-prompts for every secret after a reconnect. Secrets never appear in events, replies, the journal or logs.

Context from "GUI toolkit: native vs. cross-platform": the GUI's SAML window uses a fresh, non-persistent web data store for each login, so the user does IdP sign-in and MFA every time. Decide here whether an IdP session (web cookies) may persist, where, and for how long. Also decide whether a Client (CLI or GUI) may answer a prompt from a per-user keychain/libsecret entry without showing a window.
