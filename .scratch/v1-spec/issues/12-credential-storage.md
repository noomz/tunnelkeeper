# Credential storage and secret flows

Labels: wayfinder:grilling
Type: grilling
Status: open
Blocked by: 08

## Question

Given that the Daemon cannot read user-session secret stores ("Daemon architecture and privilege model", point 8), where does each kind of secret live and how does it reach the Engine? The kinds are PSK, XAuth/OpenVPN passwords, OTP, the SAML/portal cookie, and client certs/keys. The options are a per-user keychain/libsecret read by a Client and handed over at connect, or a Daemon-owned store (macOS System keychain, a root-owned file or the Linux kernel keyring). Also: may the Daemon cache a reusable secret in memory for mid-life re-auth, and for how long?
