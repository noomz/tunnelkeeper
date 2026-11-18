# Testing strategy

Labels: wayfinder:grilling
Type: grilling
Status: open

## Question

What does v1 test, where, and what gates a release?

- Build on "Lab gateways for testing": CI fakes (OpenVPN containers, a libreswan IKEv1 responder, openconnect fake servers for GP/Forti-SSL auth) vs. the manual FortiGate-VM lab vs. KWI as acceptance only. The Daemon never auto-retries after an auth failure.
- The GlobalProtect tunnel stage has no free lab: what substitutes for it?
- Which tests need root or a real tun/utun, and how CI provides them (a Linux VM runner; macOS runners?).
- Platform coverage: macOS current and current−1 (macOS 26 is untested by both "Probe KWI with Homebrew strongSwan" and "Check macOS keychain prompts for signed builds"), Ubuntu 24.04, Debian 13, Arch.
- Invariant checks already promised: no GPL code linked into our binaries, and the `cargo-deny` allowlist ("Licence").
