# Lab gateways for testing

Labels: wayfinder:research
Type: research
Status: resolved

## Question

How can test Gateways be stood up for each v1 Protocol? OpenVPN server; FortiGate-VM permanent eval/trial licence and its IPsec dial-up support; GlobalProtect (openconnect test tooling, ocserv-like emulators, PAN-OS VM trial). How far can the real KWI FortiGate serve as a live acceptance target without risking lockout?

## Research

Findings: branch `research/lab-gateways` (never merged), file `research/lab-gateways.md`, worktree `../tunnelkeeper-worktrees/research-lab-gateways`.

## Answer

Detail: `research/lab-gateways.md` on branch `research/lab-gateways` (08f4083). UNVERIFIED claims are flagged there.

- **OpenVPN**: community server container (needs /dev/net/tun + NET_ADMIN) and the official `openvpn/openvpn-as` image (2 concurrent connections, no expiry). Both free and CI-friendly.
- **FortiGate IPsec IKEv1**: in CI, use libreswan as an Aggressive + XAuth + ModeConfig responder that mimics FortiGate. strongSwan works too, but needs `--enable-ikev1` or a ≤6.0 pin. libreswan does not reproduce FortiGate-specific behaviour, and DH18 with aggressive PSK is untested.
- **FortiGate-VM permanent trial**: free, no expiry, 1 CPU / 2 GB / 3 interfaces / policies / routes. It needs FortiCloud activation, so it is a long-lived manual lab VM, not CI. Whether the eval licence allows IKEv1 Aggressive+XAuth dial-up is UNVERIFIED and must be tested.
- **IKEv2**: strongSwan as the CI responder, plus the FortiGate-VM for real-device checks.
- **GlobalProtect**: openconnect's `tests/fake-gp-server.py` covers portal/gateway, cookie, 2FA and SAML auth but has no tunnel stage. The VM-Series 30-day trial is not CI-suitable. No standalone GP emulator exists, so the GP tunnel stage has no free lab.
- **Forti SSL-VPN**: openconnect's `fake-fortinet-server.py` covers auth and 2FA only. A real tunnel needs a FortiGate-VM on 7.4/7.2. Whether 7.6.3+ supports it at all is UNVERIFIED.
- **Real KWI FortiGate**: FortiOS `auth-lockout-threshold` defaults to 3, but whether it applies to XAuth is UNVERIFIED. Use it only for acceptance: a dedicated test user, an agreed window, one clean run per release, and no failed-credential tests. Candidate invariant: the Daemon stops on an auth error and never retries automatically.
