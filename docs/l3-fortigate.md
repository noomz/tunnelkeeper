# L3: checklist for a real FortiGate lab

Level L3 (see [development.md](development.md)) is optional and manual. It is not a release gate. It runs only when a real FortiGate with a paid or NFR licence is available. Today there is none.

## Why there is no lab

A FortiGate-VM evaluation licence does not work for this: FortiOS 8.0.2 with an evaluation licence allows "low encryption operation only", and the KVM trial would not activate. SSL-VPN tunnel mode is gone from FortiOS 7.6.3 and later, so the Forti SSL items need an older FortiOS.

Until a lab exists, coverage is:

| Item | Covered by |
|---|---|
| IKEv1 Aggressive + PSK + XAuth | L1 libreswan stand-in + [L4 run against REFGW](l4-refgw.md) |
| IKEv2 `psk+eap` | L1 strongSwan responder only. Label: **FortiGate IKEv2: unverified** |
| Forti SSL + DTLS | L1 `fake-fortinet-server.py`, login only. Label: **Forti SSL: tunnel unverified** |

## Lab requirements

- A FortiGate (hardware or VM) with a licence that allows strong encryption.
- FortiOS older than 7.6.3 for the Forti SSL items; any supported FortiOS for the IPsec items.
- A dial-up IPsec setup for each IKE version, and an SSL-VPN portal in tunnel mode with DTLS turned on.
- A local test user group (XAuth, EAP, SSL-VPN). No real accounts.
- A host behind the FortiGate that answers ping and one TCP port.
- A client machine for each OS: macOS 27 and one Linux distribution from the supported list, each with the release candidate installed.

Keep the lab's addresses, serial number, licence and accounts out of the repository.

## IKEv1 Aggressive mode, PSK + XAuth

- [ ] FortiGate: dial-up IPsec, IKEv1, aggressive mode, PSK, XAuth with the test group, Mode Config (address pool, DNS).
- [ ] `tunnelkeeper profile import` of the FortiClient config for this tunnel gives a Profile with IKE version 1, aggressive mode and `psk+xauth`.
- [ ] Connect: the Tunnel reaches `up`, the address from the pool is on the Tunnel interface, and the test host answers ping and TCP.
- [ ] Routes and DNS follow the Profile (or the pushed values), and are restored after `tunnelkeeper disconnect`.
- [ ] A wrong XAuth password fails the Tunnel at once with `auth_failed`, with no retry (a lab account may be locked; that is the point of a lab).
- [ ] Unplug the client's network for one minute: the Tunnel goes to `reconnecting` and comes back `up`.

## IKEv2, PSK + EAP

- [ ] FortiGate: dial-up IPsec, IKEv2, PSK for the IKE SA, EAP with the test group, address assignment from a pool.
- [ ] A Profile with `ike = "v2"` and `auth = "psk+eap"` reaches `up`. The test host answers ping and TCP.
- [ ] A wrong EAP password fails the Tunnel with `auth_failed`, with no retry.
- [ ] Rekey: keep the Tunnel up past the IKE SA and the child SA lifetimes the FortiGate sets (lower them for the test). Traffic continues.
- [ ] Pass on both OS → the label **FortiGate IKEv2: unverified** can go. Change the spec first (`spec/C.test.md`), then the README.

## Forti SSL-VPN with DTLS

- [ ] FortiGate: SSL-VPN portal in tunnel mode, DTLS on, test group, a certificate the client trusts or pins.
- [ ] A Profile with `protocol = "forti_ssl"` signs in and reaches `up`. The test host answers ping and TCP.
- [ ] The Daemon log (target `engine.openconnect`) shows a DTLS session, not only the TLS fallback.
- [ ] Block UDP to the FortiGate's DTLS port on the client: the Tunnel keeps working over TLS.
- [ ] A Gateway certificate that does not match the Profile's pin is refused before login.
- [ ] Pass on both OS → the label **Forti SSL: tunnel unverified** can go. Change the spec first (`spec/C.test.md`), then the README.

## After a run

- Record the date, FortiOS version and build, tunnelkeeper version, client OS builds, and pass or fail per item. No address, serial or account.
- A failure is a bug: record it in `spec/B.md` with redacted log lines.
- Once an L3 lab exists, its items join the release gate for major openconnect, openvpn or OpenSSL updates (`spec/C.test.md`).
