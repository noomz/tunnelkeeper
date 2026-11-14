# Engine landscape per protocol

Labels: wayfinder:research
Type: research
Status: resolved

## Question

For each v1 Protocol (OpenVPN, GlobalProtect, FortiGate IPsec IKEv1/IKEv2, Forti SSL-VPN), which maintained OSS Engines exist — openvpn2, openvpn3, openconnect (gp, fortinet), strongSwan 5.9/6.x, libreswan, others? For each: licence, macOS/Linux support, embeddability (library API vs CLI vs management socket), and release/maintenance health.

## Research

Findings: branch `research/engine-landscape` (never merged), file `research/engine-landscape.md`, worktree `../tunnelkeeper-worktrees/research-engine-landscape`.

## Answer

Detail: `research/engine-landscape.md` on branch `research/engine-landscape` (691ac0b). Unverified items are listed at the end of that file.

- **OpenVPN**: openvpn2 2.7.9 (2026-11-05) is the safest Engine on both OSes. It is controlled through the management interface over a unix socket. openvpn3 is a C++ library with an unclear licence (GitHub says NOASSERTION; AGPLv3/commercial is unverified). openvpn3-linux is Linux-only (D-Bus, AGPL-3.0). Whether openvpn2 supports Access Server SAML is unverified.
- **GlobalProtect + Forti SSL-VPN**: openconnect 9.21 (2026-06-16) supports `gp` and `fortinet` (experimental). It is LGPL-2.1, runs on macOS and Linux, and libopenconnect (API 5.10) is the only mature library-level Engine. The canonical repo is on GitLab. GP SAML works through `--external-browser`. openfortivpn 1.24.1 (GPL-3.0, CLI + pppd, SAML) is the Forti SSL fallback. gpclient (Rust, GPL-3.0) is prior art for a SAML wrapper over libopenconnect.
- **FortiGate IPsec**: strongSwan 6.1.0 (2026-09-07) turns IKEv1 off by default and says it will be removed. `--enable-ikev1` still works for now. 6.1 removed charon-xpc. On macOS it needs kernel-libipsec + kernel-pfroute over utun, and macOS routing issue 2963 is open. libreswan 5.4.1 (IKEv1 + IKEv2) runs on Linux/BSD only and has no library API. No OSS Rust/Go IKEv1+XAuth client exists.
- **Not covered**: NetworkExtension paths and vpnc (both go to "IKEv1 Aggressive+XAuth on macOS"), and exact SPDX licences (go to "Licence").
