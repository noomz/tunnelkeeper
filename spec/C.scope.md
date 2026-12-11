# §C.scope — scope

Part of SPEC.md §C (index there).
- Platforms: macOS Apple Silicon, current (27) + current−1 (26); deployment target 26.0. Linux Ubuntu 24.04, Debian 13, Arch/Omarchy; x86_64 + aarch64 glibc (floor glibc 2.39). No Intel Mac, no musl.
- Out: Windows, iOS, Android; firewall kill-switch (PF anchor / nftables); macOS NetworkExtension; Cisco AnyConnect, WireGuard, generic IKEv2 to non-Forti Gateways; GUI Profile editor; own Rust IKEv1 Engine (post-v1 hedge); CLI-only macOS install, `.pkg`, RPM/Fedora; (in-app updater moved in: macOS only, user 2026-12-11, T61); system-binary Engine override; openfortivpn, openvpn3.
- No boot-time / pre-login connect (needs Daemon secret store, ADR 0003). No always-on-at-boot mode.
