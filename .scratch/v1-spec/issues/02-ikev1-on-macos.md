# IKEv1 Aggressive+XAuth on macOS

Labels: wayfinder:research
Type: research
Status: resolved

## Question

Is there any viable path to speak FortiGate IPsec IKEv1 Aggressive + PSK + XAuth + Mode Config (DH18, AES/SHA256, NAT-T, DPD, PFS) on current macOS? Candidates: strongSwan 5.9 from source with utun, libreswan on macOS, racoon/ipsec-tools remnants, Rust/Go IKE crates, a userspace IKEv1+ESP stack inside a NetworkExtension NEPacketTunnelProvider. Rank by feasibility and maintenance cost.

## Research

Findings: branch `research/ikev1-on-macos` (never merged), file `research/ikev1-on-macos.md`, worktree `../tunnelkeeper-worktrees/research-ikev1-on-macos`.

## Answer

Detail: `research/ikev1-on-macos.md` on branch `research/ikev1-on-macos` (ab31ec8). Nothing was tested against a real gateway.

**Correction to the original premise:** strongSwan 6.1 *disables* IKEv1 by default. It does not remove it. Homebrew's 6.1.0 formula builds with `--enable-ikev1 --enable-xauth-generic --enable-unity --enable-kernel-pfkey --enable-kernel-pfroute --enable-osx-attr`. I checked this against `brew cat strongswan` on 2026-11-14. Only `charon-xpc` is gone. Upstream says IKEv1 removal is "likely within the next year". DH18 (modp8192) on the bottle is unverified. The bottle has no `gmp`, so modp8192 would come from the openssl plugin, which should provide it.

Ranking, most feasible first:
1. **strongSwan with IKEv1, pinned and built by us** (5.9/6.0/6.1 + `--enable-ikev1`). It covers aggressive mode, DH18, XAuth, Mode Config, NAT-T, DPD and PFS, and there is Fortinet-forum precedent. Cost: we carry a frozen fork once upstream removes IKEv1. The GPL is fine if the Engine runs as a spawned process.
2. **Own Rust IKEv1+ESP Engine** as a long-term hedge. The only crate found is `ancwrd1/isakmp`: AGPL, a minimal subset, one maintainer.
3. **Userspace stack inside NEPacketTunnelProvider.** It still needs option 2, plus an entitlement and a system extension, for no gain over a root Daemon.
4. **Rejected:** racoon (Apple private fork, no contract); libreswan on macOS (no Darwin backend found); built-in Cisco IPSec (no aggressive mode, Mode Config or lifetime control).

Kernel: PF_KEY/SAD seems to exist on macOS 26, but end-to-end ESP is unconfirmed. Keep `kernel-libipsec` (userspace ESP over utun, UDP-encapsulated) as the fallback.

**Open risk:** Fortinet's PSK+XAuth+OTP flow uses a Fortinet-specific extra XAuth round that stock strongSwan cannot complete. The KWI profile shows only username/password XAuth, so it may not apply.
