# IKEv1 Aggressive+XAuth on macOS

Labels: wayfinder:research
Type: research
Status: open

## Question

Is there any viable path to speak FortiGate IPsec IKEv1 Aggressive + PSK + XAuth + Mode Config (DH18, AES/SHA256, NAT-T, DPD, PFS) on current macOS? Candidates: strongSwan 5.9 from source with utun, libreswan on macOS, racoon/ipsec-tools remnants, Rust/Go IKE crates, a userspace IKEv1+ESP stack inside a NetworkExtension NEPacketTunnelProvider. Rank by feasibility and maintenance cost.

## Research

Findings: branch `research/ikev1-on-macos` (never merged), file `research/ikev1-on-macos.md`, worktree `../tunnelkeeper-worktrees/research-ikev1-on-macos`.
