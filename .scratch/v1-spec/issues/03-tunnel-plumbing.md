# Tunnel plumbing per OS

Labels: wayfinder:research
Type: research
Status: open

## Question

How does each platform create the tunnel interface, set routes and DNS, and grant privilege? macOS: utun, NetworkExtension system extension vs root LaunchDaemon, signing/notarization/entitlement needs for distribution outside the App Store. Linux: tun vs kernel XFRM, systemd-resolved, NetworkManager coexistence, capabilities vs root.

## Research

Findings: branch `research/tunnel-plumbing` (never merged), file `research/tunnel-plumbing.md`, worktree `../tunnelkeeper-worktrees/research-tunnel-plumbing`.
