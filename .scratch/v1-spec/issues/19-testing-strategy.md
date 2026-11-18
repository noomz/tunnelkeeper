# Testing strategy

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz

## Question

What does v1 test, where, and what gates a release?

- Build on "Lab gateways for testing": CI fakes (OpenVPN containers, a libreswan IKEv1 responder, openconnect fake servers for GP/Forti-SSL auth) vs. the manual FortiGate-VM lab vs. KWI as acceptance only. The Daemon never auto-retries after an auth failure.
- The GlobalProtect tunnel stage has no free lab: what substitutes for it?
- Which tests need root or a real tun/utun, and how CI provides them (a Linux VM runner; macOS runners?).
- Platform coverage: macOS current and current−1 (macOS 26 is untested by both "Probe KWI with Homebrew strongSwan" and "Check macOS keychain prompts for signed builds"), Ubuntu 24.04, Debian 13, Arch.
- Invariant checks already promised: no GPL code linked into our binaries, and the `cargo-deny` allowlist ("Licence").
- From "Engine build pipeline":
  - Prove the bundled charon against KWI again. It has no `osx-attr`, and the Daemon applies the VIP, routes and DNS.
  - Confirm the IKEv2 `psk+eap` plugin set (`eap-identity`, `eap-mschapv2`) on the FortiGate-VM.
  - Gate openconnect's OpenSSL backend: the fake servers, and Forti SSL DTLS on the FortiGate-VM. GP ESP has no lab.
  - Decide what lab pass a major Engine bump needs.
  - Run the Engine build on macOS 26 as well (deployment target 26.0).

## Answer

Resolved on 2026-11-18 (HITL grilling with the maintainer, two rounds; every recommendation accepted). Runner facts came from a research subagent that read `actions/runner-images` (README), GitHub's hosted-runner docs, the 2024-04-02 KVM changelog and the Tart FAQ. No ADR: nothing here is hard to reverse.

**Tiers**
1. **T0, every PR, no root.** Unit tests, plus Daemon state-machine tests against an in-memory fake of the platform crate (tun/utun, routes, DNS) and fake Engines: scripted stand-ins for the openvpn management socket, charon's VICI and openconnect's hook. **SPEC invariant:** the platform crate sits behind a trait with an in-memory fake, so the whole Daemon runs unprivileged in tests.
2. **T1, root, Linux.** The real bundled Engines against the CI fakes from "Lab gateways for testing": the OpenVPN community and Access Server containers, a libreswan IKEv1 Aggressive+XAuth+Mode Config responder, a strongSwan IKEv2 responder, and openconnect's `fake-gp-server.py` and `fake-fortinet-server.py`. Each test runs in its own network namespace, so the runner's own routing and DNS are never touched.
3. **T2, root, macOS.** The same end-to-end suite against the same fakes.
4. **T3, manual, per release.** The FortiGate-VM lab. Its checklist: IKEv1 Aggressive+XAuth, IKEv2 `psk+eap` (`eap-identity`, `eap-mschapv2`), and Forti SSL with DTLS (this also gates openconnect's OpenSSL backend).
5. **T4, manual, per release.** One clean acceptance run on KWI under the rules of "Lab gateways for testing": a dedicated test user, an agreed window, no failed-credential tests. It also covers the manual GUI checklist (item 12).

**Where tests run**
6. **Every PR.** T0 on `macos-26` and `ubuntu-24.04` (x64 and arm64), T1 on `ubuntu-24.04` x64, T2 on hosted `macos-26`. Hosted runners have passwordless sudo.
7. **Nightly.** T1 on `ubuntu-24.04-arm`, and T1 on Debian 13 and Arch, each in a full KVM VM on an x64 runner. VMs rather than containers, because systemd-resolved and `/etc/resolv.conf` aren't representative in containers.
8. **macOS 27 (current).** GitHub has no `macos-27` runner, and a self-hosted runner on a public repo is exposed to fork PRs. The T2 suite runs locally per release (on the maintainer's Mac or in a Tart VM) through one script. CI moves to `macos-27` once GitHub ships it.
9. **Runner labels are pinned** (`ubuntu-24.04`, `macos-26`), never `-latest`: `ubuntu-latest` moves to 26.04 in November 2026.
10. **Engine builds** (the `engines` workflow) run on `macos-26` (deployment target 26.0) and `ubuntu-24.04` x64 and arm64. macOS 27 runs those same bundles in its local T2 run. This closes "run the Engine build on macOS 26".

**Coverage gaps**
11. **GlobalProtect tunnel stage.** CI covers GP auth (portal, gateway, cookie, 2FA, SAML) through `fake-gp-server.py`. The tunnel stage (HTTPS and ESP) is openconnect's own code and has no free lab. It ships labelled "GP: tunnel unverified" until the first community report from a real GP gateway, which then joins the T4 checklist. GP ESP on openconnect's OpenSSL backend is gated by that same report.
12. **GUI.** No automated end-to-end GUI tests in v1. GUI logic sits behind `tunnelkeeper-api` and a view-model tested at T0. A manual checklist runs at T4 on macOS 27 and on Omarchy: tray/menubar state, prompt focus rules, SAML in the browser first with the built-in window as fallback, the GP header and Forti cookie hooks, and Daemon approval through `SMAppService`.

**Release gates**
13. **Normal release.** All of T0 to T2 green on every v1 platform, nightly jobs included. Then the T3 checklist, and one T4 KWI run on macOS 27 with the **bundled** charon. That run proves the charon from "Engine build pipeline" (no `osx-attr`, with the Daemon applying the VIP, routes and DNS) against KWI.
14. **CVE release (7-day window).** T0 to T2, plus T4 when charon changed.
15. **Engine bumps.**
    - Any charon change, including a backport to the frozen strongSwan: T0 to T2 plus T4.
    - A major version bump of openconnect, openvpn2 or OpenSSL: T0 to T2 plus the T3 items for the Protocols it affects.
    - A minor or patch bump of those: T0 to T2 only.

**Invariants**
16. **Every SPEC invariant maps to a named automated test or a named manual checklist item.** A CI check cross-references the invariant IDs, so an invariant without a test fails the build. The checks already defined:
    - **No GPL code linked:** the `cargo-deny` licence allowlist (crates.io sources only), plus a check of the libraries the built Mach-O and ELF binaries link against.
    - **No secrets on disk:** after a T1 connect, every file the Daemon wrote is grepped for the injected secret values.
    - **No auto-retry:** a fake rejects credentials once, and the test asserts exactly one attempt and a stopped Tunnel.
    - **Signed Engines only:** the Daemon refuses an Engine whose signature check fails.
    - **The journal cleans up:** `kill -9` the Daemon mid-Tunnel and restart it; routes and DNS must be clean afterwards.
    - **No plugin `.so`** from the charon build (from "Engine build pipeline").

**Deferred to the first build milestone** (each has a fallback in the spec, and neither changes the architecture)
17. **FortiGate-VM eval licence.** Whether it allows IKEv1 Aggressive+XAuth dial-up is still UNVERIFIED. If it doesn't, T3 reduces to the libreswan fake plus KWI for IKEv1, and Forti SSL drops to auth-only.
18. **Hosted macOS utun probe.** Nothing confirms that a root process on GitHub's `macos-26` VMs can create a utun, add routes through PF_ROUTE and set DNS through SCDynamicStore. The first CI job probes it. If it fails, hosted `macos-26` runs T0 only, and T2 on macOS 26 joins the local per-release run in a second Tart VM (two VMs fits Apple's limit).

This unblocks "Write v1 SPEC.md".
