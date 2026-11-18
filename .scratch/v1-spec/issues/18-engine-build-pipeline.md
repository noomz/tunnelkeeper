# Engine build pipeline

Labels: wayfinder:grilling
Type: grilling
Status: open
Assignee: noomz
Blocked by: 17

## Question

How are the bundled Engines (openvpn2, openconnect, strongSwan) built, pinned and kept patched ("Build vs. wrap per protocol")?

- Pinned versions and build flags per Engine and per target (macOS arm64, Linux x86_64 + aarch64 glibc, per "Implementation language").
- strongSwan: the frozen IKEv1-capable release for FortiGate IPsec IKEv1, and whether IKEv2 uses the same build or a current one. One charon per strongSwan build ("Daemon architecture and privilege model"), so two builds mean two charons.
- Security-update tracking: how a CVE in an Engine becomes a release, and who backports to the frozen strongSwan.
- Where the build runs (CI, reproducible?) and how it emits the per-release source tarballs, patches, build scripts and `THIRD-PARTY-LICENSES` that "Licence" requires.
- Where Engines sit inside the packages from "Packaging and distribution", and how their signatures are handled on macOS (the hardened runtime and notarization cover every Mach-O in the bundle).
