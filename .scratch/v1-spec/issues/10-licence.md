# Licence

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Blocked by: 05
Assignee: noomz

## Question

Which licence does tunnelkeeper ship under, given the chosen Engines' licences (GPLv2 strongSwan/openvpn, LGPL openconnect) and whether they are linked or spawned? Also: the licence allowlist that `cargo-deny` enforces in CI for Rust dependencies ("Implementation language").

Context from "GUI toolkit: native vs. cross-platform": the GUI is Tauri 2 (MIT/Apache-2.0). It links the system WebKitGTK (LGPL) on Linux and WebKit on macOS. GlobalProtect SAML prior art (`gpauth`) is GPL-3.0 and is used for reference only, with no code copied.

## Answer

Decided on 2026-11-16 by grilling; the user accepted every recommendation. No ADR: a permissive Rust licence is the expected choice, and the GPL boundary is already ADR 0001.

1. **tunnelkeeper's own code is `MIT OR Apache-2.0`.** This covers the Daemon, CLI, `tunnelkeeper-api`, `tunnelkeeper-platform` and the GUI. It is the Rust norm, matches Tauri, lets third parties embed `tunnelkeeper-api`, and Apache-2.0 adds a patent grant. GPL-3.0 was rejected: its main gain, reusing `gpauth` code, does not apply because `gpauth` is reference-only.
2. **Bundled Engines are mere aggregation.** openvpn2 (GPLv2 + OpenSSL exception), strongSwan (GPLv2+ + OpenSSL exception) and openconnect (LGPL-2.1) run as spawned processes, so their licences do not reach our code.
3. **Source duties are met by shipping the source.** Every release publishes, as assets in the same place as the binaries: the exact source tarball of each bundled Engine and its bundled dependencies, our patches (and later the frozen strongSwan fork), and the Engine build scripts. Every package carries a `THIRD-PARTY-LICENSES` file listing each bundled component and its licence. There is no written offer.
4. **Invariant: no GPL code in our binaries.** tunnelkeeper's own binaries never link GPL code, statically or dynamically. GPL code appears only as a spawned Engine process. Dynamic links to LGPL system libraries (WebKitGTK, system GnuTLS) are allowed. CI enforces this with `cargo-deny` plus a dependency check on the built binaries.
5. **`cargo-deny` allowlist:** MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, CC0-1.0, Unicode-3.0, Unicode-DFS-2016, CDLA-Permissive-2.0 and MPL-2.0. Everything else is denied by default, including GPL, LGPL, AGPL and SSPL. Any exception is listed per crate in `deny.toml` with a reason. Sources come from crates.io only; a git dependency needs an explicit entry.
6. **Contributions are inbound = outbound, with a DCO** `Signed-off-by`. There is no CLA.
7. **Vendor names are descriptive only.** The README and the app say tunnelkeeper is not affiliated with Fortinet, Palo Alto Networks or OpenVPN Inc. FortiGate, GlobalProtect and OpenVPN are used only to describe compatibility, with no vendor logos or look-alike branding.
