# Engine build pipeline

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz
Blocked by: 17

## Question

How are the bundled Engines (openvpn2, openconnect, strongSwan) built, pinned and kept patched ("Build vs. wrap per protocol")?

- Pinned versions and build flags per Engine and per target (macOS arm64, Linux x86_64 + aarch64 glibc, per "Implementation language").
- strongSwan: the frozen IKEv1-capable release for FortiGate IPsec IKEv1, and whether IKEv2 uses the same build or a current one. One charon per strongSwan build ("Daemon architecture and privilege model"), so two builds mean two charons.
- Security-update tracking: how a CVE in an Engine becomes a release, and who backports to the frozen strongSwan.
- Where the build runs (CI, reproducible?) and how it emits the per-release source tarballs, patches, build scripts and `THIRD-PARTY-LICENSES` that "Licence" requires.
- Where Engines sit inside the packages from "Packaging and distribution", and how their signatures are handled on macOS (the hardened runtime and notarization cover every Mach-O in the bundle).


## Answer

Resolved on 2026-11-18 (HITL grilling with the maintainer, two rounds; every recommendation accepted). Facts for round 2 came from a research subagent that read upstream release notes and source: strongSwan `configure.ac`, `library.c`, `charon.c` and `vici_plugin.c`; openconnect's build docs and changelog; `actions/runner-images`. This amends [ADR 0001](../../../docs/adr/0001-wrap-spawned-bundled-engines.md).

**Shape**
1. **Self-contained Engines.** Each Engine is one executable that depends only on the OS (libc, system frameworks). Every other dependency is linked in statically. Reasons: the AUR `-bin` package repackages the Ubuntu 24.04 build, so a shared library besides glibc could break with a SONAME mismatch, and macOS has no extra dylibs to sign.
2. **Location.** macOS: `Tunnelkeeper.app/Contents/Helpers/{openvpn,openconnect,charon}`. Linux: `/usr/libexec/tunnelkeeper/`, in the `tunnelkeeper` package (`tunnelkeeper-gui` carries none). The Daemon finds Engines relative to its own executable, never through `PATH`.
3. **No system-binary override.** The override for openvpn2/openconnect that ADR 0001 allowed is dropped. Profiles hold no file paths, and a Daemon-wide override would bring version skew against our control-channel code. Only the bundled Engines run.
4. **Platform floors.** macOS deployment target 26.0 (`MACOSX_DEPLOYMENT_TARGET`) for Engines and our own binaries, because every probe so far ran on 27. Linux: glibc 2.39 (Ubuntu 24.04), amd64 and arm64.

**strongSwan**
5. **One build for now.** One charon built with `--enable-ikev1` serves both IKEv1 and IKEv2. It splits into a frozen IKEv1 charon and a current IKEv2 charon only when an upstream release actually drops IKEv1. As of 6.1.0, NEWS says IKEv1 "will be removed in a future release", with no version named.
6. **charon touches no DNS and no routes.** The Daemon applies the Mode Config VIP, routes and DNS from VICI events, as ADR 0002 requires. So the build leaves out `osx-attr`, `resolve`, `attr` and `updown`, and charon runs with `install_routes = no`. `kernel-libipsec` is dropped: "Probe KWI with Homebrew strongSwan" showed that kernel ESP via `kernel-pfkey` works. **The bundled charon is therefore not the build that was proven against KWI**, and "Testing strategy" must prove it again.
7. **Plugin set.**
   - Common: `ikev1 ikev2 openssl nonce random vici socket-default xauth-generic unity`.
   - Kernel: `kernel-pfkey kernel-pfroute` on macOS, `kernel-netlink` on Linux.
   - IKEv2 `psk+eap`: `eap-identity eap-mschapv2`. **IKEv2 to a FortiGate is unproven.** Until the FortiGate-VM lab confirms it, this is a guess.
   - Nothing else: no `pubkey`, `x509`, `pkcs11` or `stroke`.
8. **Build and runtime.**
   - Build: `--enable-monolithic --enable-static --disable-shared`, so the plugins are compiled in (static plugin constructors) and no plugin `.so` ships. A build check in CI fails if any `.so` is produced.
   - `--with-piddir=/var/run/tunnelkeeper`. This is the only way to move the pidfile; charon has no runtime option for it.
   - At each start the Daemon writes a root-only (0600) `strongswan.conf` in `/var/run/tunnelkeeper/` and passes it through `STRONGSWAN_CONF`. The file sets:
     - `load_modular = no` and the plugin list;
     - the VICI socket `unix:///var/run/tunnelkeeper/charon.vici` (0600, root);
     - `install_routes = no`.
   - charon reads no `ipsec.conf`, `swanctl.conf` or `/etc/strongswan*` file; everything goes through VICI. Fixed paths are safe because there is one charon per build.

**openvpn2 and openconnect**
9. **openvpn2.** Built with OpenSSL, lz4 and lzo, which imported Access Server and legacy `.ovpn` files still need. OpenVPN's `allow-compression` default keeps compression safe. No `pkcs11-helper`: client keys are keychain secrets.
10. **openconnect uses OpenSSL**, built `--without-gnutls`, with static libxml2 and zlib, and no libp11, TPM or stoken.
    - Why: all three Engines then share one crypto stack and one CVE track. GnuTLS would add gnutls, nettle, gmp, libtasn1 and libunistring.
    - Upstream recommends neither backend for GP ESP or Fortinet DTLS.
    - Gate: the openconnect fake servers in CI, Forti SSL DTLS on the FortiGate-VM, and GP ESP at the first real GP user (it has no lab).
    - If any gate fails, openconnect switches to GnuTLS. Only that Engine's build changes.
11. **Hook executables.** openconnect's `--script` and the GP `hipreport` are subcommands of the signed `tunnelkeeper` binary (`tunnelkeeper engine-hook …`, `tunnelkeeper hip-report`). We ship no shell scripts. The hook changes nothing itself: it forwards openconnect's environment (IP, routes, DNS) to the Daemon over a private fd, and the Daemon applies it.

**Pins, pipeline, updates**
12. **v1 pins** (`engines/engines.lock`: version, URL, sha256 and upstream signing key for each Engine and static dep):
    - Engines: strongSwan 6.1.0, OpenVPN 2.7.9, openconnect 9.21.
    - OpenSSL 3.5.x LTS (supported to 2030; steadier than 4.x for a strongSwan that may stay frozen for years).
    - lz4, lzo 2.10, libxml2 and zlib at their current releases.
13. **Repo and CI.**
    - The repo holds `engines/<name>/{build.sh, patches/}` plus `engines.lock`.
    - A separate `engines` GitHub Actions workflow builds on three runners:
      - `macos-26` (arm64, deployment target 26.0);
      - `ubuntu-24.04` and `ubuntu-24.04-arm`, each inside an `ubuntu:24.04` container.
    - Each build is keyed by a hash of (lock + patches + scripts). It publishes an `engines-<hash>` bundle: binaries, upstream source tarballs, patches, build scripts and a licence fragment.
    - A product release uses a named bundle and never rebuilds Engines.
    - Reproducibility is best effort (pinned toolchain images, `SOURCE_DATE_EPOCH`) and not a release gate. Sigstore attestations give provenance.
14. **macOS signing.** At product-release time, each Engine Mach-O is signed on its own, inside-out before the app:
    - Developer ID, `--options runtime --timestamp`, no entitlements;
    - its own identifier `space.noomz.tunnelkeeper.engine.<name>` (frozen like the other identifiers from "Packaging and distribution").

    The one `.dmg` notarization covers them. Before it spawns an Engine, the Daemon checks the Engine's code signature: team plus identifier.
15. **Licence artefacts.** The per-release source bundle and `THIRD-PARTY-LICENSES` cover every statically linked dependency (OpenSSL, lzo, lz4, libxml2, zlib), not only the three Engines. The "no GPL linked into our binaries" CI check covers tunnelkeeper's own binaries and skips `Contents/Helpers` and `/usr/libexec/tunnelkeeper`.
16. **Update cadence.**
    - Before each tunnelkeeper release, a lock-bump PR moves OpenVPN, openconnect, OpenSSL and the small deps to their latest stable patch or minor release.
    - strongSwan follows 6.x the same way until a release drops IKEv1. From then on it is frozen on the last IKEv1 release and gets backports only.
    - A major Engine bump (OpenVPN 2.8, strongSwan 7) needs the lab test pass from "Testing strategy" before it ships.
17. **Security updates.**
    - CI runs a weekly OSV/advisory scan over `engines.lock` and opens an issue on a hit.
    - A High or Critical CVE in a shipped Engine or dependency gets a patch release within 7 days, best effort.
    - The maintainer backports fixes to the frozen strongSwan. When a backport becomes impractical, that triggers the out-of-scope Rust IKEv1 Engine.

**Handed to "Testing strategy":** prove the bundled charon against KWI again (no `osx-attr`, the Daemon applies DNS and routes); confirm the IKEv2 EAP plugin set on the FortiGate-VM; gate openconnect's OpenSSL backend (fake servers, Forti SSL DTLS); run the engines and product builds on macOS 26.
