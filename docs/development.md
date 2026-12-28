# Development

## Build and test

You need Rust 1.90 or later. On Ubuntu 24.04 the tray app also needs the packages that `ci/tauri_linux_deps.sh` installs.

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

`cargo test` runs level L0: unit tests and Daemon tests against an in-memory platform and scripted fake Engines. It needs no root and changes nothing on your machine.

The other levels:

| Level | What it runs | How |
|---|---|---|
| L1 | The real Daemon and bundled Engines against stand-in Gateways in containers. Linux, root. | `ci/l1/run.sh` |
| L2 | The same idea on macOS, under launchd. Root. | `ci/l2/local.sh` (in a throwaway Tart VM) |
| L3 | A real FortiGate lab. Optional, manual, only when a licensed FortiGate exists. | [l3-fortigate.md](l3-fortigate.md) |
| L4 | One run against a real FortiGate (REFGW) with the bundled charon, plus the GUI checklist. Manual, per release. | [l4-refgw.md](l4-refgw.md), [gui-checklist.md](gui-checklist.md) |

L1 and L2 change routes and DNS. Run them on a throwaway machine or VM, not on the machine you work on.

Before you open a pull request, run what the `lint` job in `.github/workflows/pr.yml` runs: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and the `ci/*_check.sh` scripts.

Commits need a `Signed-off-by` line that matches the author: `git commit -s`.

This repository is public, and so is every old commit. Before you push, run:

```sh
ci/public_tree_check.py --deny .planning/denylist.txt
```

It reads all history and fails on scratch folders, home directories, public IP addresses and tailnet host names. The deny list is a file of your own with the names and addresses you must not publish, one regular expression per line. Keep it out of git: `.planning/` is ignored. Without `--deny` the script runs the same checks as CI. For examples, use `192.0.2.0/24` addresses and `example.com` names.

## Signing identity on macOS

On macOS the Daemon starts an Engine only when the Engine is signed with the same certificate as the Daemon itself. An unsigned or ad-hoc signed Daemon refuses every Engine. This is why a plain `cargo build` cannot bring up a Tunnel on macOS: the tests cover it, a real connection needs a signed build.

A release is signed with a Developer ID certificate, which is not in this repository. For development, one self-signed code-signing certificate for every binary is enough.

`ci/l2/sign.sh` creates such a certificate in a temporary keychain, runs one command with it, and deletes the keychain afterwards:

```sh
TK_NO_TIMESTAMP=1 ci/l2/sign.sh /tmp/tk-sign --run packaging/macos/build.sh
```

It needs an Apple Silicon Mac, `cargo install tauri-cli --version 2.12.5 --locked`, Python 3.11 or later, and the `gh` command signed in (it downloads the Engine bundle from this repository's releases).

This builds `target/release/macos/Tunnelkeeper.app` and a `.dmg` that is not notarized. macOS Gatekeeper does not accept a self-signed app on first open: use it on a development machine or VM only.

Notes:

- `sign.sh` does not touch your keychain search list unless you set `TK_L2_KEYCHAIN_SEARCH=1`. Set that only on a throwaway machine (CI does), where `codesign` cannot find the identity without it.
- To sign with an identity you already have, set `TK_SIGN_IDENTITY` (and `TK_SIGN_KEYCHAIN` if needed) and run `packaging/macos/build.sh` directly. Its header lists every variable.
- Never commit an identity name, a team ID or a notarization profile.
- The app embeds Sparkle (auto-update) from Sparkle's GitHub release, checked against the version and sha256 pinned in `packaging/macos/sparkle-fetch.sh` and cached in `~/.cache/tunnelkeeper-sparkle`. A notarized build also needs `TK_SPARKLE_ACCOUNT`: the login keychain account of the Sparkle key whose public key is `SUPublicEDKey` in `crates/tunnelkeeper-gui/macos/Info.plist`. Never commit that account name.
- The Sparkle feed (`appcast.xml` on the `gh-pages` branch) is updated on the release machine after the release is published: `TK_SPARKLE_ACCOUNT=<account> TK_APPCAST_NOTES=<notes file> packaging/release/publish-local.sh v<version> appcast`. It downloads the dmg from the release URL, checks it against the attested `SHA256SUMS`, signs it with the key in the login keychain, and shows the new feed. It pushes only with `TK_PUBLISH=1`. The notes file holds plain text, one note per line, at most 20. `ci/release_appcast_test.sh` tests it without network or keychain.
- To try an update end to end, build with a test feed and a test key: `TK_TEST_UPDATES_FEED=<https feed URL> TK_TEST_UPDATES_ACCOUNT=<test key account> packaging/macos/build.sh`. The app then reads that feed and trusts that key. The dmg is named `…-arm64-test.dmg`, the last line says NOT FOR RELEASE, and the script refuses it with `TK_NOTARY_PROFILE`, with the production feed, or with the production key. `ci/macos_build_override_test.sh` tests the refusals.
- `sign.sh` makes a new certificate on every run. Replacing an installed self-signed (or ad-hoc) build with one signed by another certificate turns the Daemon's Login Items entry off: macOS identifies an app that has no team ID by its certificate, sees a new app, and marks the entry as not allowed. Until the entry is turned on again, `launchctl print system/space.noomz.tunnelkeeper.daemon` shows `spawn failed` and `last exit code = 78: EX_CONFIG`. The menu shows "Almost done…": choose "Open Login Items…" and turn Tunnelkeeper on, and the Daemon starts. A Developer ID build is identified by its team, so a renewed release certificate does not do this.

On Linux there is no signature: the Daemon checks that each Engine file and its directories are owned by root and not writable by others, and a packaged build also checks each Engine's SHA-256.

## Engines

The Engines (OpenVPN, OpenConnect, strongSwan's charon) are built by the `engines` workflow from the pinned sources in `engines/` and published as a bundle. Package builds fetch that bundle and check it against `packaging/engines.sha256`; they never rebuild it.

## Where things are

- `SPEC.md` and `spec/`: the specification the code is built against.
- `GLOSSARY.md`: the project's vocabulary.
- `docs/adr/`: architecture decisions.
- `crates/`: the Rust workspace. `packaging/`: macOS, Linux and release scripts. `ci/`: checks and test runners.
