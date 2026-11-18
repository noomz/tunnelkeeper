# Packaging and distribution

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz
Blocked by: 16

## Question

How does v1 reach users, per platform?

- **macOS.** Homebrew cask vs. a signed `.pkg` vs. a `.dmg`; how the Daemon gets registered (from "Verify macOS daemon registration and notarization"); a CLI-only install path or not; uninstall that removes the Daemon and reverts the state journal.
- **Linux.** `.deb` (Ubuntu 24.04, Debian 13) and AUR (Arch/Omarchy); the split into `tunnelkeeper` + `tunnelkeeper-gui` is fixed by "GUI toolkit: native vs. cross-platform". The systemd unit, the `tunnelkeeper` group, and the bounded capabilities from "Daemon architecture and privilege model".
- **Keychain constraint.** A keychain item must trust both the CLI and the GUI, so both binaries must be on disk when a Client writes it, and dev builds need a stable signing identity ("Check macOS keychain prompts for signed builds").
- **Updates.** Package manager only, or an in-app updater?
- **Release artefacts.** Where the per-release Engine source tarballs and `THIRD-PARTY-LICENSES` ("Licence") are published.

## Answer

Resolved on 2026-11-18 (grilling with the maintainer).

**macOS**
1. One notarized, stapled `.dmg` holds `Tunnelkeeper.app`, with the single `tunnelkeeper` CLI/Daemon binary inside the bundle (the layout from "Verify macOS daemon registration and notarization"). A Homebrew cask installs the same `.dmg`. No `.pkg` (there is no Developer ID Installer certificate).
2. The CLI reaches `PATH` only by symlink to the signed binary in the bundle: the cask `binary` stanza, or the GUI's "Install command-line tool" item (`/usr/local/bin/tunnelkeeper`, one admin prompt). No second copy, so the keychain ACL keeps matching.
3. No CLI-only macOS install in v1. Headless users install the app and approve the Daemon once.
4. First run: the GUI calls `SMAppService.daemon.register()` and opens Login Items. Daemon health is judged only by connecting to the socket, never by `SMAppService.status`. If the socket is unreachable and the app is not at its registered path, the GUI walks the user through unregister → register → approve. The app runs only from `/Applications` and offers to move itself there. A CLI that cannot reach the socket says to open Tunnelkeeper.app.
5. Uninstall (GUI item, `tunnelkeeper uninstall`, cask `uninstall`): the Daemon tears down every Tunnel and reverts its state journal, then the Daemon is unregistered. Profiles and keychain items are kept. Cask `zap` also removes the Profile store and logs. Keychain items are never deleted automatically; the docs say how to remove them.
6. Updates: `brew upgrade` only. `.dmg` users update by hand. No in-app updater or update check.

**Linux**
1. One `.deb` per architecture (amd64, arm64), built on Ubuntu 24.04 (the older glibc) and also covering Debian 13, served from a signed static apt repository so `apt upgrade` delivers updates. Arch gets an AUR `tunnelkeeper-bin` split package built from the same prebuilt release tarballs (not from source). Both are split into `tunnelkeeper` and `tunnelkeeper-gui`.
2. `postinst` creates the `tunnelkeeper` system group but adds no user to it. The CLI and GUI detect a missing membership and print the exact `usermod -aG` command.
3. The systemd unit is enabled and started on install. `prerm` stops it (the Daemon reverts its journal on stop). `purge` removes the Profile store.
4. `tunnelkeeper-gui` starts at login via an `/etc/xdg/autostart` entry.

**Releases**
- Every release is published on GitHub Releases: the `.dmg`, the `.deb`s, the Linux tarballs, the Engine source tarballs + patches + build scripts, `THIRD-PARTY-LICENSES`, and `SHA256SUMS`. Provenance comes from GitHub artifact attestations (Sigstore). The apt repo has its own GPG key.

**Identifiers** (frozen from the first signed release: the keychain ACL matches on identifier + team, so a change orphans saved items)
- Prefix: `space.noomz`.
- GUI bundle ID `space.noomz.tunnelkeeper`; CLI/Daemon code-signing identifier `space.noomz.tunnelkeeper.cli`; Daemon launchd label and plist `space.noomz.tunnelkeeper.daemon`; keychain service names `space.noomz.tunnelkeeper.<profile>`.

**Ruled out of scope:** a CLI-only macOS install, a `.pkg`, an in-app auto-updater, RPM/Fedora.

**Left to "Engine build pipeline":** where the Engines sit inside these packages and how they are signed.
