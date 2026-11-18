# Packaging and distribution

Labels: wayfinder:grilling
Type: grilling
Status: open
Assignee: noomz
Blocked by: 16

## Question

How does v1 reach users, per platform?

- **macOS.** Homebrew cask vs. a signed `.pkg` vs. a `.dmg`; how the Daemon gets registered (from "Verify macOS daemon registration and notarization"); a CLI-only install path or not; uninstall that removes the Daemon and reverts the state journal.
- **Linux.** `.deb` (Ubuntu 24.04, Debian 13) and AUR (Arch/Omarchy); the split into `tunnelkeeper` + `tunnelkeeper-gui` is fixed by "GUI toolkit: native vs. cross-platform". The systemd unit, the `tunnelkeeper` group, and the bounded capabilities from "Daemon architecture and privilege model".
- **Keychain constraint.** A keychain item must trust both the CLI and the GUI, so both binaries must be on disk when a Client writes it, and dev builds need a stable signing identity ("Check macOS keychain prompts for signed builds").
- **Updates.** Package manager only, or an in-app updater?
- **Release artefacts.** Where the per-release Engine source tarballs and `THIRD-PARTY-LICENSES` ("Licence") are published.
