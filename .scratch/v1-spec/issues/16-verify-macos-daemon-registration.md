# Verify macOS daemon registration and notarization

Labels: wayfinder:task
Type: task
Status: open
Assignee: noomz

## Question

Does the planned macOS bundle layout register, launch, and pass notarization? Record what works and what each step needs.

AFK where possible, with a throwaway test bundle signed by the maintainer's Developer ID Application identity (keep the identity and its team details out of this repo):
1. A GUI `.app` that carries the CLI/Daemon binary inside it (the layout that "Check macOS keychain prompts for signed builds" points to: both Clients on disk when an item is written).
2. Register the Daemon with `SMAppService.daemon(plistName:)` from the GUI. Record the approval flow (System Settings → Login Items), whether it runs as root, and what happens after the bundle is moved or upgraded.
3. Register the per-user GUI login item (`SMAppService.mainApp` or an agent), as "GUI toolkit: native vs. cross-platform" requires.
4. Compare with a plain `/Library/LaunchDaemons` plist installed by a `.pkg` or by the CLI (for a CLI-only install via Homebrew).
5. Notarize the bundle with `notarytool` and staple it. **HITL:** the notarytool credentials (an App Store Connect API key or an app-specific password) must come from the maintainer. Record where they are kept, never their values. Note whether a Developer ID Installer certificate is needed (only if we ship a `.pkg`).

The result decides the macOS install layout in "Packaging and distribution".
