# Verify macOS daemon registration and notarization

Labels: wayfinder:task
Type: task
Status: resolved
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

## Answer

Resolved on 2026-11-18 (AFK, with the maintainer's help for approval and sudo). Tested on **macOS 27.2.1** (26B131), Apple Silicon. macOS 26 (current−1) is untested, as in "Check macOS keychain prompts for signed builds". The throwaway bundle `TKProbe.app` (`dev.tk.probe.*` labels, so no clash with real labels) copied the planned layout:
- `Contents/MacOS/TKProbe`: GUI stub. It calls `SMAppService`.
- `Contents/MacOS/tunnelkeeper`: one binary for the CLI and the Daemon. With `daemon` as its argument it logs uid/euid/argv0/exe to a root-owned log.
- `Contents/Library/LaunchDaemons/dev.tk.probe.daemon.plist`: `BundleProgram Contents/MacOS/tunnelkeeper`, `ProgramArguments [tunnelkeeper, daemon]`, `AssociatedBundleIdentifiers [dev.tk.probe.gui]`, RunAtLoad + KeepAlive.

Signing was inside-out (the nested binary first, then the app), with `--options runtime --timestamp` and no `--deep`. `codesign --verify --strict --deep` passes. The Developer ID identity was used; nothing about it is recorded here.

**Results**

| # | Step | Result |
|---|---|---|
| 1 | Register `SMAppService.daemon(plistName:)` + `.mainApp` from the GUI binary (running it from the shell and launching it with `open` behave the same) | `daemon.register()` throws `SMAppServiceErrorDomain` 1 "Operation not permitted". That is the documented signal for "needs approval". Both services go to `requiresApproval`. `mainApp.register()` returns OK |
| 2 | The maintainer turns on TKProbe in System Settings → Login Items & Extensions | Both become `enabled`. launchd starts the daemon **as root** (uid 0, euid 0) from `<bundle>/Contents/MacOS/tunnelkeeper`, argv0 `tunnelkeeper`. In BTM it is a `daemon` item whose parent is the app item, so it shows under the app's name |
| 3a | Upgrade at the same path: `rm -rf` the bundle and drop a rebuilt, re-signed copy there (new CDHash, changed plist) | Still `enabled`. Relaunches run the new binary. **No new approval** |
| 3b | Move the bundle to another directory | `status` still says `enabled`, but launchd fails: `spawn failed`, last exit 78 `EX_CONFIG`. The registration stays bound to the old path. Calling `register()` again from the new path returns OK and **changes nothing**. `unregister()` + `register()` returns `notRegistered` + "Operation not permitted", so the user must **approve again** |
| 3c | Replace with a fresh copy at the moved path | Still broken (same as 3b): only the registered path counts |
| 4 | Plain `/Library/LaunchDaemons` plist pointing at a root-owned binary, installed and `launchctl bootstrap`ed by root (the CLI-only/Homebrew analogue) | Runs as root at once. BTM records a `legacy daemon` that is **enabled and allowed by default**, filed under the developer name. It needs no approval toggle; the user can switch it off in Login Items |
| 5 | `notarytool submit` (zip via `ditto`) + `stapler staple` | **Accepted**, `issues: null`. The ticket covers both Mach-Os. `stapler validate` OK. A copy with the quarantine xattr set passes `spctl -a -t exec` as "Notarized Developer ID" and launches. A bare Mach-O fails `spctl -t exec` with "does not seem to be an app": that is expected, because a bare binary cannot carry a stapled ticket and relies on the online check |

**Facts for "Packaging and distribution"**
1. **The app bundle path is the registration.** Install it at one fixed path (`/Applications/<App>.app`). An in-place upgrade (cask upgrade, drag-replace at the same path, self-update) keeps the Daemon approved. A move silently breaks the Daemon while `SMAppService.status` still reports `enabled`.
2. **Do not trust `status` as a health check.** The GUI must confirm the Daemon by connecting to its socket. If it cannot connect and the bundle path is not the registered one, it should guide the user through unregister → register → approve.
3. **First run needs one user approval** (System Settings toggle). It cannot be done from a script. `SMAppService.openSystemSettingsLoginItems()` opens the right pane.
4. **CLI-only installs work with a plain root-installed plist**, enabled by default, with no toggle. It needs root to install. A CLI-only path needs no app bundle.
5. **Notarization works with the existing notarytool keychain profile** for this team (the profile name and secret are kept out of this repo). There is no Developer ID **Installer** certificate (`security find-identity -v` lists only Developer ID Application). Shipping a `.pkg` would need one; a `.dmg`/zip/cask does not.
6. The real GUI is Tauri, so it will call `SMAppService` through Rust FFI (objc2 or a small Swift shim). Not tested here.

**Notifications:** a background-items notification appeared during the approval steps, and the maintainer allowed it. Whether step 2 (SMAppService) or step 4 (the plain plist) raised it, or both, was not told apart.

Probe sources, scripts and raw logs: outside this repo (session scratchpad), with the team ID redacted. Cleanup: the probe's SMAppService entries are unregistered. The plain daemon is removed by the maintainer's sudo cleanup script. `sfltool resetbtm` was not used.
