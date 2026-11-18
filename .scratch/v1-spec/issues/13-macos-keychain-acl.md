# Check macOS keychain prompts for signed builds

Labels: wayfinder:task
Type: task
Status: resolved
Assignee: noomz

## Question

On macOS 26 (Apple Silicon), how often does the "wants to use your confidential information" keychain dialog appear for tunnelkeeper's login-keychain items when the CLI and the GUI are signed with the maintainer's Developer ID Application identity? The identity is in the maintainer's login keychain; never copy it or its team details into this repo.

AFK, with two tiny test binaries, "cli" and "gui", both signed with Developer ID and with different identifiers:
1. "gui" writes a generic-password item; "cli" reads it. Record the dialog, and whether "Always Allow" sticks.
2. Rebuild and re-sign both (a new cdhash, same team and identifier), which simulates an upgrade. Read again. Expected: no dialog, because the designated requirement is identifier + team. Confirm it.
3. Try the data-protection keychain with a shared `keychain-access-groups` entitlement. Can a bare CLI binary use one without an embedded provisioning profile? If it can, neither binary sees any dialog.
4. For comparison only (unsigned dev builds): repeat step 2 ad-hoc signed and record the dialogs.

Context from "Credential storage and secret flows": the CLI and the GUI share per-Profile keychain items and answer prompts silently from them. A dialog after every upgrade would break the silent path. The result decides the item ACL setup and whether dev builds need a stable self-signed certificate.

## Answer

Resolved on 2026-11-18 (AFK). Tested on **macOS 27.2.1** (26B131), Apple Silicon, not the macOS 26 that the question names. Two Swift probes, `cli` and `gui`, were built from one source. They have different identifiers (`dev.tk.probe.cli` / `dev.tk.probe.gui`) and are signed with the maintainer's Developer ID Application identity, `--options runtime --timestamp`. Both probes turn keychain UI off (`SecKeychainSetUserInteractionAllowed(false)`), so a read that needs the user's approval returns **-25293 `errSecAuthFailed`** (not -25308). The writer's own reads return 0. **Control:** with UI allowed, the 1a and 4b reads return -25308 "User interaction is not allowed" instead. The agent's shell has no UI session, so the dialog itself was never shown or seen. Below, "approval needed" means the keychain refused a silent read; in a logged-in GUI session it is the "wants to use your confidential information" dialog. To see it, run the 1a case by hand in Terminal. All test items were deleted afterwards by the probes; none remain.

**Results (legacy file-based login keychain, generic password)**

| # | Setup | Reader | Result |
|---|---|---|---|
| 1a | `gui` writes with the default ACL | `cli` | -25293: **approval needed** |
| 1b | `gui` writes with an ACL that trusts itself + `cli` (`SecAccessCreate` + `SecTrustedApplicationCreateFromPath`) | `cli` | 0: silent |
| 2 | Rebuild + re-sign both (new CDHashes, same identifier + team) | `gui` on 1a, `cli` on 1b | 0 and 0: silent. `cli` on 1a is still -25293 |
| 2b | Rebuild again **at a different path** | `cli` / `gui` on 1b | 0 / 0: silent |
| 4 | Ad-hoc signed, `gui` writes trusting itself + `cli` | `cli` | -25293: approval needed, even though `cli` is in the ACL |
| 4b | Ad-hoc rebuild + re-sign | `gui` (owner) | -25293: approval needed, even for the owner |
| 3 | Data-protection keychain, Developer ID, no entitlements | `cli` | `SecItemAdd` -34018 (missing entitlement) |
| 3b | Same + `keychain-access-groups` (with and without `application-identifier`), no provisioning profile | `cli` | **killed at launch** (exit 137, SIGKILL by AMFI) |

**Two gates, read from the item's ACL dump**
- **Partition list.** Developer ID writes `teamid:<TEAM>`, so every binary from our team passes. Ad-hoc writes `cdhash:<writer's cdhash>`, so only that exact build passes: any other binary, and any rebuild, needs approval (4, 4b).
- **Trusted-app ACL** on Decrypt. It defaults to the writer only (1a). Each entry matches by designated requirement (identifier + team anchor), not by path or CDHash (2, 2b). With Developer ID the partition gate always passes, so this ACL is the gate that matters.

**Decision for the item ACL setup**
1. Every tunnelkeeper keychain item is written with an explicit access that trusts **both** the CLI and the GUI (`SecAccessCreate` with the CLI and GUI binaries as trusted applications). Whichever Client writes it, the other then reads it silently, and upgrades never prompt. Both binaries must be on disk at write time: `SecTrustedApplicationCreateFromPath` on a missing path fails with 100002 (ENOENT). When the other binary is missing (for example a CLI-only install), the writer trusts only itself. The other binary's first read then needs approval once.
2. The APIs are deprecated (`SecAccess*`, `SecTrustedApplication*`) but work on 27.2.1. Keep them behind the macOS keychain module so a later move is one place.
3. The data-protection keychain with a shared access group is **not** usable by a bare CLI binary: the entitlement needs an embedded provisioning profile, which only a bundle can carry. It is a future option only if both binaries live in a bundle with a Developer ID provisioning profile. That was not tested here.
4. **Dev builds need a stable signing identity.** Ad-hoc builds need approval after every rebuild, even for the item's own writer. Local dev builds should sign with one fixed certificate (the Developer ID identity, or a self-signed code-signing certificate). Not verified: a self-signed cert has no team ID, so its partition entry may not be team-scoped and may need its own test. The Developer ID identity is the proven choice. The `build` doc should say so.

**Not tested:** whether "Always Allow" sticks. It needs a human click. It should add the requester to the same ACL as 1b, which 2 shows survives upgrades. The answer does not depend on it, because point 1 avoids the dialog altogether. Also not tested: macOS 26 (the "current−1" target). The partition and ACL model has been unchanged since 10.12, so no difference is expected.

Raw logs: outside this repo (session scratchpad), with the team ID redacted.
