# Check macOS keychain prompts for signed builds

Labels: wayfinder:task
Type: task
Status: open
Assignee: noomz

## Question

On macOS 26 (Apple Silicon), how often does the "wants to use your confidential information" keychain dialog appear for tunnelkeeper's login-keychain items when the CLI and the GUI are signed with the maintainer's Developer ID Application identity? The identity is in the maintainer's login keychain; never copy it or its team details into this repo.

AFK, with two tiny test binaries, "cli" and "gui", both signed with Developer ID and with different identifiers:
1. "gui" writes a generic-password item; "cli" reads it. Record the dialog, and whether "Always Allow" sticks.
2. Rebuild and re-sign both (a new cdhash, same team and identifier), which simulates an upgrade. Read again. Expected: no dialog, because the designated requirement is identifier + team. Confirm it.
3. Try the data-protection keychain with a shared `keychain-access-groups` entitlement. Can a bare CLI binary use one without an embedded provisioning profile? If it can, neither binary sees any dialog.
4. For comparison only (unsigned dev builds): repeat step 2 ad-hoc signed and record the dialogs.

Context from "Credential storage and secret flows": the CLI and the GUI share per-Profile keychain items and answer prompts silently from them. A dialog after every upgrade would break the silent path. The result decides the item ACL setup and whether dev builds need a stable self-signed certificate.
