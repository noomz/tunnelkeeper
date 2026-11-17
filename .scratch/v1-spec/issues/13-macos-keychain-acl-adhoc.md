# Check macOS keychain prompts for ad-hoc-signed builds

Labels: wayfinder:task
Type: task
Status: open

## Question

On macOS 26 (Apple Silicon), how often does the "wants to use your confidential information" keychain dialog appear for tunnelkeeper's login-keychain items when its binaries are ad-hoc signed? AFK: build two tiny ad-hoc-signed binaries ("cli" and "gui"). Have one write a generic-password item and both read it, then rebuild one (a new cdhash, which simulates an upgrade) and read again. Record each dialog: on first read by the other binary, and after the rebuild with and without "Always Allow". Repeat with a stable self-signed signing certificate, and note what a Developer ID signature would change.

Context from "Credential storage and secret flows": the CLI and the GUI share per-Profile keychain items and answer prompts silently from them. A dialog after every upgrade would break the silent path, so the result decides between ad-hoc signing, a stable self-signed certificate, or Developer ID at release time (packaging fog).
