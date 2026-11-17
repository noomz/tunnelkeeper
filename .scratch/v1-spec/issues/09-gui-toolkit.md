# GUI toolkit: native vs. cross-platform

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Blocked by: 08
Assignee: noomz

## Question

Is the tray/menubar GUI native per platform (SwiftUI on macOS, GTK/Qt on Linux) or one cross-platform codebase (e.g. Tauri), and how does it host SAML browser login? ("Implementation language" leaves the GUI language open; reusing the Rust `tunnelkeeper-api` crate is allowed, not required.)

Context from "Daemon ↔ Client API": the GUI is a Client like the CLI, with the same powers. It declares `caps:["saml"]` if it hosts SAML logins in a webview. It must check scheme, origin and redirects, and submit only the cookie, bound to the prompt id.

## Answer

Decided on 2026-11-16 by grilling. A research pass checked the toolkit facts; the user accepted every recommendation.

1. **Tauri 2, in Rust, one codebase for macOS and Linux.** The GUI reuses the `tunnelkeeper-api` crate. Prompt windows are small webview windows. Native SwiftUI + GTK was rejected because it means two codebases, two languages and the API client written twice. Rust-native tray crates + egui/iced were rejected because you assemble more pieces and gain little.
2. **SAML is hosted through Tauri plus native hooks.** wry/Tauri cannot read response headers, and GlobalProtect returns `prelogin-cookie` / `portal-userauthcookie` / `saml-username` in response headers (or in an HTML-comment form). So the SAML window uses `with_webview` to reach native WebKit: `WKNavigationDelegate` navigation responses + `WKHTTPCookieStore` on macOS, and `decide-policy` RESPONSE + `WebKitCookieManager` on Linux. Forti `SVPNCOOKIE` (HttpOnly) is read from the cookie store. Prior art: yuezk/GlobalProtect-openconnect `gpauth`. It is GPL-3.0, so we read it for reference only and copy no code.
3. **The SAML window is locked down** beyond the API's scheme/origin/redirect checks: a fresh, non-persistent website data store for each login; no JavaScript bridge between the page and the app; `https`-only navigation (except the Gateway's final redirect); and the window closes once the cookie is submitted with its prompt id. As a result the user signs in to the IdP (and does MFA) on every login. Whether to keep an IdP session belongs to "Credential storage and secret flows".
4. **A separate per-user program.** On macOS it is a menubar-only app bundle (`ActivationPolicy::Accessory`); on Linux it is `tunnelkeeper-gui`. One copy runs per logged-in session and attaches to the Daemon socket like any Client. A LaunchAgent / login item (macOS) or XDG autostart (Linux) starts it at login. Start-at-login is on by default, and the user can turn it off. The Daemon never launches the GUI.
5. **Packaging split.** Linux ships two packages: `tunnelkeeper` (Daemon + CLI, no GUI libraries) and `tunnelkeeper-gui`. macOS ships one bundle with everything.
6. **v1 scope.** A tray/menubar menu listing Profiles with connect/disconnect and each Tunnel's state; an icon that changes for any-up, connecting and needs-input; prompt windows built from the typed prompt fields; a SAML login window; desktop notifications for up, dropped, reconnecting and failed. The only setting is "Start at login". There is no log viewer, no Profile editor and no settings window beyond that.
7. **When a prompt window opens.** It opens with focus when the GUI started the Tunnel (`requested_by` is its own connection) or when the Daemon raised the prompt itself (mid-life re-auth, reconnect). Any other prompt gets a menu badge plus a notification, so a CLI-started login is never interrupted.
8. **Linux tray: StatusNotifierItem/AppIndicator only.** It works on KDE, Waybar (Omarchy) and Ubuntu GNOME (bundled extension). Stock Debian 13 GNOME needs the AppIndicator extension; this is documented. There is no GNOME Shell extension and no fallback window. Tauri's Linux tray gives no click events, so all interaction goes through the menu, which the scope in point 6 already assumes. If the tray falls short, swapping only the tray to `ksni` is a build detail.
9. **No secrets decided here.** Whether the GUI reads a keychain/libsecret entry and answers prompts automatically belongs to "Credential storage and secret flows".

Amended by "Credential storage and secret flows" (2026-11-17): point 3 now covers only the fallback. When the Gateway supports a browser flow, SAML opens in the user's default browser first, and the locked-down built-in window is the fallback or the user's choice. Point 9 is decided there: Clients answer silently from tunnelkeeper's own keychain items.
