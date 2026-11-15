# GUI toolkit: native vs. cross-platform

Labels: wayfinder:grilling
Type: grilling
Status: open
Blocked by: 08

## Question

Is the tray/menubar GUI native per platform (SwiftUI on macOS, GTK/Qt on Linux) or one cross-platform codebase (e.g. Tauri), and how does it host SAML browser login? ("Implementation language" leaves the GUI language open; reusing the Rust `tunnelkeeper-api` crate is allowed, not required.)

Context from "Daemon ↔ Client API": the GUI is a Client like the CLI, with the same powers. It declares `caps:["saml"]` if it hosts SAML logins in a webview. It must check scheme, origin and redirects, and submit only the cookie, bound to the prompt id.
