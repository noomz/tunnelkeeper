# Implementation language

Labels: wayfinder:grilling
Type: grilling
Status: resolved
Assignee: noomz
Blocked by: 05

## Question

Which language is the Daemon (and CLI) written in, given the Engine choices — Rust, Go, Swift/C, other?

## Answer

Decided in a grilling session on 2026-11-15. No ADR: Rust for a root daemon is the expected choice, not a surprising one.

1. **Rust (stable)** for the Daemon and the CLI. The async runtime is `tokio`, which fits `rtnetlink`, `zbus` and a VICI client.
2. **One binary.** `tunnelkeeper daemon run` is the launchd/systemd entry point. The other subcommands are the CLI Client, which talks to the Daemon only through the API, never in-process.
3. **GUI language stays open.** The Daemon↔Client API is language-neutral. The GUI may reuse the Rust API crate but doesn't have to ("GUI toolkit: native vs. cross-platform").
4. **Native OS APIs, not shelling out.**
   - macOS: a `PF_ROUTE` socket for routes, `SCDynamicStore` for DNS, and utun opened as a socket.
   - Linux: netlink, plus D-Bus to systemd-resolved.

   Shelling out (`route`, `scutil`, `ip`, `resolvectl`) is allowed only as a documented fallback, such as the resolv.conf fallback.
5. **`unsafe` is confined.** `#![forbid(unsafe_code)]` everywhere except `tunnelkeeper-platform` (macOS FFI, utun, `PF_ROUTE`, Linux tun ioctls). CI runs `cargo-deny` (licence and source allowlist) and `cargo-audit`.
6. **Cargo workspace:**
   - `tunnelkeeper` (bin: Daemon + CLI);
   - `tunnelkeeper-api` (wire types + client);
   - `tunnelkeeper-platform` (the OS layer);
   - one Engine-adapter module per Engine inside the Daemon.

   Finer crate splits are left to `build`.
7. **Targets:** `aarch64-apple-darwin`, and Linux `x86_64` + `aarch64` on glibc. No Intel Mac, no musl (the bundled Engines are dynamic C builds anyway).
