# Write v1 SPEC.md

Labels: wayfinder:task
Type: task
Status: resolved
Blocked by: 14, 15, 16, 17, 18, 19
Assignee: noomz

## Question

Write the v1 `SPEC.md` at the repo root with the `spec` skill, from the resolved tickets and ADRs on this map: scope, architecture, the Engine per Protocol, the privilege model, the Daemon↔Client API, the GUI approach, the licence and the key invariants. No implementation code. Done when `SPEC.md` is ready to hand to `build`.

## Answer

Resolved on 2026-11-18. The maintainer approved it. [`SPEC.md`](../../../SPEC.md) at the repo root was written with the `spec` skill from tickets 01–19 and ADRs 0001–0004, with later amendments merged in, not the superseded text:
- no system-binary override;
- no `kernel-libipsec`;
- one charon for now;
- no CLI-only macOS install;
- static, self-contained Engines;
- no `remember`/`forget`;
- SAML in the browser first.

**Shape:**
- §G: the goal.
- §C: scope, the Engine per Protocol, architecture and privilege, language and crates, API, secrets, routing/DNS, Profiles, GUI, packaging, licence, test levels.
- §I: 10 interfaces.
- §V: 35 invariants, each naming its test or checklist item.
- §T: 40 tasks, spikes first.
- §B: empty.

**Judgment calls made while writing:**
- **Format.** `FORMAT.md` does not exist anywhere. The format follows the `spec` and `build` skill texts: §T columns `id|status|task|cites`, statuses `.`/`~`/`x`.
- **Test levels renamed.** "Testing strategy" calls its tiers T0–T4. The spec calls them L0–L4, because `build` uses `§T.n` for task ids.
- **Crate split.** `tunnelkeeper-daemon` (lib) never depends on `tunnelkeeper-import` or `tunnelkeeper-keychain`, so a `cargo tree` check in CI proves V14 (the Daemon parses no foreign formats) and V35 (the Daemon never touches user secret stores). This departs from "Profile format and import" point 9 ("one shared crate does both"): validation stays shared, parsing moves to a Clients-only crate.
- **Undecided values** are marked `?` and gathered in §T.7: the socket path, the state/journal dir, the log location, frame/queue bounds, prompt deadlines, the backoff schedule, crate names, the `status` CLI shape and some event field names. The Linux Engine-integrity check (V12) is also `?`.
- **Open verifications become early spikes** (T2–T6), each with its fallback: hosted `macos-26` utun, utun with openvpn `-noexec`, `SMAppService` from Rust, `globalprotectcallback:` from Tauri, and the FortiGate-VM licence.
- **Kept out of the spec:** Gateway addresses, credentials and Developer ID details.
