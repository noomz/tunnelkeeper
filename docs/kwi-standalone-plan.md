# Verify KWI without FortiClient

See the [KWI runbook](l4-kwi.md#kwi-standalone-acceptance) for the one-time T70 checks and evidence template. T70 requires separate operator authorization.

The reviews below describe earlier drafts. Their instructions and status notes are historical.

## Review, 2026-12-16

Verdict: the test design is sound. Fix findings 1 to 3 before T69 starts. Status of every finding: open. [Superseded 2026-12-16: the revised plan above and `SPEC.md` T69, T70, V50 address findings 1 to 9 and the small ones. Findings 3 and 8 complete when T69 moves the cases and adds the evidence index.]

### Blocks T69

1. **The V50 check in T69 cannot fail.** `ci/invariant_xref.sh` matches V50's test name against any heading in `docs/*.md`. It passes today because of the heading "KWI standalone acceptance" in this file. Run on a copy without this file, it fails with "V50: KWI standalone acceptance: no heading or checklist line in docs/". So the check passes even when `docs/l4-kwi.md` is unchanged. Fix: keep that heading in one file only. Put the cases in `docs/l4-kwi.md` and point V50 and `spec/C.test.md` there.
2. **The T70 pass rule can be unpassable and disagrees with the spec.** This plan requires the coexistence comparison to pass. That case has two outcomes that are not a pass: it stops when another IKE daemon owns the ports, and a remaining helper means it is no standalone proof. `spec/C.test.md` calls the comparison "separate, not a substitute". Fix: record the coexistence case, never gate on it. Gate T70 on the clean cases only. Needs a §T amendment.
3. **Two copies of the cases will drift.** After T69 the cases are in this plan and in `docs/l4-kwi.md`, and V50 points at the plan. Fix: same as 1. This file becomes a short pointer.

### Fix while editing

4. "IPsec traffic counters" names no command. No doc says how to read them. T69 must write the exact command.
5. The VM rule is unclear: "no alternate VPN or host-provided route through a VM" can allow or forbid a VM. Say whether a fresh bridged VM counts as a never-installed Mac.
6. The coexistence case has no baseline check. Confirm the private service is unreachable before connecting there too.
7. The reboot case does not say whether the connect uses saved Keychain answers or typed ones.
8. Results go to three places: the release notes (`docs/l4-kwi.md`, "After the run"), the new table in `docs/l4-kwi.md`, and `docs/evidence/kwi-standalone.md`. Say which is the template and which is the record. Add a line to `docs/evidence/README.md`, which describes screenshots only.
9. Timing is recorded but decides nothing. Say what the numbers are for, or drop the item.

### Small

- The product name is written "TunnelKeeper" here; the other docs use "Tunnelkeeper".
- `/spec` and `/backprop` are tool commands. Say it in plain words, as `docs/l4-kwi.md` does: record the bug in `spec/B.md` before any code change.
- "KWI standalone acceptance" sits between two T70 sections. Say whether it belongs to T70 or to the recurring L4 gate.
- "Without launching a vendor app" on the clean Mac: none is installed there.

### Checked and not checked

- Checked: the `ci/invariant_xref.sh` result with and without this file; the T69, T70, V50 and `spec/C.test.md` wording; `docs/l4-kwi.md` and `docs/evidence/README.md`.
- Not checked: which command reads IPsec counters on macOS 27; the uncommitted diff of `SPEC.md` (working-tree text only).

## Review 2, 2026-12-16

Reviewed: the revised plan above (sections T69 to "T70 evidence and decision"), with `SPEC.md` V50, T69, T70 and `spec/C.test.md` (the "KWI L4 clean" line) as they are in the working tree, uncommitted.

Verdict: ready for T69. The findings of the first review are addressed. Four points are open. Point 2 needs the user's decision; the others are edits to this plan.

### Disposition, 2026-12-16

1. Done. Shared rules and required clean cases precede the optional diagnostic.
2. Done. Operator chose Option A. The extended checks apply to T70 only.
3. Done. Each run appends one dated evidence block.
4. Done in the plan. T69 names the exact release-notes instruction to replace in the runbook.

### Original findings

1. **The T70 heading is wrong.** It says "T70. Optional coexistence diagnostic". In `SPEC.md`, T70 is the required clean run; the diagnostic is its optional part. The optional case also comes first in the file, and its first bullet ("same signed candidate … across cases") holds rules for every case. Fix: put the clean cases first, make the diagnostic a subsection after them, move the shared rules to the top of T70.
2. **The recurring L4 run gets longer. Needs the user's decision.** The heading "Required for T70 and recurring KWI L4" adds a never-installed machine, a reboot and a CLI reconnect to every release run. `spec/C.test.md` says "Existing release cadence unchanged". That holds for how often, not for how long. Either confirm it, or require the reboot and never-installed control for T70 only.
3. **Repeat runs in the evidence file.** `docs/evidence/kwi-standalone.md` is the sole filled record and the recurring gate writes to it each release. Say that each run appends one dated block.
4. **T69 does not name the release-notes line.** `docs/l4-kwi.md`, section "After the run", still says "Record the result in the release notes". This plan says release notes link to the evidence file. Name that line in T69 so it is changed.

### Confirmed in this pass

- `bash ci/invariant_xref.sh` prints `ok (50 ids, 1 pending names)`. The pending name is V50, waiting for T69.
- No heading or checklist line in this file contains V50's quoted test name, so the check in T69 can fail. Keep it so: do not write that name in a heading or a checkbox line here, in either review section too.
- `/usr/sbin/netstat -s -p ipsec` runs on macOS 27.2.1 (host Mac) and prints "inbound packets processed successfully" and "outbound packets processed successfully".
- T70 in `SPEC.md` and `spec/C.test.md` both say the coexistence case never gates.

### Not checked

- The same counters inside a bridged guest.
- Anything live against KWI. T69 and T70 have not started.
- Assumed, not confirmed with the user: the short Order line in `SPEC.md` ("T69 T70" only) is the phase rollover that `FORMAT.md` describes.

### For the next session

Nothing is committed: `SPEC.md` and `spec/C.test.md` are modified, this file and `FORMAT.md` are untracked. Do points 1, 3 and 4 in this file, ask the user about point 2, then start T69. Mark each point here as done with its date when it is.
