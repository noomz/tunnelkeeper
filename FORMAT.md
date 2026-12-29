# Tunnelkeeper spec format

`SPEC.md` is the entry point for `/spec`, `/build`, `/check`, and `/backprop` (the maintainer's agent commands). Keep clauses terse. Preserve paths, flags, identifiers, and commands verbatim. Never reuse ids.

- §G: goal.
- §C: constraint and decision index. `spec/C.<area>.md` has equal authority. Read the areas named by the task and its interfaces.
- §I: interfaces keyed by `I.name`.
- §V: monotonic `- Vn: rule. test: ...` lines. Follow §V's test grammar. Check with `bash ci/invariant_xref.sh`. A checklist reference only proves that the item exists, not a live pass.
- §T: `Order (…):` then the done index and open `id | status | task | cites` table. Cite comma-separated `Vn` and `I.name` ids. No raw pipe in a cell. `.` todo, `~` in progress, `x` done. `/build --next` selects the first `.` or `~` in Order, then unlisted open ids by number. `/build §T.n` selects Tn. Respect prerequisites even on explicit selection.
- §B: short `id | date | cause | refs` rows. Full `id | date | cause | fix` rows in `spec/B.md`, same `Bn` ids. Mark any unconfirmed part of a cause as such.

`/spec` owns amendments. `/build` changes task state only. On verified completion move the `x` row to `spec/T.done.md`, update the done count and compact id ranges, and retain the id in Order until the next phase. At phase rollover `/spec` drops archived ids from Order. Keep unfinished tasks in order. Read `spec/T.done.md` only for a specific completed task. Missing manual evidence leaves a started task `~`. Never substitute a passing automated check for a required live run.
