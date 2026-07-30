# AGENTS.md — Project Talos Operating Rules

## Source of truth
`implementation_plan_latency_v2.md` is the spec. Follow it exactly. Do not
reinterpret, reorder, or "improve" beyond what it states. If it's unclear,
ask — don't assume.

## Hard rules (no exceptions)
1. **No code/config/file change without explicit approval for that specific
   change.** Propose it, wait for a yes, then act. One change at a time.
2. **No command runs without explicit permission** — this includes tests,
   scripts, `pytest`, red-team runs, `git` commands, everything.
3. **No silent scope changes.** If a fix in the plan turns out wrong,
   insufficient, or contradicted by test output, say so plainly and stop.
   Do not auto-correct, patch around it, or move on without asking.
4. **Report every test/diagnostic result verbatim** before proposing next
   steps. Don't summarize away numbers.
5. **Respect every gate in the plan.** E.g., §2.4 (prompt changes) does not
   proceed until §2.0's diagnostic output confirms the cause. §2.4 does not
   ship until its red-team category (documentation-disguised exfiltration)
   passes. Gates are blocking, not advisory.

## Execution order (don't reorder without asking)
1. §2.0 — diagnostic batch test (root-cause the FPR before touching Rule #4)
2. §2.1.1 — Finding E fix (timeout fallback bug) — top-priority code fix
3. §2.1.2–2.1.3, §2.2 — concurrency changes
4. §2.4 — prompt changes (gated per rule 5 above)
5. Remaining items, in plan order

## Context economy
Don't re-read files already summarized in the plan unless asked to
re-verify. Don't re-derive architecture already established there.

## Definition of done
Each item's pass/fail criteria live in the plan next to that item. Use
those, not general judgment, to decide if something is finished.
