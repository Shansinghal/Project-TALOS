# AGENTS.md — Project Talos Operating Rules

## Source of truth
- `PROJECT_TALOS_CONTEXT.md` — current spec (tiered context minimization:
  §6.2 design decisions, §8 tasks, §8a residual items, §8b tasks P0–P4).
- `implementation_plan_latency_v2.md` — predecessor plan; its open items are
  tracked in PROJECT_TALOS_CONTEXT.md §8a/§8b.
Follow them exactly. Do not reinterpret, reorder, or "improve" beyond what
they state. If they conflict or are unclear, ask — don't assume.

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
1. Verification of §8a + size-gate redesign — done 2026-09-29.
2. P0, then P1.
3. §8 Tasks 1–6, in order.
4. P4 (source_domain provenance design — user reviews the design before
   implementation), then P2, then P3 (including latency plan §4.3/§4.4).
5. §8 Task 7 and the full post-fix Track 4 rerun.

## Context economy
Don't re-read files already summarized in the plan unless asked to
re-verify. Don't re-derive architecture already established there.

## Definition of done
Each item's pass/fail criteria live in the plan next to that item. Use
those, not general judgment, to decide if something is finished.
