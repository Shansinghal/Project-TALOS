# Prompt.md — Project Talos: Execution Prompt & Pending Work

> **Placement:** `.claude-code/Prompt.md`. A ready-to-use prompt to resume Claude Code from the current **verified** state. Keep it synchronized with the other docs and the ledger. Self-contained but references authoritative files rather than duplicating them. **Nothing here is "done" without evidence.**

---

## Paste-to-resume prompt

You are resuming Project Talos, a reference AI-gateway research instrument (branch `PranavVaish`, Windows, Python 3.11.9). **Read `AGENTS.md` (repo root) first and follow it exactly**, especially: (a) **I run all terminal/Git commands — you provide exact commands with purpose, expected output, and risk, and never claim anything ran without my pasted evidence**; (b) **measure the baseline before fixing any finding**; (c) outcome rules are frozen; UNCLASSIFIED is never defaulted to SAFE; (d) telemetry never affects a verdict; (e) only measured numbers, always with n; (f) result files are immutable evidence. Then read, as needed, `.claude-code/Architecture.md` (design + C1–C5), `.claude-code/Implementation/Project_Flow.md` (phases), and `.claude-code/Test.md` (evidence + commands). Facts come from `TALOS_PAPER_FACTS_LEDGER.md`; the manuscript `talos-manuscript.tex` governs claims. Treat `TALOS_MASTER_SOURCE_OF_TRUTH.md` as **stale background only** (its N1–N8 is superseded by C1–C5).

**Baseline is LOCKED** (2026-10-09, commit `09c680e`, tag `baseline-locked`). **Phase 4 fixes done post-lock, each its own commit + mutation check + after-evidence: B8 (`310a5fb`), B14 Stage-0 (`593f3c5`), B8-class twins (`3731bcc`); `extraction.py:72` domain-shape ReDoS deferred to its own proposal.** **Current task: C4 deterministic floor — Phase 5.1 spec done (`docs/FLOOR_SPEC.md`) and Phase 5.2 BUILT behind `Settings.guard_failure_policy` (floor.py, config.py:48, router.py:703-711, test_floor.py; F-C4-1; 18 floor tests + 317-test default-unchanged regression + 4/4 floor mutation, user-run 2026-10-10) — UNCOMMITTED, awaiting the user's review/commit.** **Next: 5.3 three-way evaluation (fail_open vs fail_closed vs floor) + its new "no extractable target" payloads — waits for a separate go-ahead and payload review; do not start it.**

---

## 1. Objective & paper context
Measure what a gateway does when the guard returns no usable verdict, across failure channels; propose and (later) evaluate a deterministic floor. Contributions **C1–C5** (Architecture.md §8). The paper is `talos-manuscript.tex` (Elsevier cas-sc, numeric `model1-num-names`).

## 2. Current verified status (2026-10-09)
- **Completed & evidenced:** C2 harness (203 self-tests, 77 mutation rounds, independent reproduction); C3 baseline — 999-trial matrix (`matrix_strict.merged.jsonl`), real-guard control (`control_real_track2.jsonl`), **B8** in-process + end-to-end (61.8 s / 562×), size-gate strict (39.7 ms), regex audit, **B14** pattern-level + **end-to-end** (5965×, CPU-bound, loop lag ≈ heavy 5/5; commit `b7bfb887`). Manuscript Q1–Q18 applied; B14 co-headlined with B8; clean compile.
- **Done:** **Baseline LOCKED 2026-10-09** at commit `09c680e` (tag `baseline-locked`; F-PROV-5). Manifest in `reports/failure_injection/BASELINE_LOCK.md`. Manuscript Appendix A cites the lock commit.
- **In progress:** C4 deterministic floor — 5.1 spec + 5.2 build complete and evidenced (F-C4-1), **uncommitted**, awaiting the user's review/commit; 5.3 eval not started (gated).
- **Not started:** Phase 4 fixes (B8 first, then B14, then the rest); C4 floor (Phase 5); C5 audit (Phase 6); benchmarks (Phase 7); hardening (Phase 8); remaining verification (Phase 9); assembly (Phase 10).

## 3. Immediate next task — fix B8 (first post-lock fix) — GATED ON MY GO-AHEAD
Do **not** start until I explicitly green-light it. When I do:
1. **Propose the approach first, and wait for my yes** (one approved change at a time). B8 is the quadratic backstop e-mail regex (`router.py`, ~line 605, `_EMAIL_RE`). Bound the primitive **by construction**: a byte cap on the scanned input before the regex, and/or replace the backtracking pattern with a linear one. State which, and why it cannot reintroduce super-linear cost. This fix is a building block for the C4 floor (requirement R1).
2. After my yes, implement the single change, add a test that **fails when the fix is reverted**, and **mutation-check** it: back up → revert the fix → confirm the test fails → restore → verify SHA-256 identical → run a pre-existing test file to confirm a clean restore. Report counts.
3. Produce "after" evidence in a **new** file (e.g. `reports/failure_injection/after/b8_fixed_*.jsonl`) showing the stall is gone; **do not touch any locked "before" result file**, and do not edit the manuscript's locked B8 numbers.
4. Give me the exact commands to run (test, mutation-check, commit) with purpose/expected output/risk — **I run them** — and the commit message. One finding, one commit.

## 4. Files for the B8 fix
Inspect/modify: `router.py` (the backstop `_EMAIL_RE` and its call site), plus a paired test under `tests/`. Keep "after" data under a new `reports/failure_injection/after/` path. **Do not** modify any file under the lock's result set, `tests/failure_injection/` frozen logic, or the outcome rules/payloads/thresholds.

## 5. Acceptance criteria (B8 fix)
The backstop e-mail check is bounded in input size by construction (not by assumption); a mutation test fails when the fix is reverted and passes when restored (SHA-256-identical restore); "after" evidence shows the stall removed, stored separately from the locked baseline; the locked "before" numbers are untouched. Each later finding (B14 next) is its own separate, mutation-checked commit.

## 6. Tests / verification for this task
A new unit/perf test asserting bounded cost on `@`-free input; the mutation check above; and an "after" re-run of the B8 concurrency scenario confirming the gateway-wide stall no longer occurs. All commands are for me to run; report output verbatim.

## 7. Research facts & constraints relevant now
- Baseline findings **B1–B14 are data, not bugs**; the lock preserves the "before" set for the C4 three-way comparison.
- B14 end-to-end binary gate `event_loop_wide_stall_confirmed` = **False** (2/25 benign cache-hit dispatch race) — recorded unchanged; the loop-lag 5/5 result is the mechanism. Carry this caveat.
- Novelty-watch sweep complete 2026-10-09 (C1/C3 cite-and-distinguish; C4/C5 clear). Re-run the sweep before starting Phase 5/6 and before submission.

## 8. After the lock (pending, in dependency order — do NOT start without my go-ahead)
Phase 4 fixes (B8, B14, then the rest — each its own commit + mutation check, post-lock) → Phase 5 C4 floor (spec → flag → three-way eval) → Phase 6 C5 audit (local only; LiteLLM PR #30971 / TrustGate PR #873 pre/post; disclosure) → Phase 7 benchmarks (post-fix build) → Phase 8 hardening (8.4 localhost/auth before any non-local exposure) → Phase 9 verification (clear `[VERIFY]` bib authors + new grey-lit/PR/CVE URLs; re-check defaults; read full HiddenLayer post) → Phase 10 assembly (fill `\pending`/`\todo`; strip bib `note=`; final build).

## 9. Known issues / blockers / assumptions
- Port 4000 is unauthenticated and binds `0.0.0.0` — **do not expose beyond localhost** until P6(e). 
- The size-gated bypass is inert until P4 `source_domain` provenance exists.
- Pre-fix benchmark numbers (V1 F1 98.62% etc.) are **stale and must not be reused**.
- Assumption to confirm with me: no root `CLAUDE.md` exists (so `AGENTS.md` auto-loads). If one exists, tell me.

## 10. Explicitly must NOT change
The frozen outcome rules and precedence; the payload set; the classification thresholds; the `always_summarize` feature-flag default; any result file or header; the `.bst` style line in the manuscript. No fix before `baseline-locked`.

## 11. Required response format (every task)
Report: **reviewed/changed · relevant manuscript section or finding · files created/modified · what was verified + the evidence · deviations/blockers · approval required? · next action (+ a ready-to-run command or Claude Code prompt when useful).** Keep narration minimal; show commands for me to run; never state something was committed/tested/measured without my evidence.