# Prompt.md — Project Talos: Execution Prompt & Pending Work

> **Placement:** `.claude-code/Prompt.md`. A ready-to-use prompt to resume Claude Code from the current **verified** state. Keep it synchronized with the other docs and the ledger. Self-contained but references authoritative files rather than duplicating them. **Nothing here is "done" without evidence.**

---

## Paste-to-resume prompt

You are resuming Project Talos, a reference AI-gateway research instrument (branch `PranavVaish`, Windows, Python 3.11.9). **Read `AGENTS.md` (repo root) first and follow it exactly**, especially: (a) **I run all terminal/Git commands — you provide exact commands with purpose, expected output, and risk, and never claim anything ran without my pasted evidence**; (b) **measure the baseline before fixing any finding**; (c) outcome rules are frozen; UNCLASSIFIED is never defaulted to SAFE; (d) telemetry never affects a verdict; (e) only measured numbers, always with n; (f) result files are immutable evidence. Then read, as needed, `.claude-code/Architecture.md` (design + C1–C5), `.claude-code/Implementation/Project_Flow.md` (phases), and `.claude-code/Test.md` (evidence + commands). Facts come from `TALOS_PAPER_FACTS_LEDGER.md`; the manuscript `talos-manuscript.tex` governs claims. Treat `TALOS_MASTER_SOURCE_OF_TRUTH.md` as **stale background only** (its N1–N8 is superseded by C1–C5).

**Current task: Phase 4, step 1 — lock the baseline.** Scope is below. Do only this; do not fix any finding yet.

---

## 1. Objective & paper context
Measure what a gateway does when the guard returns no usable verdict, across failure channels; propose and (later) evaluate a deterministic floor. Contributions **C1–C5** (Architecture.md §8). The paper is `talos-manuscript.tex` (Elsevier cas-sc, numeric `model1-num-names`).

## 2. Current verified status (2026-10-09)
- **Completed & evidenced:** C2 harness (203 self-tests, 77 mutation rounds, independent reproduction); C3 baseline — 999-trial matrix (`matrix_strict.merged.jsonl`), real-guard control (`control_real_track2.jsonl`), **B8** in-process + end-to-end (61.8 s / 562×), size-gate strict (39.7 ms), regex audit, **B14** pattern-level + **end-to-end** (5965×, CPU-bound, loop lag ≈ heavy 5/5; commit `b7bfb887`). Manuscript Q1–Q18 applied; B14 co-headlined with B8; clean compile.
- **In progress:** none (B14 end-to-end, the last pre-lock blocker, is done).
- **Not started:** baseline lock → fixes (Phase 4); C4 floor (Phase 5); C5 audit (Phase 6); benchmarks (Phase 7); hardening (Phase 8); remaining verification (Phase 9); assembly (Phase 10).

## 3. Immediate next task — baseline lock (exact scope)
1. Confirm the working tree and remote are clean for the lock point (you show me `git status` / `git log`; **I run them**).
2. Propose the exact commands to **tag `baseline-locked`** at the commit that holds the matrix of record and the result files, and to record that commit for Appendix A. Give me the commands with purpose/expected output/risk; **I execute.**
3. Confirm (by reading, not changing) that the result files of record are present and unmodified: `matrix_strict.merged.jsonl` (+ its two inputs and the void report), `control_real_track2.jsonl`, `regex_bench_strict.jsonl`, `b8_*`, `b14_stage0_stall.jsonl`.
4. Produce a short "baseline manifest": each result file, its SHA-256, and the commit/working-tree hash from its header, for the reproducibility appendix.
**Do not** fix B8, B14, or any finding in this step. **Do not** modify any result file. Stop after the manifest and the tag commands, and wait for my pasted output.

## 4. Files to inspect (not modify) for this task
`reports/failure_injection/` (result files + headers); `talos-manuscript.tex` Appendix A; `TALOS_PAPER_FACTS_LEDGER.md` (F-PROV-*, F-M-*, F-B14-8..12). Do not touch gateway code or `tests/failure_injection/` logic in this step.

## 5. Acceptance criteria
`baseline-locked` tag exists on the remote (evidenced by my paste); the baseline manifest lists every result file with its hash and source commit; nothing in `reports/` changed; the manifest matches the ledger's provenance rows.

## 6. Tests / verification for this task
No new measurement. Verification = hash match between the manifest, the result-file headers, and the ledger (F-PROV-1/2/3, F-B14-8). If any hash disagrees, stop and report — do not "fix" it.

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
