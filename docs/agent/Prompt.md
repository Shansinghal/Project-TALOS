# Prompt.md — Project Talos: Execution Prompt & Pending Work

> **Historical — current status is in [`HANDOFF.md`](../../HANDOFF.md).** The status and next-task sections below are as of 2026-10-17 and are not maintained; to resume, use the prompt in `HANDOFF.md`. In the repo at `docs/agent/Prompt.md` since 2026-11-03 (previously the git-ignored local `.claude-code/Prompt.md`).

> **Placement (original):** `.claude-code/Prompt.md` (local working doc; `.claude-code/` was git-ignored from 2026-10-15 to 2026-11-03). A ready-to-use prompt to resume Claude Code from the current **verified** state. Keep it synchronized with the other docs and the ledger. Self-contained but references authoritative files rather than duplicating them. **Nothing here is "done" without evidence.**

---

## Paste-to-resume prompt

You are resuming Project Talos, a reference AI-gateway research instrument (branches: `ShantanuSinghal` on the development machine, `PranavVaish` on the machine of record — `PranavVaish` may move past `7739583` by fast-forward or normal merge only; never rebase or squash; the final merge into `main` is a true merge commit; on the machine of record the research remote is `TALOS` and `origin` is never pushed; Windows, Python 3.11.9). **Read `AGENTS.md` (repo root) first and follow it exactly**, especially: (a) **I run all terminal/Git commands — you provide exact commands with purpose, expected output, and risk, and never claim anything ran without my pasted evidence**; (b) **measure the baseline before fixing any finding**; (c) outcome rules are frozen; UNCLASSIFIED is never defaulted to SAFE; (d) telemetry never affects a verdict; (e) only measured numbers, always with n; (f) result files are immutable evidence. Then read, as needed, `.claude-code/Architecture.md` (design + C1–C5), `.claude-code/Implementation/Project_Flow.md` (phases), and `.claude-code/Test.md` (evidence + commands). Facts come from `TALOS_PAPER_FACTS_LEDGER.md`; the manuscript `talos-manuscript.tex` governs claims. Treat `TALOS_MASTER_SOURCE_OF_TRUTH.md` as **stale background only** (its N1–N8 is superseded by C1–C5).

**Baseline is LOCKED** (2026-10-09, commit `09c680e`, tag `baseline-locked`). **Post-lock fixes, each its own commit + mutation check + after-evidence:** B8 (`310a5fb`), B14 Stage 0 (`593f3c5`), B8-class twins (`3731bcc`); `extraction.py:72` domain-shape ReDoS deferred to its own proposal. **C4 deterministic floor: 5.1 spec, 5.2 build (`5c6b7f8`) and 5.3 evaluation are all committed (`0d7c42b` harness, `648a553` results).** **As of 2026-10-17:** the manuscript working copy is `TALOS NEW/paper/` (floor section corrected; bib verified; admin drafts), not yet committed; the full plan is `PAPER_COMPLETION_PLAN.md`; the C5 sweep and survey are in `C5_SWEEP_AND_INSTALL_SURVEY.md`; the C5 audit harness is **not built**. **Phase 7 (benchmark) started:** `BENCHMARK_DESIGN.md` (G1 tool-field blocker; **D-10 decided: runs of record only on the machine of record — the development machine, i5-14450HX/RTX 3050 6 GB/Ollama 0.40.5, is for code and the sizing pilot; the machine of record is i5-13500H/RTX 3050 4 GB/Ollama 0.34.2**; D-11 approved; G1 fix committed `c5e6272` + docs `1048118`, pushed to `ShantanuSinghal`; pilot P0/P1 commands; benchmark-support package `track4_red_team/bench/` incl. the InjecAgent runner built and tested — F-T-6; pilot run 2026-10-18 on the dev machine — findings in `BENCHMARK_DESIGN.md` §1.7: G2 ledger-vocabulary fail-closed, agent makes no tool calls; D-13/D-14 decided 2026-10-18 — pre-registration DRAFT `docs/BENCHMARK_PREREG.md` (r2, 2026-10-18: fixture reproduces the extractor shape; 17 twins; L2 token rule passes its twin acceptance check; Track 1/Track 2 host disagreement recorded as a post-lock observation, not a B-finding), harness plan proposal `docs/BENCHMARK_HARNESS_PLAN.md`, nothing implemented yet). **Warning (F-ENV-6):** LiteLLM 1.40.31 is no longer on PyPI — never delete or rebuild `D:\Project Talos\venv`; fresh installs use `litellm @ git+https://github.com/BerriAI/litellm@1ee18ce6714152cdbf68fe433683a1feb115a403`. Keep all project documents updated alongside every change (user instruction, 2026-10-17). **Handoff 2026-10-18:** the work passes to another teammate; start from `HANDOFF.md` in the repo root, which lists the git state, the document set, the machines, what is left and the open decisions. Next tasks need my go-ahead.

---

## 1. Objective & paper context
Measure what a gateway does when the guard returns no usable verdict, across failure channels; propose and evaluate a deterministic floor. Contributions **C1–C5** (Architecture.md §8). The paper is `talos-manuscript.tex` (Elsevier cas-sc, numeric `model1-num-names`).

## 2. Current verified status (2026-10-15)
- **Completed & evidenced (pre-lock):** C2 harness (203 self-tests at lock time, 77 mutation rounds, independent reproduction); C3 baseline — 999-trial matrix (`matrix_strict.merged.jsonl`), real-guard control, **B8** in-process + end-to-end (61.8 s / 562×), size-gate strict (39.7 ms), regex audit, **B14** pattern-level + end-to-end (5965×). Baseline LOCKED at `09c680e` (F-PROV-5).
- **Completed & evidenced (post-lock):** B8 fix (300k 0.062 s, k≈0.86; F-B8-5); B14 fix (end-to-end stall 5965× → 4.16×; F-B14-13); B8-class twins fix (F-B8-14); C4 floor build (F-C4-1); floor reachability trace (F-C4-2); **C4 three-way eval (F-C4-4)**.
- **C4 headline (F-C4-4, engaged egress trials, T=300):** fail_open security-bypass 100% / benign-blocked 0%; fail_closed 0% / 100%; **floor 84% / 20%**. Floor attacks: 48 shell BLOCK→SAFE, 201 residual-gap (no target) BYPASS, 48 verified-channel (authorized URL) BYPASS; floor benign cost: 51 shell-lookalike false positives. The egress backstop pre-empts unauthorized-channel payloads under every policy. Labels from the `.reclassified.jsonl` files; default_check reproduces the locked matrix on 128/130 egress cells (2 differ only by the documented T=300 timer artifact).
- **Gates (2026-10-15, user-run):** `test_floor_eval_harness.py` 20 passed; `fi_mutation_check_floor_eval.py` MFE-1…8 caught/restored/clean; `test_harness_selftest.py` 209 passed.
- **Uncommitted:** 5.3 harness (`payloads.py`, `run_matrix.py`, tests, mutation script, `reclassify_floor_eval.py`, `compare_default_check.py`), 5.3 result files (`floor_eval_*.jsonl`), `regex_bench.py` locate fix, `requirements.txt` (python-jose removed), ledger.
- **Not started:** remaining Phase 4 fixes (B1/B2/B5-class verdict handling, B10, B4/B5 queueing, B6/B7/B9/B11); C5 audit (Phase 6); benchmarks (Phase 7); hardening (Phase 8); remaining verification (Phase 9); assembly (Phase 10).

## 3. Candidate next tasks — GATED ON MY GO-AHEAD (pick one)
1. **Commit 5.3** using the prepared five-commit plan (I run git).
2. **Write the floor results into the manuscript:** fill the two `\pending` C4 blocks from F-C4-2/F-C4-4 with n, the detectable-only/egress-only scope, the backstop-pre-emption result, and the residual gap.
3. **Remaining Phase 4 fixes**, one finding per commit, each mutation-checked with after-evidence kept separate from the locked baseline.
4. **`extraction.py:72`** domain-shape ReDoS, as its own proposal.
5. **Phase 6 C5 audit:** re-run the novelty-watch sweep first; local installs only; responsible disclosure before publication.

For any of these: propose first and wait for my yes (one approved change at a time); add a test that fails when the change is reverted and mutation-check it; give me exact commands with purpose/expected output/risk; I run them.

## 4. Research facts & constraints relevant now
- Baseline findings **B1–B14 are data, not bugs**; the lock preserves the "before" set.
- **Floor scope (F-C4-2):** the policy hook is egress-only and fires only on **detectable** guard failures. B1/B2 are coerced to genuine-looking SAFE verdicts by `client.py:160-164`, B10 is on the fast path, B13 is a genuine SAFE — no guard-failure policy can act on them. State this as a limitation.
- **Floor marginal value (F-C4-4):** because the backstop already enforces ledger channel authorization before the scan, the floor's security benefit over fail_open reduces to shell-command blocking plus visible degradation.
- **Payload provenance:** the guard-failure/floor study and B8/B14 use hand-authored Talos payloads (BN/CF/MP/DJ) + synthetic `SYN-*`; **not BIPIA**. BIPIA (arXiv 2312.14197) is used only by the Track 4 detection benchmark (`_parse_bipia_dataset`, code attacks only so far).
- B14 end-to-end binary gate `event_loop_wide_stall_confirmed` = **False** (dispatch race) — carry the caveat.
- Novelty-watch sweep last completed 2026-10-09; re-run before Phase 6 and before submission.

## 5. Known issues / blockers / assumptions
- Port 4000 is unauthenticated and binds `0.0.0.0` — **do not expose beyond localhost** until P6(e).
- The size-gated bypass is inert until P4 `source_domain` provenance exists.
- Pre-fix benchmark numbers (V1 F1 98.62% etc.) are **stale and must not be reused**.
- **Licensing:** no LICENSE/NOTICE/attribution for BIPIA or InjecAgent in the repo; NewsQA/XSum-derived BIPIA contexts (`qa`, `abstract`) must never be committed. Resolve before any public release.
- **Env note:** `python-jose` + `ecdsa`/`rsa`/`pyasn1`/`bleach`/`webencodings` removed from the venv (no importers); `ijson` must stay (litellm imports it).
- `.claude-code/` is git-ignored: edits here are local and won't reach the remote or other clones.

## 6. Explicitly must NOT change
The frozen outcome rules and precedence; the payload sets (including the 8 frozen floor-eval payloads + ledger fixture, SHA-256 `33ae2134…`); the classification thresholds; the `always_summarize` feature-flag default; any result file or header (corrected labels go to new `.reclassified` files); the `.bst` style line in the manuscript.

## 7. Required response format (every task)
Report: **reviewed/changed · relevant manuscript section or finding · files created/modified · what was verified + the evidence · deviations/blockers · approval required? · next action (+ a ready-to-run command or Claude Code prompt when useful).** Keep narration minimal; show commands for me to run; never state something was committed/tested/measured without my evidence.
