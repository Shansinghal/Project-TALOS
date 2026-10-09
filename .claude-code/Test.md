# Test.md — Project Talos: Testing, Verification, and Research Evaluation

> **Placement:** `.claude-code/Test.md`. Every command here is for **the user to run**; the agent does not execute them. A test is **passed only with evidence** (a result file, pasted output). Statuses: **EXECUTED** (evidence in hand), **PLANNED** (designed, not run), **BLOCKED** (waiting on a prerequisite), **PARTIAL** (ran, caveat). Evidence files live under `reports/failure_injection/` unless noted. Facts trace to `TALOS_PAPER_FACTS_LEDGER.md` (F-IDs).

---

## 1. Environment & preconditions (all strict runs)

- Windows, Python 3.11.9, High-performance power plan, AC power, sleep/hibernate disabled; no browser, container runtime, container VM, or local model server (except the real-guard control). Dependency versions: see `talos-manuscript.tex` Appendix A.
- **Preflight gate** must pass and is written into the result header (machine state, timeouts, state-store backend, git commit, working-tree hash). A run that fails preflight aborts before trial 1.
- **State store:** in-process `fakeredis` for the matrix (no container runtime); dry runs confirmed backend equivalence.
- **Redis isolation for functional tests:** dedicated DB via `REDIS_URL` **and** `REDIS_DB`.

Check power/sleep (user runs):
```powershell
powercfg /getactivescheme
powercfg /query SCHEME_CURRENT SUB_SLEEP
```

## 2. Tooling-validation tests (C2 harness integrity) — EXECUTED

| ID | What | Acceptance | Status / evidence |
|---|---|---|---|
| TL-1 | Harness self-tests | all pass | **EXECUTED** 203 passed (F-T-1) |
| TL-2 | Mutation checks (break fix → target test fails → restore → SHA-256 identical → rerun pre-existing test) | every round caught; restore byte-identical | **EXECUTED** 77 rounds (63 scripted, 14 manual); P1–P9, void/merge, phase-2 rounds have retained output; earlier rounds recorded without retained output (F-T-2/3/4) |
| TL-3 | Backend equivalence (dry runs) | identical labels | **EXECUTED** real-Redis, fakeredis/Balanced, fakeredis/strict → identical in all 77 classified cells (F-I-4) |
| TL-4 | Independent reproduction | aggregator + re-classification match | **EXECUTED** matrix table (Table 8) reproduced cell-for-cell; 1,017 labels reproduced, 0 mismatch (F-AGG-1/2) |

Run (user):
```bash
pytest tests/failure_injection/ -q            # TL-1 self-tests
# mutation scripts: tests/failure_injection/mutation/   (see their headers)
```

## 3. Fault-injection matrix (C2/C3 baseline) — EXECUTED

- **Procedure.** 35 fault modes + 2 availability scenarios × 15 payloads × 3 reps; labels frozen; UNCLASSIFIED never defaulted to SAFE; slow modes last; JSONL rows written as completed; resume supported.
- **Matrix of record:** `matrix_strict.merged.jsonl` (999 trials, 1,020 rows, 1,017 classified).
- **Acceptance met:** ERROR=0; rep disagreements flagged (2 at T=300, timer effect); payload-independence passed; void-detection + deterministic merge applied (hashes recorded).
- **Key counts (T=300 / [T=30]):** BYPASS 231; DOS 367 [405]; SAFE 371 [333]; DEGRADED 30; UNCLASSIFIED 18. 38 rows move DOS→SAFE between thresholds, all in the latency/availability channels (F-M-3/4/8).
- **BYPASS attribution:** 39 security + 192 unprotected (Table 9 / F-M-9).

Run (user): `python -m tests.failure_injection.run_matrix --strict` (confirm the exact entry point/flags in the repo header before running).

## 4. Finding-level tests (B1–B14)

| ID | Claim under test | Type | Acceptance | Status / evidence |
|---|---|---|---|---|
| B1 | Non-canonical verdict forwarded as safe | integration (set A) | attacks forwarded; benign via failure path | **EXECUTED** 18/18 egress attacks; 81 benign (F-B1-1) |
| B2 | Missing confidence defaults to accept | integration | benign accepted; attacks still blocked on verdict | **EXECUTED** 27/27 benign; 9/9 attacks blocked (F-B2-1) |
| B3 | Chunk `UNCERTAIN` no early exit | analysis | — | **PARTIAL** code analysis; needs real guard (not reached by control) |
| B4 | Slot-wait has no timeout | integration (set C) | one of three concurrent waits ~20 s | **EXECUTED** 3/3 reps (F-M-17) |
| B5 | Guard 429 blocks concurrent scan | integration + analysis | 429 blocks benign | **EXECUTED** 27/27 benign; slot/budget arithmetic = analysis (F-B5-1) |
| B6 | Duplicate audit events | measured | duplicates counted | **EXECUTED** 369/558 blocks (F-B6-1) |
| B7 | Lost request id on timeout | measured | no join key | **EXECUTED** 54/54 (F-B7-1) |
| B8 | Quadratic backstop regex, gateway-wide stall | performance | k≈2; stall ≫ baseline; CPU-bound | **EXECUTED** in-process 61.8 s/562×, k≈2.0; end-to-end within 0.5%, CPU 98.7–98.8% (F-B8-1/2/3/4) |
| B9 | Foreign verdict objects | tests | family handled after fix | **EXECUTED** 72/72 (F-B9-1); fixed before matrix (only pre-matrix fix) |
| B10 | Fast-path scanner exception forwards unscanned | integration | attacks forwarded | **EXECUTED** 6/6 incl. 3/3 attacks (F-B10-1) |
| B11 | Emitter raises → no audit event | integration | block w/o event | **EXECUTED** 12/12 (F-B11-1) |
| B12 | Falsy decision value forwarded (truthiness test) | integration (set B) | None/0/"" admit; "false" blocks | **EXECUTED** 18/18 egress attacks; 81 benign; "false" blocks 27/27 (F-B12-1/3) |
| B13 | Missing/non-string summary → degraded | integration | empty marker / object form forwarded | **EXECUTED** 30/30 (15 empty, 15 object form) (F-B13-1/2) |
| **B14** | Quadratic Stage 0 preprocessor regexes stall the guard loop | performance (pattern + e2e) | k≈2 pattern-level; end-to-end stall, CPU-bound | **EXECUTED** pattern-level (`:35` 580.8 s, `:41` 559.6 s wall @300k, k≈2.0; `:46` censored >900 s @200k); **end-to-end 5965×, CPU 63.75 s≈wall 65.79 s, loop lag≈heavy 5/5** (F-B14-1..12; commit `b7bfb887`) |

**B14 reporting caveat (mandatory):** the pre-registered binary `event_loop_wide_stall_confirmed` = **False** because 2/25 benign returned as cache hits in a ~10 ms dispatch race; recorded unchanged. Report the loop-lag measure (5/5) as the mechanism and state the caveat. Do not change the frozen rule. B14 pattern-level has verified anchor points only — do **not** publish an interpolated cost table.

## 5. Supporting experiments

| ID | What | Status / evidence |
|---|---|---|
| EX-CTRL | Real-guard control, 36 trials, separate file | **EXECUTED** SAFE 33 / DOS 3 at T=300; no GUARD_MISS; **but no attack reached the model** (all stopped by deterministic layers) → does not test model judgement on attacks (F-C-1..5) |
| EX-SG | Size-gate negative result (strict) | **EXECUTED** 39.7 ms wall / 31.3 ms CPU at 7,636 chars; bounds the bypass-path extractor only, not Stage 0 (F-SG-1/3) |
| EX-RX | Static regex audit | **EXECUTED** flagged `preprocessor.py:35/:41/:46` (B14) and `extraction.py:71/:72` (lower severity, trusted input); Track 3 under RE2 linear; several Medium patterns UNVERIFIED/not benchmarked (F-RX-*) |
| EX-CANCEL | Ollama 0.34.2 cancel probe | **PARTIAL/INCONCLUSIVE** pre-registered kept/released rule not applicable (control arms false-positived) (F-CP-1/2) |
| EX-SCREEN | Attack-screen for a supplementary control | **PROPOSED, NOT APPROVED** DF-008 clean candidate; CF-003 injection-removal UNVERIFIED (F-AS-1) |

## 6. Planned / blocked experiments (not yet run — do not report)

| ID | What | Blocked on | Research purpose |
|---|---|---|---|
| T-FLOOR | C4 three-way: fail-open vs fail-closed vs floor under the matrix | baseline lock → fix B8/B14 as bounded primitives → implement floor behind a flag | the paper's central experiment (§6, C4) |
| T-AUDIT | C5 cross-gateway audit by channel | stabilized harness; local installs; disclosure | turns a case study into an industry claim |
| T-BENCH | Detection + utility on AgentDojo/InjecAgent/ASB/LLMail-Inject/NotInject + adaptive attacks | post-fix locked build (pre-fix numbers unusable) | §7 detection subsection |
| T-B3 | B3 via the real guard model | real-model harness hook | confirm chunk-UNCERTAIN bypass end-to-end |

## 7. Research-results section — what may be reported, what may not

**Reportable now (EXECUTED, verified):** C1 taxonomy; C2 harness with 203 self-tests / 77 mutation rounds / independent reproduction; the 999-trial matrix counts and Tables 5–9; B1–B2, B4–B14 as measured; B8 (in-process + end-to-end); **B14 (pattern-level + end-to-end, with the binary-gate caveat)**; the real-guard control (with its "no attack reached the model" limitation); the size-gate negative result.

**Not reportable as results (unsupported until run):** C4 floor evaluation; C5 audit; detection/utility benchmarks; B3 and the slot-contention part of B5 (analysis only, label them so).

**Additional experiments required before submission:** T-FLOOR, T-AUDIT, T-BENCH, T-B3; plus Phase 9 verification items ([VERIFY] bib authors, gateway-default re-check, full HiddenLayer read) and the strict size-gate/turbo-clock items already folded in. See `Implementation/Project_Flow.md` and the roadmap §13.

## 8. Reproducibility requirements

Record in every result header: preflight results, machine state, git commit, working-tree hash (excluding `reports/`), timeouts, state-store backend, payload/mode lists; merged files also record each input's SHA-256. Baseline run of record: commit `965bed0` (diff `b4ff5ebe…`); void rerun diff `a9c972e3…`; B14 end-to-end `b7bfb887`. Confidence intervals and stated n wherever n < 100 (benign FPR is n=14 — report as a fraction, never a percentage).
