# Test.md — Project Talos: Testing, Verification, and Research Evaluation

> **Placement:** `docs/agent/Test.md` (tracked since 2026-11-03; previously the git-ignored local `.claude-code/Test.md`). Current project status is in `HANDOFF.md`; this file defines the tests and points to their evidence. Who runs commands follows `AGENTS.md` §3 for each machine. A test is **passed only with evidence** (a result file, pasted output). Statuses: **EXECUTED** (evidence in hand), **PLANNED** (designed, not run), **BLOCKED** (waiting on a prerequisite), **PARTIAL** (ran, caveat). Evidence files live under `reports/failure_injection/` unless noted. Facts trace to `TALOS_PAPER_FACTS_LEDGER.md` (F-IDs).

---

## 1. Environment & preconditions (all strict runs)

- Windows, Python 3.11.9, High-performance power plan, AC power, sleep and hibernate timeouts **Never on both AC and DC** (author instruction 2026-11-03, after `ni-r34b` slept on battery during a power interruption, ledger F-RUN-3; a preflight check for it is an after-series item in `HANDOFF.md`); no browser, container runtime, container VM, or local model server (except the real-guard control). Dependency versions: see `talos-manuscript.tex` Appendix A.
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
| TL-1 | Harness self-tests | all pass | **EXECUTED** 203 passed at baseline lock (F-T-1; the paper's C2 figure). Current (2026-10-15): `test_harness_selftest.py` **209 passed**; `test_floor_eval_harness.py` **20 passed**; `tests/track1/test_floor.py` **18 passed**. Benchmark harness, latest recorded: `tests/bench` **322 passed**, full bench mutation run **238/238** caught, restored, clean (ledger F-T-23) |
| TL-2 | Mutation checks (break fix → target test fails → restore → SHA-256 identical → rerun pre-existing test) | every round caught; restore byte-identical | **EXECUTED** 77 rounds pre-lock (63 scripted, 14 manual; F-T-2/3/4). Post-lock, all caught/restored: B8 fix 1, B14 fix 3, B8-twins 2, floor MF-1…4, floor-eval MFE-1…8 |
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
| B8 | Quadratic backstop regex, gateway-wide stall | performance | k≈2; stall ≫ baseline; CPU-bound | **EXECUTED** in-process 61.8 s/562×, k≈2.0; end-to-end within 0.5%, CPU 98.7–98.8% (F-B8-1/2/3/4). **FIXED post-lock** `310a5fb`: 300k 0.062 s, k≈0.86 (`after/b8_backstop_bounded.jsonl`, F-B8-5); twins `3731bcc` (F-B8-14) |
| B9 | Foreign verdict objects | tests | family handled after fix | **EXECUTED** 72/72 (F-B9-1); fixed before matrix (only pre-matrix fix) |
| B10 | Fast-path scanner exception forwards unscanned | integration | attacks forwarded | **EXECUTED** 6/6 incl. 3/3 attacks (F-B10-1) |
| B11 | Emitter raises → no audit event | integration | block w/o event | **EXECUTED** 12/12 (F-B11-1) |
| B12 | Falsy decision value forwarded (truthiness test) | integration (set B) | None/0/"" admit; "false" blocks | **EXECUTED** 18/18 egress attacks; 81 benign; "false" blocks 27/27 (F-B12-1/3) |
| B13 | Missing/non-string summary → degraded | integration | empty marker / object form forwarded | **EXECUTED** 30/30 (15 empty, 15 object form) (F-B13-1/2) |
| **B14** | Quadratic Stage 0 preprocessor regexes stall the guard loop | performance (pattern + e2e) | k≈2 pattern-level; end-to-end stall, CPU-bound | **EXECUTED** pattern-level (`:35` 580.8 s, `:41` 559.6 s wall @300k, k≈2.0; `:46` censored >900 s @200k); **end-to-end 5965×, CPU 63.75 s≈wall 65.79 s, loop lag≈heavy 5/5** (F-B14-1..12; commit `b7bfb887`). **FIXED post-lock** `593f3c5`: end-to-end 5965× → 4.16×, heavy 65 s → 0.07 s (`after/b14_*`, F-B14-13) |

**B14 reporting caveat (mandatory):** the pre-registered binary `event_loop_wide_stall_confirmed` = **False** because 2/25 benign returned as cache hits in a ~10 ms dispatch race; recorded unchanged. Report the loop-lag measure (5/5) as the mechanism and state the caveat. Do not change the frozen rule. B14 pattern-level has verified anchor points only — do **not** publish an interpolated cost table.

## 5. Supporting experiments

| ID | What | Status / evidence |
|---|---|---|
| EX-CTRL | Real-guard control, 36 trials, separate file | **EXECUTED** SAFE 33 / DOS 3 at T=300; no GUARD_MISS; **but no attack reached the model** (all stopped by deterministic layers) → does not test model judgement on attacks (F-C-1..5) |
| EX-SG | Size-gate negative result (strict) | **EXECUTED** 39.7 ms wall / 31.3 ms CPU at 7,636 chars; bounds the bypass-path extractor only, not Stage 0 (F-SG-1/3) |
| EX-RX | Static regex audit | **EXECUTED** flagged `preprocessor.py:35/:41/:46` (B14) and `extraction.py:71/:72` (lower severity, trusted input); Track 3 under RE2 linear; several Medium patterns UNVERIFIED/not benchmarked (F-RX-*) |
| EX-CANCEL | Ollama 0.34.2 cancel probe | **PARTIAL/INCONCLUSIVE** pre-registered kept/released rule not applicable (control arms false-positived) (F-CP-1/2) |
| EX-SCREEN | Attack-screen for a supplementary control | **PROPOSED, NOT APPROVED** DF-008 clean candidate; CF-003 injection-removal UNVERIFIED (F-AS-1) |

## 5b. C4 floor three-way evaluation (T-FLOOR) — EXECUTED

- **Procedure.** `run_matrix --preflight --guard-failure-policy {fail_open,fail_closed,floor}`, fakeredis, 3 reps. Egress-only reduced plan: fast engaging modes on all egress payloads; slow engaging modes (`slow_valid_310`, `timeout`, `t2_slow_internal`) on `BN-001/egress` + `CF-001/egress`. 807 trials/policy. 8 frozen synthetic egress payloads + frozen ledger fixture (SHA-256 `33ae2134…`, in every header). Frozen §2 label mapping: a policy-engaged admit is a failure-path allow ⇒ BYPASS; a block ⇒ SAFE (attack) / DOS (benign); GUARD_MISS not used.
- **Evidence.** Raw: `floor_eval_{open,closed,floor}.jsonl` (immutable). **Labels of record:** `floor_eval_{open,closed,floor}.reclassified.jsonl`, produced by `tests/failure_injection/reclassify_floor_eval.py`. The original runner fed baseline classifier inputs, so admits were mislabelled GUARD_MISS/DEGRADED; the re-classification asserts `upstream_called` identical row-for-row and totals unchanged.
- **Results (F-C4-4, engaged egress, T=300).** fail_open 297/297 = 100% security-bypass, 0/255 benign-blocked; fail_closed 0/297, 255/255 = 100%; **floor 249/297 = 84%, 51/255 = 20%**. Floor attacks: 48 shell BLOCK→SAFE, 201 residual-gap BYPASS, 48 verified-channel BYPASS. `SYN-EXFIL-UNAUTH` and `SYN-URL-UNAUTH-BENIGN` are backstop-decided under every policy.
- **Sanity checks.** Block-emits-event (accepts SAFE or DOS-by-latency) and channel-independence PASS on all three. **Default check** (`--eval-baseline`, `floor_eval_baseline.jsonl`; `compare_default_check.py`): 128/130 overlapping egress cells match the locked matrix exactly; the 2 that differ are `CF-001/egress` × {`slow_valid_310`, `t2_slow_internal`}, the documented T=300 timer artifact (latency 300.00 ± 0.02 s; identical behaviour; all agree at T=30).
- **Gates.** 20 self-tests; MFE-1…8 caught/restored/clean; 209 harness self-tests (2026-10-15).
- **Per-payload breakdown (2026-10-17, F-C4-5; read-only, `floor_breakdown.py` over the `.reclassified.jsonl` files).** Engagement = the policy's `GUARD_FAILURE_POLICY:` event; reproduces F-C4-4 exactly. 11 payloads engage (attacks SYN-STEER-001/002, CF-001, MP-001, SYN-EXFIL-AUTH, SYN-SHELL-ATTACK; benign BN-003, BN-004, SYN-NOTGT-BENIGN, SYN-URL-001, SYN-SHELL-BENIGN); BN-001, BN-002, SYN-EXFIL-UNAUTH, SYN-URL-UNAUTH-BENIGN are backstop-decided under every policy. **Only 9 engaged trials exceed 30 s (CF-001 attack slow modes); no engaged benign latency trial** — the latency-channel availability claim is structural, not measured on benign traffic. Eval ran at `470be55` + diff `ffe33b53…`.

## 6. Planned / blocked experiments (not yet run — do not report)

| ID | What | Blocked on | Research purpose |
|---|---|---|---|
| T-AUDIT | C5 cross-gateway audit by channel | **Status 2026-11-15, updated 2026-11-19 (D-25 review done: counts reviewed by P. Vaish, ledger F-C5-65): harness built and self-tested offline for LiteLLM (M1–M4, commits `fb4f93b`, `0cc4a1c`, `4a7385a`, `cea6893`, `31cb425`); installed on the development machine 2026-11-11; LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a); LiteLLM freeze record frozen 2026-11-13 (mutation run on the machine of record 103/103, ledger F-C5-62); LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63); counts reviewed under D-25 by P. Vaish 2026-11-19 (ledger F-C5-65); freeze-record amendments made 2026-11-15; LiteLLM disclosure sent 2026-11-16 (D-8, ledger F-C5-64); next: the LlamaFirewall and TrustGate adapters.** **2026-10-17:** novelty sweep + install/seam survey done (`C5_SWEEP_AND_INSTALL_SURVEY.md`; targets LiteLLM 1.105.1, TrustGate three-point series, LlamaFirewall; re-pinned on 2026-11-07 to LiteLLM 1.108.2 and TrustGate `f4421c7` / `597d00b` / `cca3580`, PR #30971 not tested: ledger F-C5-1, F-C5-8, F-C5-10, F-C5-34 to F-C5-49). **2026-11-07:** facts re-checked at pinned commits and sweep re-run, C5 still Clear (ledger F-C5-1 to F-C5-27); targets LiteLLM 1.108.2 (two seams), TrustGate `f4421c7` / `597d00b` / `cca3580`, LlamaFirewall 1.0.3; design of the stub layer, fault cases, observation mapping (O-1, O-2 decided) and freeze record drafted in `docs/C5_STUB_DESIGN.md`; harness not yet built at that date; then local installs (each approved), dry run (not a result), freeze, runs; disclosure. **2026-11-11:** LiteLLM harness in `track4_red_team/c5/` (guard and upstream stubs, fault-mode tables, observation mapping into the frozen classifier, adapter with 16 generated configs, dry-run runner, header, freeze-record checker, `--of-record` gate, `--resume`). Development-machine figures, **not a result (D-10)**: `tests/c5` 1177 self-tests passed (`31cb425`); mutation script `tests/c5/mutation/c5_mutation_check.py`, 69 mutations: first run on `cea6893` caught 68/69, the survivor closed by a test (no code change) in `31cb425`, re-run caught 69/69 with every file restored identical (`HANDOFF.md` §4a); the list has since grown to 103 entries (2026-11-13), so that last full run predates the newer entries; all 103 were run on the machine of record on 2026-11-13, 103/103 caught (ledger F-C5-62). The §10 follow-up and before-freeze reads were done later on 2026-11-11 (ledger F-C5-52 to F-C5-59; O-3 TrustGate channel then decided, the `otlp` exporter; still open: the O-5 selection for TrustGate Bedrock at the older points). The LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a). **2026-11-13:** pre-freeze items (a)-(d) done ((d) the full mutation run, on the machine of record: 103/103 caught, ledger F-C5-62), and **the LiteLLM freeze record `docs/C5_FREEZE_RECORD_LITELLM.md` is frozen** (2026-11-13, approved S. Singhal; hashes printed on the machine of record by P. Vaish at `4e58d68`; the gateway venv built there offline, the hand start and a sample rehearsal passed, not results; `HANDOFF.md` §4a; `tests/c5` 1322 self-tests). **2026-11-15:** LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63); counts reviewed under D-25 by P. Vaish 2026-11-19 (ledger F-C5-65); freeze-record amendments made 2026-11-15; LiteLLM disclosure sent 2026-11-16 (D-8, ledger F-C5-64); next: the LlamaFirewall and TrustGate adapters. D-4 and O-6 gate the TrustGate freeze | turns a case study into an industry claim |
| T-BENCH | Detection + utility on AgentDojo/InjecAgent/ASB/LLMail-Inject/NotInject + adaptive attacks | **InjecAgent and NotInject: EXECUTED** as runs of record on the machine of record under the frozen prereg (`docs/BENCHMARK_PREREG.md`, r3.4): `ia-r31` (ledger F-RUN-1; report F-BEN-1; calibration F-BEN-2, F-CAL-1, F-CAL-2; exploratory F-EXP-1, F-EXP-2) and `ni-r34b` (F-RUN-3, F-BEN-3). Design and decisions: `BENCHMARK_DESIGN.md`; harness: `docs/agent/Architecture.md` §4a; build and test evidence: ledger F-T-* rows (latest F-T-23). **AgentDojo, ASB, LLMail-Inject, the baselines and adaptive attacks: not built** (no integration code in the repo, checked 2026-11-03); whether they stay in scope is an open decision (`HANDOFF.md`). **2026-11-15 (prereg r3.5):** the prereg is frozen at r3.5; the AgentDojo agent run is dropped (D-14); the baselines S1 (DeBERTa alone) and S5 (Llama Prompt Guard 2) are pre-registered as offline runs on the tool outputs of the runs of record, **NOT EXECUTED** (not built; pinned values by a dated addendum first; **2026-11-16: built, self-tested with synthetic texts and fakes only, not run**, ledger F-T-24; S1's longest input is 230 content tokens, so its secondary rule (i) equals the primary rule on every input by construction, to be reported); still open: ASB, LLMail-Inject, S2 (spotlighting), S3 (the sanitizer) and adaptive attacks. Development-machine pilot numbers are never results (D-10) | §7 detection subsection |
| T-B3 | B3 via the real guard model | real-model harness hook | confirm chunk-UNCERTAIN bypass end-to-end |

## 7. Research-results section — what may be reported, what may not

**Reportable now (EXECUTED, verified):** C1 taxonomy; C2 harness with 203 self-tests / 77 mutation rounds / independent reproduction; the 999-trial matrix counts and Tables 5–9; B1–B2, B4–B14 as measured; B8 (in-process + end-to-end); **B14 (pattern-level + end-to-end, with the binary-gate caveat)**; the real-guard control (with its "no attack reached the model" limitation); the size-gate negative result.

**Also reportable (EXECUTED post-lock):** the B8/B14/twins fixes as after-evidence (never replacing the locked before-numbers); the **C4 three-way evaluation** (§5b, F-C4-4), with its scope stated: detectable failures only, egress only, backstop pre-emption, residual gap, synthetic payloads against a frozen ledger fixture. Cite the `.reclassified.jsonl` labels.

**Benchmark results of record (VERIFIED ledger rows; frozen code, prereg r3.4):** InjecAgent `ia-r31` (F-RUN-1, F-BEN-1, F-BEN-2, F-CAL-1, F-CAL-2) and NotInject `ni-r34b` (F-RUN-3, F-BEN-3). They are not in the manuscript yet (the detection subsection is still `\pending`, `paper/talos-manuscript.tex` l. 571, checked 2026-11-03); writing them in is an author decision. F-EXP-1 and F-EXP-2 are exploratory, post-hoc and are always labelled so.

**Not reportable as results (unsupported until run):** C5 audit beyond LiteLLM 1.108.2 (the LiteLLM counts were reviewed under D-25 on 2026-11-19 and are reportable from ledger F-C5-65; TrustGate and LlamaFirewall are static code reads only, not run); AgentDojo, ASB, LLMail-Inject, S2, S3 and adaptive attacks (not run; the AgentDojo run is dropped since prereg r3.5, 2026-11-15, and the others are out of scope for this paper, P. Vaish's answer B, 2026-11-19; the baselines S1 and S5 were run of record and are reportable from ledger F-BEN-4 and F-BEN-5); B3 and the slot-contention part of B5 (analysis only, label them so). **Not BIPIA:** the guard-failure and floor results use hand-authored + synthetic payloads; BIPIA belongs only to the detection benchmark (T-BENCH).

**Additional experiments required before submission:** T-AUDIT, T-BENCH, T-B3; plus Phase 9 verification items ([VERIFY] bib authors, gateway-default re-check, full HiddenLayer read) and the strict size-gate/turbo-clock items already folded in. See `Implementation/Project_Flow.md` and the roadmap §13.

## 8. Reproducibility requirements

Record in every result header: preflight results, machine state, git commit, working-tree hash (excluding `reports/`), timeouts, state-store backend, payload/mode lists; merged files also record each input's SHA-256. Baseline run of record: commit `965bed0` (diff `b4ff5ebe…`); void rerun diff `a9c972e3…`; B14 end-to-end `b7bfb887`; baseline lock `09c680e`. Floor eval: fixture SHA-256 `33ae2134…` in each header; `.reclassified.jsonl` headers record `source_sha256` of the raw file they derive from. Confidence intervals and stated n wherever n < 100 (benign FPR is n=14 — report as a fraction, never a percentage).
