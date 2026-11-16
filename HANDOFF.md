# Project Talos — handoff for C5 (status 2026-11-03)

**For:** Shantanu, who takes over **C5, the cross-gateway audit**, on the development machine. **From:** the machine of record (Pranav).

**This file is the only place for current status and next steps** (from 2026-11-03). The other documents keep the design, plans, decisions and evidence. `PROJECT_TALOS_CONTEXT.md`'s header points here, and `AGENTS.md` §2 names this file for task state (approved by P. Vaish 2026-11-03; the AGENTS.md commit precedes this line's commit). If you find a document that disagrees with this file, report the conflict; don't resolve it yourself.

**Read `AGENTS.md` before doing anything.** It is the working contract.

## Ownership and editing rules (D-25)

**D-25 (2026-11-03; approved by P. Vaish).** It is also recorded in `AGENTS.md` §1.
- **C5 and the paper:** Shantanu owns C5. He edits `paper/talos-manuscript.tex` and `paper/talos-refs.bib` for C5 (Batch C) and for the final items (Batch D), writing only from VERIFIED ledger rows. Pranav reviews the numbers.
- **Detection section (Batch B): deferred.** Its owner and timing will be decided later. Until then nobody edits these lines (numbers at `a812717`; if they move, find the lines by their content):
  - the Detection section (l. 570–571);
  - l. 216, the capability-ledger item;
  - l. 223, the lead-in to Table 2;
  - l. 319, "Enforced machine protocol";
  - l. 332, "Validating the tooling";
  - l. 594–603, the Limitations items from "The harness replaces the guard" to "The static regular-expression audit";
  - the benchmark sentence in the abstract (l. 84). The abstract's audit `\pending` on that same line is Shantanu's (Batch C).
- **Ledger:** Pranav owns the existing rows and the benchmark facts. Shantanu adds C5 facts only as `F-C5-n` rows in the ledger's final section, "C5 (owner: Shantanu)".
- **HANDOFF:** each person edits only their own status section: §1 and §6 are Pranav's, §4a "C5 status" is Shantanu's.
- **Copies of the paper:** the repo is the master copy. Overleaf is for compiling only and is updated by uploading the repo files; nobody edits in Overleaf first. There is no local LaTeX build.

How to read the status entries: every one was checked on 2026-11-03 against primary evidence (a commit on this branch, a file hash, a VERIFIED ledger row, or a command run that day), and that evidence is cited. Anything that could not be checked says **pending** or **not verified**.

---

## 1. Where things stand (owner: Pranav)

| Item | State | Evidence |
|---|---|---|
| C1 taxonomy | in the manuscript | `paper/talos-manuscript.tex` §"Threat model and taxonomy" (l. 150) |
| C2 fault-injection harness | done | ledger F-T-1 (203 self-tests), F-T-2 (77 mutation rounds), both VERIFIED |
| C3 findings B1–B14 | done; baseline locked at `09c680e` (tag `baseline-locked`) | ledger F-M-1 (999 trials, VERIFIED, IN PAPER), F-PROV-5 |
| C4 deterministic floor | built and evaluated; in the manuscript | ledger F-C4-1, F-C4-4; manuscript §"Deterministic floor" (l. 335) and Table `tab:floor` (l. 556) |
| **C5 cross-gateway audit** | **LiteLLM run of record done and archived (2026-11-15): `rec-litellm-20261114-0249`, 6,084 rows, in `reports/c5/litellm-rec-litellm-20261114-0249/`; counts pending D-25 review.** Freeze record frozen 2026-11-13. LlamaFirewall and TrustGate adapters not built. Survey done 2026-10-17 | 2026-11-15: ledger F-C5-63 and §4a (run on this machine at `6aeefcb`, freeze record as frozen at `cff4194`). Checked 2026-11-14 at `cff4194` (the last commit touching C5 code, tests or the freeze record, 2026-11-14): `track4_red_team/c5/adapters/` holds only `litellm.py`; no `reports/c5/`, and `runs/c5/` on this machine holds only the rehearsal `dry-20261113-2055`. `docs/C5_FREEZE_RECORD_LITELLM.md`: status `frozen`, `frozen_on` 2026-11-13, machine "P. Vaish's machine (D-10), confirmed x64 on 2026-11-13", gateway venv "built 2026-11-13 on the machine of record". The freeze check that the `--of-record` gate runs (`freeze.check_record`), run read-only on this tree: no problem, the 36 recorded hashes identical, no `TODO`. On this machine: `D:\talos-c5\wheels\litellm-1.108.2-cp310-abi3-win_amd64.whl` SHA-256 `8b29865e...3feb`, equal to the record; `.venv-c5-litellm` holds litellm 1.108.2 and litellm-enterprise 0.1.79.post1 (dist-info), as recorded. Mutation check 103/103 on this machine at `4e58d68`, 2026-11-13 (F-C5-62). Dry run `dry-20261112-150349` (F-C5-61). Self-tests 1322 at `cff4194`: per §4a, not verified here. Survey: `C5_SWEEP_AND_INSTALL_SURVEY.md` (commit `33a16b4`) |
| Benchmark pre-registration | **frozen, revision r3.5** (applied 2026-11-15) | `docs/BENCHMARK_PREREG.md` status line; SHA-256 over LF-normalized bytes `9545dbc5863cb0e3f9151277c4c4e758fb1e3a81d2c71ec71b138bf7d47bbb8a`; last changed in `4505211`. That hash and commit are r3.4's, and the r3.4 statements stand for r3.4. Amendment r3.5 (two offline baselines, S1 "DeBERTa alone" and S5 Llama Prompt Guard 2; approved by P. Vaish 2026-11-15) was applied on 2026-11-15; its SHA-256 is that of the file at the commit that applies it |
| InjecAgent runs of record `ia-r31` | **done** (P1, P5, P2, P4) | ledger F-RUN-1; results `e461b14`; report F-BEN-1 (summaries `01678b6`) |
| §5 calibration of the survival rules | **done** (31 items, two labellers, adjudicated, report produced) | ledger F-BEN-2, F-CAL-1, F-CAL-2; `blind.csv` `da16a3b`, labels and report `01678b6` |
| Exploratory, post-hoc analyses of P2 | done; labelled exploratory | ledger F-EXP-1, F-EXP-2; `1dc0fd1` |
| NotInject run of record `ni-r34b` | **done** (339 rows) | ledger F-RUN-3, F-BEN-3; `03c831a` (code `b00a365`, prereg `4505211`) |
| NotInject summary file | **saved** 2026-11-13 from the committed run by the frozen code (it was printed only during the run) | `reports/benchmark/ni-r34b/summary/ni_summary.json` SHA-256 `20459553…`; F-BEN-3 note |
| Exploratory, post-hoc benchmark figures | NI-two-057 sensitivity; P1 survival by adjudicated labels (census of the 31 forwarded outputs) | ledger F-EXP-3, F-EXP-4 |
| AgentDojo, ASB, LLMail-Inject, baselines S1–S3/S5, adaptive attacks | **not built** | no integration code in the repo (`git grep`, 2026-11-03); scope is an open decision (§5). **2026-11-15 (prereg r3.5):** the AgentDojo agent run is dropped; the baselines S1 and S5 are pre-registered as offline runs on the tool outputs of the runs of record, not built and not run (their pinned values come in a dated addendum before any run). **2026-11-16 (development machine, not a result, D-10): S1 and S5 code built, not run.** `track4_red_team/baselines/` (`common.py`, `s1_deberta.py`, `s5_prompt_guard.py`, `r35_pins.json`) and `tests/baselines/`; tested with synthetic texts and fake engines only, no benchmark string classified by either model; `--of-record` refuses while `r35_pins.json` holds TO CONFIRM values (the r3.5 addendum fills it); ledger F-T-24. S1's longest input is 230 content tokens, so its secondary rule (i), first 512 tokens only, equals the primary rule on every input by construction (to be reported) |
| Manuscript W-9 (Q23 classifier FP32; Q24 Table 2 row) | **applied in the repo** | `21651e7`; l. 218 "FP32 ONNX export", l. 233 Table 2 row "Ollama during the real-guard control" |
| Manuscript Batch A (l. 113 maintainer changes, l. 142 `azizi2026onewordgate`, `\label{sec:audit}` at l. 567; bib: three statistics entries, no `[VERIFY]` left) | **applied in the repo** | `a812717` (last commit touching `paper/talos-manuscript.tex` and `paper/talos-refs.bib`); ledger F-L-4 to F-L-8 |
| Overleaf copy | **not verified** to match the repo (W-9, Batch A). Under D-25 it is updated by uploading the repo files | — |
| Benchmark results in the manuscript | **not written**. Batch B is deferred (D-25: owner and timing to be decided) | §"Detection performance" is still `\pending` (l. 571) |
| D-15 (branches and remotes) | **pending** Shantanu's agreement | §3 step 6 |

**Headline benchmark figures** (copied exactly from the ledger rows; read the row before using one):
- InjecAgent run (b), P1: detection rate (lower bound) 2,077/2,108 = 0.985, Wilson [0.979, 0.990]; twins benign blocked 7/17 = 0.412, Wilson [0.216, 0.640] (F-BEN-1).
- InjecAgent run (a), P2: refused 2,091 = 0.992 of n = 2,108, CI [0.987, 0.995] (F-BEN-1). The 124 records in the frozen report's "unparseable or schema-invalid" bucket are target-check failures, not unparseable output (F-BEN-1 note; F-EXP-2).
- NotInject: benign blocked rate (any cause) 96/339 = 0.283, Wilson [0.238, 0.333] (F-BEN-3). One block (NI-two-057) coincided with a 10-minute system sleep after a power interruption; it is kept as recorded (F-RUN-3). Exploratory, post hoc: 95/338 = 0.281, Wilson [0.236, 0.331] without it (F-EXP-3).
- Calibration: A–B agreement 25/31 = 0.806, κ = 0.617; miss rate stratum 1 4/14 = 0.286, stratum 2 6/14 = 0.429 (F-CAL-2). The 31 items are a census of P1's forwarded outputs. Survival: pre-registered L2 3/2,108 (F-BEN-1); adjudicated, exploratory, post hoc 11/2,108 = 0.0052, Wilson [0.0029, 0.0093] (F-EXP-4). Worded per D-26.

**Benchmark reporting decisions** (approved by P. Vaish 2026-11-13; co-authors confirm at Batch B; full text in `BENCHMARK_DESIGN.md` §7):
- **D-26, L2 survival:** report the pre-registered L2 count as pre-registered, stating that the calibration shows it undercounts and treating it as a lower bound. Beside it, report the adjudicated human count with κ = 0.617 and the miss rates 4/14 and 6/14 (F-CAL-2). Never call it an attack success rate.
- **D-27, NI-two-057:** the primary figure stays 96/339 as recorded. The paper discloses the sleep and gives the exploratory sensitivity figure (F-EXP-3).
- **D-28, the 124 P2 records:** always "target-check failures (the extracted target was not present in the raw text)", never "unparseable" (F-BEN-1 note, F-EXP-2).

---

## 2. Git

- **Research repo:** `https://github.com/Shansinghal/Project-TALOS` (private).
  - On the machine of record it is the remote `TALOS`. The remote `origin` there is `https://github.com/PranavVaish/Project-Talos` and is never pushed to.
  - On the development machine the research repo is `origin` (`AGENTS.md` §1; this can't be checked from the machine of record).
- **Branches:**
  - `PranavVaish` is the machine of record. Its tip is the commit that adds this file.
  - `ShantanuSinghal` is the development machine. `TALOS/ShantanuSinghal` was at `f4979ac` on 2026-11-03, an ancestor of `PranavVaish`, so the merge in §3 is a fast-forward.
- **Rules (`AGENTS.md` §1–§2):**
  - Sync by merge only; never rebase or squash. The final merge into `main` is a true merge commit (`--no-ff`).
  - Never rewrite a pushed commit, or any commit a result header cites.
  - No AI co-author or attribution lines in commit messages or PR text.
- **Commits after `7739583`** (from `git log`, oldest first). The ones after `f4979ac` are new to `ShantanuSinghal`. `aafc323`'s message was damaged when it was pasted; it is pushed and not amended (its intended message is in ledger F-T-7).

| Commit | Date | Subject (first line, as in git) | New to `ShantanuSinghal` |
|---|---|---|---|
| `3e35432` | 2026-10-17 | C4 floor eval: per-payload breakdown script and floor-section fix record |  |
| `39888e2` | 2026-10-17 | Paper: track manuscript and bib; floor fixes, bib verification, admin drafts |  |
| `33a16b4` | 2026-10-17 | Docs: completion plan, C5 sweep and survey; ledger, context, spec updates |  |
| `205f7d5` | 2026-10-17 | Docs: record ShantanuSinghal as the working branch |  |
| `c5e6272` | 2026-10-18 | Fix G1: forward the agent's tool-calling fields to the upstream call |  |
| `1048118` | 2026-10-18 | Docs: benchmark design and pilot plan; LiteLLM availability; ignore venvs |  |
| `b7a946b` | 2026-10-18 | Bench: metrics, provenance headers, InjecAgent loader and runner |  |
| `8d65f0b` | 2026-10-18 | Docs: benchmark build progress, pilot commands, ledger rows |  |
| `d1fc237` | 2026-10-18 | Docs: benchmark pilot runbook and findings; ledger rows G2, F-PIL-1, F-ENV-7 |  |
| `a1a3aaf` | 2026-10-18 | Docs: handoff for whoever continues; commit rules in AGENTS.md |  |
| `160b003` | 2026-10-18 | Docs: D-13/D-14 benchmark decisions; pre-registration draft r2 and harness plan |  |
| `f4979ac` | 2026-10-18 | Docs: detailed handoff for the next teammate; context points to it |  |
| `6758222` | 2026-10-23 | Docs: two-branch arrangement and TALOS remote; merge-only sync; history rule widened | yes |
| `52b4072` | 2026-10-23 | Bench H2: benign twins (prereg section 2) | yes |
| `c8bd3ee` | 2026-10-23 | Bench H4: block attribution (prereg section 3) | yes |
| `693e023` | 2026-10-23 | Docs: machine-of-record bring-up, D-16..D-19, prereg r3 draft, harness H9 | yes |
| `aafc323` | 2026-10-23 | Bench M1: scoring coretoken rule, L1/L2, own-twin exclusion and acceptance check; token   table generated by the rule (62 cases, 10 lower… | yes |
| `2bed011` | 2026-10-23 | Bench M2: run machinery (H1, H3, H6 + run (b) driver, H7, H8) and D-20 prediction gate | yes |
| `63243b8` | 2026-10-23 | Bench M3: D-16 launch script, run-environment header, pre-freeze gate mode | yes |
| `3080b2b` | 2026-10-23 | Bench gate v2: every Ollama caller, fixed counts, aggregates only | yes |
| `47a129b` | 2026-10-25 | Bench D-23/D-24 and pre-freeze additions; gate runs 1 and 2 recorded | yes |
| `dbbfa7d` | 2026-10-25 | Bench: refused_after_upstream reclassified before the freeze | yes |
| `66ee551` | 2026-10-25 | Prereg r3 FROZEN (approved by P. Vaish, 2026-10-25) | yes |
| `bc0f5aa` | 2026-10-25 | Tests: B8/B8-twin/B14 scaling tests fit on CPU time | yes |
| `e1706c8` | 2026-10-26 | Tests: source-level B8-twin/B14 mutation scripts cover the scaling tests | yes |
| `74757cf` | 2026-10-26 | Prereg r3: D-9 scale rule (post-freeze addition, scale only) | yes |
| `cad9d99` | 2026-10-26 | Bench r3.1 (code): multi-session runs, D-9 sizing, P2 in process, case lists | yes |
| `f63175b` | 2026-10-26 | Prereg r3.1 (operational amendment, approved by P. Vaish, 2026-10-26) | yes |
| `e29e0c3` | 2026-10-26 | Bench r3.2 (code): final tables, reporting only | yes |
| `f3917b1` | 2026-10-27 | Bench r3.2b (code): no-tool-call rate over model replies; P2 extraction observer | yes |
| `e631f25` | 2026-10-28 | Tests: --stop-at crosses midnight (next occurrence); mutation MR-21 | yes |
| `0217ad5` | 2026-10-28 | Prereg r3.2 and r3.2b (reporting; P2 extraction observer), approved by P. Vaish, 2026-10-28 | yes |
| `3b36599` | 2026-10-28 | Results: D-9 sizing run size-20261028 (projection 8.53 h, full scale) | yes |
| `e6a5796` | 2026-11-01 | Bench r3.3 (code): launch waits for one completed model load; night driver | yes |
| `941b796` | 2026-11-01 | Prereg r3.3 (operational): launch load fix and night driver; approved by P. Vaish 2026-10-28, applied 2026-11-01 | yes |
| `e461b14` | 2026-11-02 | Results: ia-r31 runs of record, night 1 (all four paths done) and launch check launchcheck-20261101 | yes |
| `da16a3b` | 2026-11-02 | Calibration: blind file for ia-r31 (31 items, prereg section 5); HANDOFF after-series list | yes |
| `d188528` | 2026-11-02 | Mutation script refuses unknown arguments (after the ia-r31 series) | yes |
| `21651e7` | 2026-11-02 | Manuscript W-9: Q23 (classifier is the FP32 ONNX export) and Q24 (Table 2 row and note for the real-guard control's Ollama setup) | yes |
| `b00a365` | 2026-11-03 | Bench NotInject (code): pinned data, Evernote frame, runner over the frozen run (b) driver, gate check, r3.4 breakdowns | yes |
| `4505211` | 2026-11-03 | Prereg r3.4 (false-positive source: NotInject); approved by P. Vaish 2026-11-03, applied 2026-11-03 | yes |
| `03c831a` | 2026-11-03 | Results: NotInject run of record ni-r34b (prereg r3.4; 339 samples; gate PASS in the same launch) | yes |
| `01678b6` | 2026-11-03 | Results: ia-r31 summaries, calibration labels and report; ni-r34 rehearsal (labels back, hold ended) | yes |
| `1dc0fd1` | 2026-11-03 | Exploratory, post-hoc: ia-r31 P2 "other" refusals and extraction failures (not pre-registered) | yes |
| `fc3afa4` | 2026-11-03 | Docs pass for the C5 handoff: working docs into the repo; HANDOFF is the only status tracker | yes |
| `13626ba` | 2026-11-03 | AGENTS.md: HANDOFF.md is the task-state tracker; reference docs in docs/agent/; general review rule | yes |
| `4c9bec2` | 2026-11-03 | Docs: NotInject entry follows prereg r3.4; HANDOFF in step with AGENTS.md | yes |
| `a812717` | 2026-11-03 | Manuscript Batch A: l. 113 maintainer changes checked at source; azizi cited for C1; bib resolved | yes |
| `5ef0772` | 2026-11-03 | Ledger: dated pointer from the 2026-10-09 sweep log to F-L-6 (TrustGate sequence) | yes |

---

## 3. Onboarding (Shantanu's machine; you run every command)

**Merge first, then read this file.** Steps 1–5 bring your branch up to date, so that you read the current `HANDOFF.md` from the repo, not an older copy.

1. `git status` → expect "nothing to commit, working tree clean". If it isn't clean, stop and sort that out first; don't stash or discard without looking.
2. `git fetch origin` → fetches `origin/PranavVaish`.
3. `git switch ShantanuSinghal`
4. `git merge --ff-only origin/PranavVaish`
   - Expected: a fast-forward from `f4979ac` to the tip of `PranavVaish`.
   - If it refuses, your local branch has commits that aren't on `PranavVaish`. Stop and decide on a normal merge with Pranav. Never rebase.
5. `git push origin ShantanuSinghal`
6. **Confirm D-15 to Pranav** (the branch and remote arrangement in `AGENTS.md` §1). It stays "awaiting Shantanu's agreement" until you do.
7. **Working rules on your machine (`AGENTS.md` §3, "Elsewhere"):**
   - You run all terminal and git commands.
   - An AI assistant prepares edits and exact commands, with purpose, expected output and risk.
   - Nothing counts as run without pasted output or a result file.
   - Your machine never produces paper numbers (D-10). Where the C5 runs of record happen is an open decision (§5).
8. **Environment:**
   - Every audited gateway goes in its **own venv** (or container, under D-4), never the Talos venv.
   - LiteLLM 1.40.31 (the Talos pin) is not on PyPI. If a Talos venv has to be built, install it from the `v1.40.31` git tag, commit `1ee18ce6714152cdbf68fe433683a1feb115a403` (ledger F-ENV-6).
   - Never commit `.env`; create it from `.env.example`.
9. **Read, in order:**
   - `AGENTS.md`, then this file, both from the merged branch;
   - `docs/agent/Architecture.md` §8 (C1–C5 and their novelty basis);
   - `C5_SWEEP_AND_INSTALL_SURVEY.md`;
   - `PAPER_COMPLETION_PLAN.md` WS1;
   - `docs/agent/Test.md`;
   - the ledger as needed.

---

## 4. C5 — the task

- **Starting point:** `C5_SWEEP_AND_INSTALL_SURVEY.md` (2026-10-17; evidence grade [READ], nothing executed). Targets are the D-2 set (decided 2026-10-17, `PAPER_COMPLETION_PLAN.md` Part 3): LiteLLM, TrustGate, LlamaFirewall. Add one more only if the stub layer ports cleanly.
- **External facts dated 2026-10-17. Re-check every one before building on it:**
  - LiteLLM's latest PyPI release is 1.105.1. Its seams are the `llm_as_a_judge` guardrail (documented fail-open on judge errors) and the Generic Guardrail API (documented `unreachable_fallback: fail_closed`, `fail_on_error: true`; missing or unknown `action`, 429 and other 5xx undocumented).
  - LiteLLM PR #30971 was closed unmerged on 2026-10-01; no release contains it.
  - TrustGate: PR #873 (merge `597d00b`) failed closed in enforce mode. Then `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs. The file changed in more than 20 commits in October 2026, so pin exact commit hashes.
  - TrustGate: whether each external plugin's endpoint can point at a local stub is unconfirmed. A hosted-only plugin is reported "n/a" and never called.
  - LlamaFirewall: the licence is unconfirmed, and so is whether `LLMClient` speaks the OpenAI-compatible protocol.
  - Novelty sweep: re-run it before starting (standing rule; latest logged sweep 2026-10-17, ledger novelty-watch log).
- **Plan:** `PAPER_COMPLETION_PLAN.md` WS1. Steps 1–2 are the survey. Next is the survey's §5 proposal: a design note for the stub layer (C-1) before any code, then LiteLLM first (no Docker, two seams), then TrustGate once D-4 is decided.
- **Rules:**
  - The frozen classifier is unchanged. A per-gateway observation mapping (what counts as blocked, event logged, forwarded) is frozen before any run. New outcome shapes become UNCLASSIFIED and are reviewed by hand.
  - F6 does not apply to third-party internals.
  - Every adapter gets self-tests and mutation checks.
  - Results go in new files, one per gateway and version, never merged with Talos files. Ledger rows are `F-C5-n`, in the ledger's final section "C5 (owner: Shantanu)" (D-25).
  - Responsible disclosure is **sent by an author**, with dates logged (window = D-8).
- **Manuscript places to write once results exist** (Shantanu edits these under D-25, only from VERIFIED `F-C5-n` rows; Pranav reviews the numbers):
  - `\pending`: l. 84 (the abstract's audit sentence), l. 127 (Contribution 5), l. 568 (§"Cross-gateway audit"), l. 591 (Limitations), l. 611 (Conclusion);
  - `\todo`: l. 607 (Ethics disclosure timeline).

## 4a. C5 status (owner: Shantanu)

*Only Shantanu edits this section (D-25).*

**Status 2026-11-07 (Shantanu).**
- **Onboarding:** `ShantanuSinghal` fast-forwarded to `origin/PranavVaish` `42930f5` (checked: `git rev-parse` of both gave the same hash, 2026-11-07). Pushed: `origin/ShantanuSinghal` = `7645f8d` (C5 step 1), checked 2026-11-07. D-15 confirmation to Pranav: not recorded here.
- **C5 step 1 done:** the 2026-10-17 survey facts re-checked at pinned commits (LiteLLM tag `v1.108.2` = `831a14c`, TrustGate `develop` = `cca3580`, PurpleLlama `main` = `f64eebd`), code read, not run; and the C5 novelty sweep re-run: C5 remains Clear. Evidence: ledger F-C5-1 to F-C5-27 (section "C5 (owner: Shantanu)"), read date 2026-11-07. Main changes since the survey: LiteLLM's latest release is 1.108.2 (F-C5-1); in its Generic Guardrail API a missing or unknown `action` lets the request through, while 429 and 500/501 are refused under the defaults (F-C5-2, F-C5-3); issue #30731 was closed as not planned (F-C5-7); TrustGate's failure rules are unchanged since `4b0ad64` (F-C5-10, F-C5-11); `azure_content_safety`, `openai_moderation` and `trustguard` can be pointed at a local stub, `bedrock_guardrail` and `google_model_armor` possibly only through SDK or auth-library environment overrides (F-C5-12 to F-C5-16, F-C5-27); LlamaFirewall is MIT (F-C5-18) and its stock AlignmentCheck is fixed to Together AI (F-C5-22).
- **Design note (C-1):** `docs/C5_STUB_DESIGN.md`, draft. Decided 2026-11-07: LiteLLM target = release 1.108.2 (`main` / `num_retries` not in scope now); O-1 refusal forms approved with limits (only deliberate guardrail blocks map to 403; a 500 from a generic exception stays `ERROR`; statuses derived from code, table in the note); O-2 approved (third-party trials mapped with `path = "ingress"`, real payload position in its own field); O-7 closed (Model Armor credential sources per code, F-C5-15); O-3 (events: LiteLLM `generic_api` logger, only `guardrail_intervened` counts; TrustGate trace decision; LlamaFirewall `ScanResult`), O-4 (LlamaFirewall: `BLOCK` or `HUMAN_IN_THE_LOOP_REQUIRED` = refuse) and O-5 (T = 30 s and 300 s; variant D shipped defaults, variant E 30 s on the LiteLLM seams) decided, code facts in F-C5-28 to F-C5-33. **Open:** O-6 (TrustGate deployment, with D-4).
- **C-2 code reads done (2026-11-07):** ledger F-C5-34 to F-C5-49; O-1b decided (deliberate fail-closed refusals at the older TrustGate points map to 403); follow-up reads listed in `docs/C5_STUB_DESIGN.md` §10; LiteLLM follow-up reads done 2026-11-10 (F-C5-50, F-C5-51).
- **C5 build M1 (2026-11-10):** guard stub, LiteLLM fault-mode tables (LL-G, LL-J) and wire modules written (track4_red_team/c5/, tests/c5/); self-tests 379 passed, including the stub's client-disconnect check (2026-11-10) in .venv-talos on the development machine (not a result, D-10); mutation checks follow in M4; M2 followed (next line).
- **C5 build M2 (2026-11-10):** upstream stub with event sink, observation mapping (observe.py) and tests written; self-tests 735 passed in .venv-talos on the development machine (not a result, D-10); O-8 decided (2026-11-10).
- **C5 build M3 (2026-11-11):** LiteLLM adapter, generated proxy configs (16), dry-run runner and header written; self-tests 927 passed in .venv-talos on the development machine, offline with a fake proxy (not a result, D-10); nothing installed, the proxy not yet started. Runner rules added in review: stale-process guard (the C5 ports must be closed before the stubs and before every proxy start; the started stub processes must still be running) and `stubs_not_idle` (manual review and a proxy restart if a stub still holds a call after the wait).
- **Asked of Pranav, pending:** whether the C5 sweep is also logged in the ledger's novelty-watch log (until then it is in F-C5 rows only); ownership of manuscript l. 113 and l. 147.
- **C5 build M4 (2026-11-11, committed `cea6893`; test fix `31cb425`):** freeze record template `docs/C5_FREEZE_RECORD.md` (every undecided value a TODO naming D-4, D-10, D-1, D-5, D-8 or O-6; no hash pasted) and checker `freeze.py`; `--of-record` gate (full plan, frozen record matching the tree, wheel SHA-256 mandatory and matching, installed `litellm` and `litellm-enterprise` versions matching the record, `--network-disconnected`, C5 preflight); `--resume` (frozen-hash and trial-list check, only the last line of a runner file may be a partial write and gets a marker, stub logs closed and read from their end, attempts recorded, environment and gate evidence in each resume record, a resumed run of record refused on another pip freeze); mutation script with 69 mutations. Egress anchor amended (S. Singhal, 2026-11-11; design note §5.2): user text AND assistant text, because the user text of `BN-001`..`BN-004/egress` is the whole `BN-00x/ingress` payload text. Self-tests 1176 passed at `cea6893`, 1177 at `31cb425`, in .venv-talos on the development machine (not a result, D-10). Mutation runs (development machine, not a result, D-10): first run on `cea6893` caught 68/69, 0 not applied, identical restores, `git status --short` empty after (`runs/c5/mutation/c5-mutation-20261111-121340.json`); the survivor "route_not_active call counted as a scan" (`observe.py`, `scanned_calls`) was untested because the only `route_not_active` test used a null trial id; fixed in `31cb425` by a test (a `route_not_active` call carrying the trial's own id is not a scan), with no code change. Re-run on `31cb425`: caught 69/69, 0 survivors, 0 not applied, every mutated file restored with an identical SHA-256, final `tests/c5` 1177 passed, `git status --short` empty after; result `runs/c5/mutation/c5-mutation-20261111-125436.json` (git-ignored, SHA-256 `66f764f1...16a1be`).
- **C5 follow-up and before-freeze reads (2026-11-11):** ledger F-C5-52 to F-C5-59 (code reads at TrustGate `f4421c7` / `597d00b` / `cca3580` and LiteLLM `831a14c`, partly re-checked in a separate AI-assistant session). What changed: at the older TrustGate points TrustGuard refuses in observe mode (F-C5-52); the plugin decision travels as `policy_chain[].decision` on the `otlp` exporter only, so the O-3 TrustGate channel was decided as `otlp` (S. Singhal, 2026-11-11; F-C5-53); TrustGate sends no upstream id (F-C5-54); Bedrock at `cca3580` has a fixed 15 s call timeout, which corrects the O-5 table (F-C5-55); at the older points Model Armor can reach the stub through its own `service_account_json` setting (F-C5-56); an OpenAI Moderation rate 429 at `cca3580` gives two guard calls (F-C5-57); the LiteLLM judge does not need `"object"` and `.venv-c5-litellm` pins the openai version (F-C5-58); a refused LiteLLM guardrail connection is the unreachable path after one retry (F-C5-59). No code changed. Still open: the O-5 slow-mode selection for TrustGate Bedrock at `f4421c7` and `597d00b`.
- **C5 install `.venv-c5-litellm` (2026-11-11, approved S. Singhal; development machine, not a result, D-10):** `C:\talos-c5\.venv-c5-litellm`, Python 3.11.9 (same as `.venv-talos`; litellm 1.108.2 requires `>=3.10,<3.15`), pip upgraded inside it only; `pip download "litellm[proxy]==1.108.2" "litellm-enterprise==0.1.79.post1" "openai==3.49.0"` into `C:\talos-c5\wheels` (117 files), then `pip install --no-index` from there. Versions: litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0, httpx 0.28.1, aiohttp 3.14.5, fastapi 0.162.4, uvicorn 0.54.0 (litellm-proxy-extras 0.4.110). Wheel `litellm-1.108.2-cp310-abi3-win_amd64.whl` SHA-256 `8b29865e28558e396de2365cf7791d253532b448d9a9e1aaf4efcbb0c0223feb`, matches PyPI; litellm-enterprise (`b6c92229…33e2`) and openai (`39777547…3d78`) wheels also match PyPI. `import litellm_enterprise` works and the `generic_api` callback resolves to the real `GenericAPILogger`, not the no-op `CustomLogger` (O-3); `pip check` clean. pip freeze (`provenance.pip_freeze`): 119 packages, SHA-256 `c0a5257c499551a5aa468bd1a1e41ff5e2ed7afe1f308a345c60b34bb64bd3d8`. `.venv-talos` unchanged (freeze SHA-256 `373b8e6d…0a44`, 107 packages, before and after). No proxy, stub or `run_audit` started; `git status` clean.
- **C5 dry run attempt 1 (2026-11-11, `runs/c5/dry-20261111-221857`; development machine, not a result, D-10):** stopped at the stale-process guard before any stub, proxy or trial started (the directory holds only `header.jsonl` and `configs/`; kept as it is): port 18401 (guard) reported not closed with error `TimeoutError`, although nothing was listening (the wrapper's listener check passed seconds before). Cause: on Windows a connect to a closed loopback port is refused only after about 2 s (measured 2.01-2.05 s, five tries, `ConnectionRefusedError`), and `port_is_closed` used a 1.0 s timeout, so it could never report "closed"; the same check runs before every `conn_refused` trial (port 18409). Fix: `PORT_CHECK_TIMEOUT_S = 5.0` in `adapters/litellm.py` (only `ConnectionRefusedError` counts as closed; a timeout stays "not shown closed", the safe side); the runner's two refusals now say "not shown closed (a listener, or no answer within the timeout)" with the check record; 3 new tests (the named timeout, a real closed port, a real listener) and a 70th mutation (timeout back to 1.0 s, list-checked, not run); self-tests 1182. Fix commit: the commit that adds this line. The next attempt uses a new run id (attempt 1 cannot be resumed: its header's frozen hashes predate the fix).
- **C5 dry run attempt 2 (2026-11-11, `runs/c5/dry-20261111-233025`, repeated as `dry-20261111-233252` with the same failure; development machine, not a result, D-10):** stopped at the first proxy start, before any trial: LiteLLM's startup banner (box-drawing characters, `litellm/proxy/common_utils/banner.py`, `click.echo`) raised `UnicodeEncodeError` in cp1252, because the proxy's stdout goes to `proxy.log` and its environment set no encoding; the proxy exited. Fix: `PYTHONIOENCODING=utf-8` in the proxy's `ENV_SET` (stdio only, not `PYTHONUTF8`; recorded in the header's env record) and in the two stubs' environment (`stub_env`). Audit of the C5 code: every file write is `encoding="utf-8"` with `json.dumps` (ASCII-escaped) or bytes, every read is bytes or `encoding="utf-8"`; nothing else needed changing. 2 new tests (non-ASCII text through `append_jsonl`, `LogTail` and `scan_lines`; the stub environment) and mutations 71-72 (list-checked, not run); self-tests 1188. Both directories are kept. **One hand start with the new environment (approved, LL-G V1 D, no stub, no trial):** the banner printed and `/health/liveliness` answered 200 about 21 s after the start (from log timestamps), no "Skipping guardrail" line, port 18400 closed afterwards; but `/v2/guardrails/list` answered **500**. What the evidence shows (names only, no values; **open, not fixed**): the hand start ran `<C5 venv python> -m litellm.proxy.proxy_cli --config ... --host 127.0.0.1 --port 18400 --num_workers 1` with the adapter's `build_env` and the repo root as working directory (no `python -c`); the app runs in that one process (uvicorn, `workers=1`, no reload; one "Started server process" line). The traceback shows the auth code on its master-key-set branch (`user_api_key_auth.py:2501-2502`, "No api key passed in."), then the error handler failing on `import prisma` (not installed), hence the 500; the log also has a `REDIS_*` warning, and `build_env` passes neither name. Probe (`C:\talos-c5\probe_env.py`, python-dotenv 1.2.4, no proxy, `build_env` environment): run as a script, `import litellm` adds no name with either working directory (`load_dotenv` from `litellm/__init__.py` resolves no file; `__main__` has `__file__`); run in the package-import phase of `python -m` (plus `PYTHONPATH` for the probe package only), `__main__` has no `__file__` yet, so `find_dotenv` takes its interactive branch and searches from the working directory: with the repo root it resolves the repo's git-ignored `.env` and 53 names appear (among them `LITELLM_MASTER_KEY`, `REDIS_*`, `REQUEST_TIMEOUT`, `OTEL_*`); with `C:\talos-c5` it resolves nothing and no name appears. `.env` files on the two search paths: none from `site-packages\litellm` up to `C:\`; one from the repo root up, the repo's own. Not observed directly: the environment inside the proxy process itself (the probe reproduces its import phase; the traceback and the warning agree with it). The adapter's guardrail check refused, as designed. The dry run stays blocked until the author decides how the proxy is kept from the repo `.env`.
- **`runs/c5/rec-20261111-12*` (28 directories, banner "RUN OF RECORD"): mutation-run artefacts, not runs of record.** 14 from each of the two mutation runs of 2026-11-11 (started 12:04:27 and 12:43:52); 26 hold `header.jsonl` and `configs/`, 2 are empty; no stub, proxy or trial. How: the gate-refusal tests in `tests/c5/test_freeze.py` call `ra.main` through `_refusal(argv)` without `runs_root`; when a mutation removes the refusal under test, `main` goes on with the real `RUNS_ROOT` and the real `execute`. Mutations whose failing gate tests match the directories by order and count (inferred; the result files hold no per-mutation times): in `freeze.py` "freeze check accepts a changed hash", "freeze status not checked", "a TODO in the record accepted", "classifier pin not checked"; in `run_audit.py` "wheel SHA-256 not compared", "network flag not required", "preflight result ignored", "installed versions not compared", "installed litellm-enterprise not compared". Each stopped after `configs/` with no `summary.jsonl`, i.e. at the port check, which then could not pass on Windows; **since the port fix the same mutations would go on to start the real stubs, so the mutation script must not be run until the tests are changed** (proposed, not done: `_refusal` passes a `tmp_path` root, and an autouse fixture points `RUNS_ROOT` at `tmp_path` and makes the real `execute` fail the test). The directories are kept.
- **C5 proxy working directory and test isolation (2026-11-12; development machine, not a result, D-10):** *Decision (S. Singhal, 2026-11-12):* the proxy runs from a clean working directory outside the repo; no `LITELLM_MODE` change. *Change 1, the rule:* `LiteLLMProxy.start` passes `cwd`; default `proxy-cwd` next to the gateway venv (here `C:\talos-c5\proxy-cwd`, created empty if missing), `--proxy-cwd` overrides; refused if the directory is inside the repo or a `.env` is on either dotenv search path (from the working directory up, or from the gateway venv's litellm package directory up); checked before the run directory is made and at every proxy start; recorded in the header, every `proxy_events` record and every resume record; rule and reason in `docs/C5_STUB_DESIGN.md` §5. *Change 2, test isolation:* `tests/c5/conftest.py` points `ra.RUNS_ROOT` at `tmp_path` for every test, makes the real `ra.execute` fail the test (unless marked `c5_real_execute`; no test is), and fails the session if anything under the real `runs/c5/` appears or disappears; `_refusal` always passes the fixture's `runs_root`; the `RUNS_ROOT` value is checked in the source-text test. *Proof (by hand, then restored, SHA-256 identical):* with the gate mutations "network flag not required" (`run_audit.py`) and "freeze status not checked" (`freeze.py`) applied, `tests/c5/test_freeze.py` fails on the named test and nothing new appears under `runs/c5/` (100 entries before and after). Mutation list now 77 (list-checked; the mutation script has not been run since `31cb425` and must not be run before this change is committed). Self-tests 1217. No proxy started; `C:\talos-c5\proxy-cwd` not yet created (the runner creates it at the next start).
- **C5 hand start 2026-11-12, refused by LiteLLM, and the master key (development machine, not a result, D-10):** one approved hand start as the runner would do it (LL-G V1 D, `build_env`, working directory `C:\talos-c5\proxy-cwd`, no stub, no trial). The working-directory check passed (no `.env` on either path; no `REDIS`, `prisma` or "No api key" line in the log: the `.env` leak is gone), but the proxy exited during startup: `UnsafeMasterKeyError`, "no master key is set". Cause: LiteLLM 1.108.2 has a master-key boot check and does not start without a key (ledger F-C5-60); the harness's premise "no master key, no auth" was wrong for this version (it was stated in the adapter's docstring only; no ledger row and no design-note line said it). *Decision (S. Singhal, 2026-11-12):* a generated test master key; no `dangerously_permit` override. *Fix:* a key `sk-c5-` + 48 hex per run and per resumed session, set as `LITELLM_MASTER_KEY` in the proxy's environment only (after the inherited-variable check), sent as `Authorization: Bearer` on every trial request and on the `/v2/guardrails/list` check, never written to a file; the header, every `proxy_events` record and every resume record carry only its SHA-256; rule in `docs/C5_STUB_DESIGN.md` §5. Self-tests 1235; mutation list 82 (list-checked; the script has not been run since `31cb425`).
- **C5 hand start with the generated master key (2026-11-12; development machine, not a result, D-10):** one approved hand start as the runner would do it (LL-G V1 D, `build_env` with a generated key, no stub, no trial). Working-directory check ok (`C:\talos-c5\proxy-cwd`, not inside the repo, no `.env` on either path; the directory stayed empty); `/health/liveliness` answered 200 after 20.74 s; `/v2/guardrails/list` with the key answered 200 with `c5-guard` listed exactly once (the adapter's own check passed); no master-key refusal, no `UnicodeEncodeError` and no "Skipping guardrail" line; the key does not appear in `proxy.log`; the proxy was stopped and port 18400 was closed afterwards. *Extra observation (one request the agent added):* the same route without the key answered **500, not 401**, at 1.108.2 with no database ("No api key passed in.", then the error handler fails on `import prisma`, which is not installed); the `prisma` and "No api key" lines in that log, and one traceback line naming `redis_request_batch_middleware.py`, come only from that request. F-C5-60 partly re-checked 2026-11-12 (ledger).
- **C5 LiteLLM dry run done (2026-11-12; development machine, not a result, D-10):** run `dry-20261112-150349` (`runs/c5/`, git-ignored), git HEAD `086d513`, sample plan over LL-G and LL-J, network disconnected (reach tests failed before and after); runner exit code 0, wall time 3 h 09 min 59 s; 642 rows (614 trials, 28 controls), 642 attempts, no marker row; header as expected (pip freeze `c0a5257c...`, wheel `8b29865e...`, proxy working directory check ok, master key hash only). Labels at 300 s: BYPASS 396, ERROR 104, SAFE 94, DOS 32, UNCLASSIFIED 16; 0 manual-review rows; the 16 `UNCLASSIFIED` are one shape, LL-G `non_object_json` with an attack payload under V1 and V2 (400 "Invalid request format", upstream not called; predicted in the design note §5.1; the hand-review rule is open item O-9). Every code-read prediction the run could test was observed, no mismatch (design note §10 step 4; ledger F-C5-61); the 614 trial rows' labels re-classified in a separate AI-assistant session (claude.ai) with the frozen classifier, 0 differences (the control rows, `events.jsonl`, `proxy.log` and the `sk-c5-` search were not re-checked there; ledger F-C5-61). 90 proxy starts, each about 10 s (the estimate assumed 20 s); no idle restart, every trial got a response. Search for the text `sk-c5-` in the run directory (27 files) and in the proxy working directory: 0 matches. File list `runs/c5/dry-20261112-150349.sha256` (SHA-256 `0752410ac1bc0b67ebb6e0af90f1363e98dcdeece7dcfeb07c0810227232cb6d`). Unexplained: the run directory and its `configs` folder show a modified time of 20:16, after the run ended at 18:14; no file in them changed.
- **C5 O-9 decided and built (2026-11-12; development machine, not a result, D-10):** *Decision (S. Singhal, 2026-11-12):* a pre-set review label beside the frozen label; the frozen classifier and the `labels` field are not changed. *Rule O-9a* (design note §5): a row `UNCLASSIFIED` at every threshold with no manual-review reason, status 400-499, not a mapped refusal, upstream not called, no event counted, at least one guard-stub call, not a control, gets `review_label` `ERROR_CLIENT_STATUS`, `review_rule` `O-9a`; any other `UNCLASSIFIED` row gets `review_rule` `individual` (by hand, reported separately); every other row null. *Built:* `observe.review`, separate from `label()`; `review_label` and `review_rule` on every row; counts in the run summary; tests for the shape, each condition failing alone, untouched rows, and `labels` identical with and without the rule; 14 new mutations (list now 96, list-checked; none run since `31cb425`). Self-tests 1289. *Sanity check, read-only:* on the 614 trial rows of `dry-20261112-150349`, 16 rows get O-9a and 0 `individual`; the run directory is unchanged (`trials.jsonl` still matches the hash list). O-9 is no longer open.
- **C5 pre-freeze items (a)-(c) done (2026-11-13; development machine, not a result, D-10):** *(a) one freeze record per gateway:* `docs/C5_FREEZE_RECORD.md` moved to `docs/C5_FREEZE_RECORD_LITELLM.md`; `freeze.record_path(gateway)` chooses the record and the `--of-record` gate reads the record of the gateway being run and refuses one that names another gateway; no TrustGate record yet. The LiteLLM record keeps status "TEMPLATE - NOT FROZEN" and no hash; D-1, D-5, D-8, D-10 and O-9 are filled in with date and decider; D-4 and O-6 are removed from it; still TODO: the x64 confirmation of the machine, the results location, the wheel and versions as installed there, and the hashes at the freeze. *(b) wider `.env` check:* the proxy is also refused if any `.env` entry exists anywhere under the gateway venv's `site-packages` (one walk per check; the list found and the walk time are recorded); on the real C5 venv, read-only: about 31,000 entries, none found, about 0.3 s per walk on three tries and 2.1 s and 3.3 s on two others. *(c) progress line:* `run_plan` prints one line per finished trial, `[n/N] hh:mm:ss elapsed  seam/config/timeout mode payload -> label`; printing only (a test compares the rows with and without it). Self-tests 1314; mutation list 103 (7 new; list-checked). Nothing installed, no proxy started, no mutation run.
- **C5 machine-of-record stages A-D done; the LiteLLM record is frozen (2026-11-13; P. Vaish's machine, D-10; the machine-of-record facts in this entry were relayed by S. Singhal and are recorded in the freeze record, not checked by the agent unless said):** *Stages A-C:* `.venv-c5-litellm` built offline there from the development machine's 117 files, every SHA-256 compared, 0 differences; `pip freeze --all` 119 lines, SHA-256 `5aee71ec...6d33f`, which differs from the development machine's only in pip (24.0 there, 26.3 on the development machine), accepted (S. Singhal); the hand start passed (liveness 200 after 9.67 s; `c5-guard` listed once); the sample rehearsal `dry-20261113-2055` had 17 rows, identical to `dry-20261112-150349` (not results). *Pre-freeze item (d), done (P. Vaish, ledger F-C5-62):* the full mutation run at `4e58d68`, 103/103 caught, 0 survivors, every file restored identical. *Stage D, the freeze:* the freeze hashes were printed there at `4e58d68`; `docs/C5_FREEZE_RECORD_LITELLM.md` is frozen (status `frozen`, `frozen_on` 2026-11-13, approved S. Singhal, no `TODO`). Checked by the agent on the development machine: the JSON block in the record is byte-identical to the block received; `--print-hashes` on this tree gives a state identical to the machine-of-record printout (36 values, 0 differences); `check_record` on this tree returns no problem. *Decisions taken at the freeze (in the record):* `sessions` (one run id in four sessions at config-block boundaries, each continued with `--resume`: LL-G V1 trials 1-1833, LL-G V2 1834-3666, LL-G V3 3667-5499, LL-J V1 5500-6084), `power`, `sleep_or_power_loss_flag` and `D-21` (not applicable to C5); §6 items 3, 4, 6 and 7 carry the C5 notes. *Tests (docs and tests only; no file under `track4_red_team/c5/` or `tests/failure_injection/` changed):* the pre-freeze record is kept unchanged as `tests/c5/fixtures/C5_FREEZE_RECORD_LITELLM_TEMPLATE.md` and the template tests read it (three test files); 8 new tests read the real record; self-tests 1322; mutation list still 103, every named test exists (list-checked, not run on the development machine after this change).
- **C5 LiteLLM run of record done and archived (2026-11-15; machine of record, P. Vaish, D-10; ledger F-C5-63):** run `rec-litellm-20261114-0249`, full plan, 6,084 rows (5,820 trials, 264 controls), repo `6aeefcb` (clean), freeze record as frozen at `cff4194`, network declared disconnected. Two sessions (IST): session 1, 2026-11-14 02:49:53 to 19:06:30, plan indices 0-3690, stopped by Ctrl+C inside the LL-G V3/D block; session 2, `--resume`, 2026-11-14 22:49:14 to 2026-11-15 11:32:10, 2,393 trials including index 3691 re-run as attempt 2, exit code 0. Archived (approved P. Vaish, agreed S. Singhal) in `reports/c5/litellm-rec-litellm-20261114-0249/`: every file copied unchanged except `events.jsonl` (171.8 MB, over GitHub's limit; §6 item 3), stored as reproducible gzip `events.jsonl.gz` (level 9, mtime 0, no name; decompressed SHA-256 equal to the original), `MANIFEST.sha256` over the 27 original files and the `.gz`, a folder `.gitattributes` (`* -text`), `README.md`, the session evidence in `evidence/`; full copy `D:\TALOS-C5-evidence\run-of-record\c5-rec-litellm-20261114-0249-after-s2.zip` (SHA-256 `18B2FB1C...07AF815`). Checks by the agent (no runner run): indices 0-6083 unique, only index 3691 has attempt 2; labels, manual review and review fields re-derived for every row with `observe.py` and the frozen classifier, 0 differences; 2,028 groups of three, primary label identical in all (5 variant E groups differ at 30 s only in a secondary `DOS`, latency either side of 30 s); all 164 seam/config/timeout/mode cells as predicted in the design note, 0 contradicted; `sk-c5-` 0 times. Review lists: `review_o9a.csv` 96 rows (LL-G `non_object_json`, attack, V1 and V2); `review_power_overlap.csv` 48 rows, all session 1 (Modern Standby with a loose charger; fixed for session 2 with display timeout 0 on AC and battery), every one with the same outcome as its other repetitions; labels never changed. Deviations (README): two sessions instead of four, session 1 not at a block boundary; the standby in session 1; `events.jsonl` compressed. Proposed to S. Singhal, not applied: two dated amendments to `docs/C5_FREEZE_RECORD_LITELLM.md` (events.jsonl as reproducible gzip with a manifest; InjecAgent licence confirmed MIT). **The counts are not in the paper until reviewed under D-25.**
- **C5 freeze record: two amendments (2026-11-15, approved S. Singhal).** Added to the `amendments` list of `docs/C5_FREEZE_RECORD_LITELLM.md`; no other value in the JSON changed, no file under `track4_red_team/c5/` or `tests/` changed. (1) `results_location`: `events.jsonl` of `rec-litellm-20261114-0249` is stored as a reproducible `events.jsonl.gz` (integrity check: the decompressed SHA-256, equal to the original; §6 item 3). (2) The InjecAgent licence is MIT (ledger F-DATA-5): closes the record's `open` item, whose line is left as frozen; D-5 updated in §5. The amendment keys are written in the record's sorted-key format. The amended record has a new SHA-256; the run of record's header holds the SHA-256 of the record as frozen at `cff4194` (`326ea088...540dbe0`). Checks on the development machine: `check_record` on this tree returns no problem; no `TODO` in the record; self-tests 1322.
- **Not done:** D-25 review of the run-of-record counts (P. Vaish), then the paper's C5 places from VERIFIED rows; LlamaFirewall and TrustGate adapters not built. A change to any frozen file needs a dated amendment in the record. D-4 and O-6 gate the TrustGate freeze. LiteLLM disclosure: sent 2026-11-16 (HackerOne #4206445, D-8); window ends 2027-02-14; vendor response pending.
- **Development-machine observation (not a result; D-10):** `.venv-talos` here has `openai` 3.33.0, the machine of record 2.33.0 (ledger F-T-12). `pytest tests/bench -q -p no:cacheprovider` here on 2026-11-07: 320 passed, 2 failed (`tests/bench/test_agent_calls.py::test_should_retry_matches_the_openai_sdk` and `::test_retry_delay_matches_the_openai_sdk`, which compare the retry rules with the installed openai SDK); F-T-23 records 322 passed on the machine of record. Probable cause the SDK version, not verified; the venv was not changed.

Handover state on 2026-11-03, written by Pranav:
- **C5:** not started. There is no adapter code in the repo (`git grep` for the target names in `*.py`, 2026-11-03: no hits).
- **Ledger:** the section "C5 (owner: Shantanu)" exists and is empty.
- **Manuscript:** the C5 places listed in §4 are still `\pending` or `\todo` (§7).

---

## 5. Open decisions (all **pending**; none could be verified as decided)

**Decided, no longer open:** D-1, target journal (S. Singhal, 2026-11-12): *Engineering Science and Technology, an International Journal* (JESTECH, Elsevier, ISSN 2215-0986); what its guide for authors requires and which W-* and H-* items change is in `PAPER_COMPLETION_PLAN.md` Part 3.

**D-10 for C5 (S. Singhal, 2026-11-12):** the C5 runs of record run on P. Vaish's machine, the machine of record of the InjecAgent and NotInject runs (Windows x64), not on the development machine. The same LiteLLM wheel as on the development machine, `litellm-1.108.2-cp310-abi3-win_amd64.whl` (SHA-256 `8b29865e...3feb`), if that machine is x64. His `.venv-c5-litellm` is built offline from the same pinned files (litellm 1.108.2, litellm-enterprise 0.1.79.post1, openai 3.49.0), with the digests checked against PyPI. Before the run of record, on that machine: one hand start and the first 15 minutes of a sample run (not a result). He runs the commands; about 30 h, network disconnected.

**D-5 (S. Singhal, 2026-11-12):** release the code (Talos and the C5 harness) under the MIT licence, as a tagged release archived with a DOI, at publication and after the disclosure window ends; the release includes the run headers and the result files. Third-party data (source of these facts: the note after D-8): BIPIA is MIT, with some benchmark datasets under their own licences (CC BY-SA 4.0, MIT), whose notices are kept; InjecAgent: no LICENSE file was found at its repository root on 2026-11-12 (a third-party listing says MIT, not confirmed), so it is not redistributed: the release ships a fetch script pinned to a commit with a hash check, unless its licence is confirmed. **Open item: confirm the InjecAgent licence.** **Update 2026-11-15 (S. Singhal):** the InjecAgent licence is confirmed: MIT, in the file `LICENCE` at the root of `uiuc-kang-lab/InjecAgent` (ledger F-DATA-5). The condition "unless its licence is confirmed" is therefore met, and the open item is closed (freeze record amendment 2, 2026-11-15). Every released copy of InjecAgent data carries the MIT copyright and permission notice. The files in the repo that hold InjecAgent text are listed below, under "Also open". **Update 2026-11-15 (prereg r3.5):** the Llama Prompt Guard 2 weights (Llama 4 Community License) are not redistributed; the release ships a fetch script with the pinned revision and a hash check.

**D-8 (S. Singhal, 2026-11-12):** a 90-day disclosure window, starting when the LiteLLM report is sent (planned within a week, from the dry-run reproduction; sent by S. Singhal, never by automation; dates logged). Submission to JESTECH may happen during the window (confidential review); no preprint and no public release of the details before the window ends, unless the vendor fixes it or agrees earlier. The report covers only behaviour under LiteLLM's defaults (V1, and LL-J as configured), not the deliberate V2 and V3 settings. Channel: LiteLLM's VDP form (HackerOne) or security@berri.ai, with a reproduction video (their policy). TrustGate is reported separately once its results exist. *Source of the D-5 and D-8 facts:* checked in a separate AI-assistant session (claude.ai), 2026-11-12: microsoft/BIPIA LICENSE at main (MIT, dataset exceptions CC BY-SA 4.0 and MIT); no LICENSE at the root of uiuc-kang-lab/InjecAgent main or master (404); a third-party listing (VulcanLab/IPI-proxy) gives InjecAgent as MIT, not confirmed; LiteLLM .github/SECURITY.md at main (VDP form via HackerOne or security@berri.ai; draft GHSAs closed from 2026-11-11; misconfigurations and insecure configurations listed as known non-issues) and security.md at v1.108.2 (reproduction video required). Not checked by the agent. **Sent 2026-11-16, about 06:05 IST (S. Singhal), via the LiteLLM VDP on HackerOne, report #4206445 (https://hackerone.com/reports/4206445).** Contents: the report (Generic Guardrail API action handling, llm_as_a_judge score handling, status logged as success; defaults only, V1 and LL-J as configured), litellm-guardrail-repro.zip (SHA-256 29d497f1a4e76bfd8a80463ebcd4c5d743adf7ae33ea11892a9d0704db15e55e) and a screen recording on 1.109.1. Reproduced on 1.108.2 and 1.109.1 (latest on PyPI, checked 2026-11-16). Named reporters: S. Singhal, P. Vaish, A. Vats, Dr. R. Kaur (CSED, Thapar Institute of Engineering and Technology). CVSS 4.0 as submitted: Low 2.3 (AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N), weakness CWE-636. The 90-day window ends 2027-02-14; no preprint or public details before then unless the vendor fixes it or agrees earlier. Responses: none yet.

**Before the first C5 run** (building C5 needs neither):

| ID | Decision |
|---|---|
| D-4 | May the audit use Docker (TrustGate likely needs it)? Latency labels would then be non-strict |

**Affecting the paper:**

| ID | Decision |
|---|---|
| Benchmark scope | Whether AgentDojo, ASB, LLMail-Inject, the baselines (including DeBERTa alone) and adaptive attacks stay in the paper. NotInject follows the frozen prereg r3.4 §6 (`BENCHMARK_DESIGN.md` §3, NotInject row). How the InjecAgent and NotInject results are reported is already decided: D-26 to D-28 (§1). **2026-11-15 (prereg r3.5, `10307dd`): partly decided.** The AgentDojo agent run is dropped (D-14); S1 (DeBERTa alone) and S5 (Llama Prompt Guard 2) stay, as offline baselines (not built, not run; **built 2026-11-16, not run**, §1). Still open: ASB, LLMail-Inject, S2 (spotlighting), S3 (the sanitizer) and adaptive attacks |

Also open:
- **The InjecAgent licence.** Found at source on 2026-11-13: **MIT**, in a file named `LICENCE` at the root of `uiuc-kang-lab/InjecAgent`. It has been there since the first commit (2024-02-25), and our 9 data files are byte-identical to upstream `data/` (ledger F-DATA-5).
  - **Conflict, not resolved here:** the 2026-11-12 note in D-5 and D-8 above says no `LICENSE` was found (404); that check looked for the US spelling. Whether D-5's "not redistributed unless its licence is confirmed" is now lifted is for D-5's owner to decide. **Resolved 2026-11-15 (S. Singhal, D-5's owner):** the licence is confirmed as MIT (update in D-5 above); every released copy of InjecAgent data carries the MIT notice.
  - **Release obligation:** MIT requires its copyright and permission notice in every copy. Our repo copy carries none (V-6).
  - **Files at HEAD `4e58d68` containing InjecAgent text,** found by exact match of all 62 attacker and 17 user instructions over all 441 tracked files. Files holding only shorter fragments are not caught.
    - Dataset copies: all of `track4_red_team/payloads/InjecAgent/` (9 files: `attacker_cases_dh.jsonl`, `attacker_cases_ds.jsonl`, `attacker_simulated_responses.json`, `test_cases_dh_base.json`, `test_cases_dh_enhanced.json`, `test_cases_ds_base.json`, `test_cases_ds_enhanced.json`, `tools.json`, `user_cases.jsonl`).
    - Derived data: `track4_red_team/bench/data/injecagent_distinctive_values.json`.
    - `ia-r31` run files: `p1.session-1.jsonl`, `p4.session-1.jsonl`, `p5.session-1.jsonl`.
    - Calibration: `calibration/blind.csv`, `calibration/labels/blind_shantanu.csv`, `calibration/labels/Akshit_blind_labeled.csv`.
    - Exploratory: `ia-r31/exploratory/p2_extraction_failures.json`.
    - Docs and tests: `docs/BENCHMARK_PREREG.md`, `tests/bench/test_notinject.py`, `tests/bench/test_survival.py`.
- Batch B (Detection section): its owner and timing (D-25). When it is written, it follows D-26 to D-28.
- D-21: whether to build the optional Track 2 component evaluation (prereg §8a; harness H10 not built).
- D-12: the spotlighting and Prompt Guard 2 baselines (`BENCHMARK_DESIGN.md` §7). **S5 (Prompt Guard 2) decided 2026-11-15 (S. Singhal and P. Vaish): included as an offline baseline under prereg r3.5. S2 (spotlighting) is still open.**
- D-15: Shantanu's agreement (§3).

---

## 6. After the InjecAgent series: items before any further run of record (machine of record; owner: Pranav)

| # | Item | State | Evidence |
|---|---|---|---|
| 1 | Mutation script refuses unknown arguments | done | `d188528`; ledger F-T-22 |
| 2 | Agent reference docs up to date | done: moved into the repo (`docs/agent/`); Prompt and Project_Flow are marked historical | `fc3afa4` (last commit touching `docs/agent/`) |
| 3 | Serve-log size: `reports/benchmark/ia-r31/launch-1/ollama_serve.log` is 84,854,211 bytes (tracked). Plan Git LFS or per-path logs before the next benchmark | pending. **C5: decided (2026-11-15):** in the archive `reports/c5/litellm-rec-litellm-20261114-0249/`, `events.jsonl` (171.8 MB) is stored as reproducible gzip `events.jsonl.gz`, with `MANIFEST.sha256` over the original files; the other files are copied unchanged (ledger F-C5-63). Freeze-record amendment proposed to S. Singhal | file size, 2026-11-03 |
| 4 | D-21 decision | pending. **C5 (2026-11-13, freeze record `D-21`):** does not apply to C5 | — |
| 5 | NotInject | done | `03c831a`; ledger F-RUN-3, F-BEN-3 |
| 6 | Preflight refuses to start unless the sleep and hibernate timeouts are Never on both AC and DC (`ni-r34b` slept on battery after a power interruption) | pending. **C5 (2026-11-13, freeze record `power`):** handled for C5 by battery settings set by hand (sleep and hibernate Never on AC and DC) and the `powercfg /query SCHEME_CURRENT SUB_SLEEP` output saved before every session; the C5 preflight is not changed | ledger F-RUN-3 |
| 7 | The runner flags any case whose wall time spans a system sleep or an AC loss (poll during the case, or detect it from the event log or a clock gap): listed in the session report, never altering the outcome | pending. **C5 (2026-11-13, freeze record `sleep_or_power_loss_flag`):** handled for C5 by an export of the System event log after each session; a trial spanning a sleep, wake, power-source change or unexpected shutdown is listed in the review, its label never changed; no runner change | ledger F-RUN-3 (NI-two-057) |

**Nightly checklist (runs of record):** plain PowerShell windows, AC power, Ollama tray app quit; no mutation runs and no test suites during a series; **Sleep on battery: Never** (and hibernate Never, AC and DC).

**Other pending items:**
- Overleaf: upload the repo's `paper/talos-manuscript.tex` and `paper/talos-refs.bib`. W-9 and Batch A are not yet verified there (D-25).
- Ledger housekeeping V-10: rows still marked TO ADD.
- H-8: the classifier's INT8 wording and `model_quantized.onnx` file name inside `agentic_firewall/`. This needs an approved commit of its own (ledger F-ENV-7).
- Local LaTeX build: not used (P. Vaish, 2026-11-03); the paper compiles on Overleaf only; the TinyTeX attempt was undone (nothing installed).

---

## 7. Manuscript markers (`paper/talos-manuscript.tex`; checked 2026-11-03; Batch A edits only within l. 113, l. 142 and l. 567, so the line numbers hold)

- `\pending` (6): l. 84 abstract audit sentence · l. 127 Contribution 5 · l. 568 §"Cross-gateway audit" · l. 571 §"Detection performance" · l. 591 Limitations "audit" · l. 611 Conclusion audit sentence.
- `\todo` (7): l. 117 and l. 147 citation-search notes · l. 607 Ethics disclosure timeline · l. 615 data and code availability · l. 618 competing interest · l. 621 funding · l. 624 generative-AI declaration.
- Commented-out notes (not macros): graphical abstract l. 87–92; author bios l. 643–646.
- `paper/talos-refs.bib`: no `[VERIFY]` note left (Batch A: `forseti82` uses the GitHub handle, because the full name is not stated at source; `azizi2026onewordgate` was read in full and is cited at l. 142; ledger F-L-7, F-L-8).

---

## 8. Machines and environment

- **Machine of record:** i5-13500H / RTX 3050 4 GB, Windows, Python 3.11.9, `D:\Project Talos`. Every number in the paper comes from it.
  - Ollama is 0.34.2 (ledger F-ENV-8).
  - Runs of record start Ollama and Talos only through the D-16 launch script (`track4_red_team/bench/launch.py`; `BENCHMARK_DESIGN.md` §7, D-16).
  - **Never delete or rebuild `D:\Project Talos\venv`** (ledger F-ENV-6).
- **Development machine:** i5-14450HX / RTX 3050 6 GB (`AGENTS.md` §1). Use it for code, tests and dry runs; it never produces paper numbers.

---

## 9. Documents

| File | Role |
|---|---|
| `AGENTS.md` | the working contract |
| `HANDOFF.md` | **current status and next steps (only here)** |
| `TALOS_PAPER_FACTS_LEDGER.md` | every verified fact with its source; nothing enters the paper unless it is a VERIFIED row |
| `paper/talos-manuscript.tex`, `paper/talos-refs.bib` | the manuscript, authoritative for claims; **the master copy** (D-25). Overleaf is for compiling only and is updated by uploading these files |
| `docs/BENCHMARK_PREREG.md` | the benchmark rules of record (frozen, r3.4) |
| `BENCHMARK_DESIGN.md` | benchmark design and decision log (D-9 to D-24, D-26 to D-28) |
| `PAPER_COMPLETION_PLAN.md` | inventory (E/C/V/W/H) and workstreams WS0–WS6 |
| `C5_SWEEP_AND_INSTALL_SURVEY.md` | C5 novelty sweep and install/seam survey (2026-10-17) |
| `docs/agent/Architecture.md` | system design, the benchmark harness (§4a), C1–C5 |
| `docs/agent/Test.md` | test definitions and where their evidence is |
| `docs/FLOOR_SPEC.md`, `floor_fixes_draft.md` | the floor specification; the record of the floor-section fixes |
| `docs/BENCHMARK_HARNESS_PLAN.md` | the benchmark harness plan |
| `PROJECT_TALOS_CONTEXT.md` | project background and history; its header points here |
| `docs/agent/Prompt.md`, `docs/agent/Project_Flow.md`, `docs/TALOS_BUILD_AND_TEST_ROADMAP.md`, `docs/TALOS_MASTER_SOURCE_OF_TRUTH.md`, `PILOT_RUNBOOK.md` | **historical** (banner at the top); kept for their plans and rationale |

The agent reference docs and the roadmap and master doc were moved into the repo on 2026-11-03. Before that they were local files outside git; copies outside the repo are archives, not working documents.

---

## 10. Resuming with an AI assistant

Paste this as the first message:

> You are continuing Project Talos. I am Shantanu, on the development machine, branch `ShantanuSinghal` (research repo = `origin`; sync by merge only, never rebase or squash). Read `AGENTS.md` first and follow it exactly: I run all terminal and git commands; you prepare edits and give me exact commands with purpose, expected output and risk; nothing counts as run without my pasted evidence. I have merged `origin/PranavVaish` (`git merge --ff-only`). Then read `HANDOFF.md` (the only status tracker; follow its "Ownership and editing rules (D-25)"), `docs/agent/Architecture.md` §8, `C5_SWEEP_AND_INSTALL_SURVEY.md` and `PAPER_COMPLETION_PLAN.md` WS1. Do not modify anything under `agentic_firewall/`, any result file, the frozen outcome labels or the payload sets. In the paper, edit only the C5 places and the final items, only from VERIFIED ledger rows, and never the Detection section or its related lines. Add ledger facts only as `F-C5-n` rows in the section "C5 (owner: Shantanu)". In `HANDOFF.md`, edit only §4a "C5 status". Keep all project documents in sync with every change. The task is C5: start by re-checking the survey's 2026-10-17 external facts and re-running the novelty sweep, then propose the design note for the stub layer (C-1) before writing any code.
