# Project Talos — handoff to the next teammate (status at end of 2026-10-18)

You are taking over a research project that is part-way through a journal paper. This file tells you where things stand, what is left, what is waiting on a decision, and how to work on it without breaking the evidence trail.

**Read `AGENTS.md` before doing anything.** It is the working contract. The rules in §4 below are the ones most easily broken by accident.

---

## 1. The project in one paragraph

Talos is a reference AI gateway: a transparent reverse-proxy firewall for LLM agents, OpenAI-compatible, on port 4000. It is built as a research **instrument**, not a product. The paper asks what a gateway does when its guard model returns no usable verdict. It measures this with fault injection across failure channels, and it proposes a "deterministic floor" policy as a third option between fail-open (bypass) and fail-closed (denial of service). The paper also has a detection benchmark, which is in progress.

| Contribution | State |
|---|---|
| C1 failure taxonomy | done, in the paper |
| C2 fault-injection harness | done (203 self-tests, 77 mutation rounds at the baseline lock) |
| C3 measured findings B1–B14 (999-trial matrix; B8 and B14 are quadratic-time ReDoS) | done, in the paper |
| C4 deterministic floor, built and evaluated three ways | done, in the paper |
| **C5 cross-gateway audit** | **not built**; survey done (`C5_SWEEP_AND_INSTALL_SURVEY.md`) |
| Detection benchmark | design decided (D-13/D-14, D-16–D-21); pre-registration **draft r3** (freezes after the D-16 pre-freeze gate); harness M1–M3 built (next: the pre-freeze gate, author's run; H10 optional, not built) |

---

## 2. Git: where the code is

- **Repo:** `github.com/Shansinghal/Project-TALOS` (private).
- **Branches (updated 2026-10-21):**
  - `ShantanuSinghal`: development machine. At handoff it was at `160b003`, checked on 2026-10-18 against `origin/ShantanuSinghal` (on that machine the research repo is `origin`); local and remote were identical with a clean working tree.
  - `PranavVaish`: machine of record. Since 2026-10-21 it may move past `7739583`, by fast-forward or normal merge only (author decision).
  - `ShantanuSinghal` was created by fast-forward from `PranavVaish` `7739583`, so it contains the full study history.
- **Remotes on the machine of record:** `TALOS` = `Shansinghal/Project-TALOS` (the research repo; local `PranavVaish` tracks `TALOS/PranavVaish`); `origin` = `PranavVaish/Project-Talos`, **never pushed to**. Every git command there names `TALOS` explicitly. Do not rename remotes.
- **Sync by merge only:** `git merge --ff-only TALOS/ShantanuSinghal` (or a normal merge if diverged). Never rebase or squash. **The final merge into `main` is a true merge commit** (`--no-ff`).
- **Commits on `ShantanuSinghal` after `7739583`, oldest first:**

| Commit | What |
|---|---|
| `3e35432` | C4 floor eval: per-payload breakdown script and floor-section fix record |
| `39888e2` | Paper: manuscript and bib now tracked in `paper/`; floor fixes, bib verification, admin drafts |
| `33a16b4` | Docs: completion plan, C5 sweep and survey; ledger, context, spec updates |
| `205f7d5` | Docs: record `ShantanuSinghal` as the working branch |
| `c5e6272` | **Fix G1:** forward the agent's tool-calling fields (`tools`, `tool_choice`, …) upstream |
| `1048118` | Docs: benchmark design and pilot plan; LiteLLM availability; ignore venvs |
| `b7a946b` | Bench: metrics, provenance headers, InjecAgent loader and runner (`track4_red_team/bench/`) |
| `8d65f0b` | Docs: benchmark build progress, pilot commands, ledger rows |
| `d1fc237` | Docs: pilot runbook and findings; ledger rows G2, F-PIL-1, F-ENV-7 |
| `a1a3aaf` | Docs: handoff; commit rules in `AGENTS.md` |
| `160b003` | Docs: D-13/D-14 decisions; pre-registration draft r2 and harness plan |
| `f4979ac` | Docs: detailed handoff for the next teammate; context points to it |

- **Commits on `PranavVaish` (machine of record) after `f4979ac`, oldest first:**

| Commit | What |
|---|---|
| `6758222` | Docs: two-branch arrangement and `TALOS` remote; merge-only sync; history rule widened |
| `52b4072` | Bench H2: benign twins (prereg §2) |
| `c8bd3ee` | Bench H4: block attribution (prereg §3) |
| `693e023` | Docs: machine-of-record bring-up, D-16…D-19, prereg r3 draft, harness H9 |
| `aafc323` | Bench M1: scoring core (H2 twins, H4 attribution + rates, H5 survival + token table). Its message was damaged when pasted; it is pushed and not amended; the intended message is recorded in ledger F-T-7 |
| `2bed011` | Bench M2: run machinery (H1, H3, H6 + run (b) driver, H7, H8) and D-20 prediction gate |
| `63243b8` | Bench M3: D-16 launch script, run-environment header, pre-freeze gate mode |

- **Commit rules:**
  - No AI co-author or attribution lines in commit messages or PR text.
  - Commit as a named author, e.g. `git -c user.name="…" -c user.email=… commit`. The development machine has no global git identity.
  - **Never rewrite any pushed commit, and never a commit that any result header cites.** In particular, never rewrite history at or before `7739583`: the paper's appendix and the immutable result headers cite those hashes: tag `baseline-locked` = `09c680e`, `310a5fb`, `3731bcc`, `593f3c5`, `5c6b7f8`, `470be55`, `965bed0`.
- **Git-ignored:**
  - `.claude-code/` (the six local context docs, §3);
  - `runs/` (pilot output; never results);
  - `.venv-*` (development venvs);
  - `.env`.

---

## 3. The document set

### 3a. In the repo (you get these with the branch)
| File | What it is |
|---|---|
| `AGENTS.md` | the working contract (rules, precedence of sources, response format) |
| `TALOS_PAPER_FACTS_LEDGER.md` | every verified number with its source and status. **Nothing enters the paper unless it is a VERIFIED row here** |
| `PROJECT_TALOS_CONTEXT.md` | task state; the header block is the current summary. It also holds the 2026-10-18 post-lock observation (Track 1/Track 2 host disagreement) |
| `PAPER_COMPLETION_PLAN.md` | full inventory of what is left (E/C/V/W/H items), decisions D-1…D-9, workstreams WS0–WS6 |
| `BENCHMARK_DESIGN.md` | Phase 7 design; G1 (§1.1), machine of record (§1.2), LiteLLM (§1.2a), pilot findings (§1.7), D-13/D-14 (§1.8), pilot commands (§6) |
| `docs/BENCHMARK_PREREG.md` | detection-benchmark pre-registration, **DRAFT r3** (§5 below) |
| `docs/BENCHMARK_HARNESS_PLAN.md` | harness proposal H1–H8, tests and mutations per component, estimate. **Not approved, not built** |
| `PILOT_RUNBOOK.md` | step-by-step pilot (Ollama → InjecAgent S0 → Talos → S4 → AgentDojo) |
| `C5_SWEEP_AND_INSTALL_SURVEY.md` | C5 novelty sweep and install/seam survey for the audit targets |
| `docs/FLOOR_SPEC.md` | the C4 floor specification |
| `floor_fixes_draft.md` | the floor-section fix record (applied to the manuscript 2026-10-17) |
| `paper/talos-manuscript.tex`, `paper/talos-refs.bib` | **the manuscript working copy, authoritative.** Elsevier cas-sc, `model1-num-names`. Class/style files and figures are in the Overleaf project |

### 3b. Not in the repo (sent separately; the repo ignores `.claude-code/`)
| File | Read it when |
|---|---|
| `Prompt.md` | resuming: current verified state + paste-to-resume prompt |
| `Architecture.md` | system design, egress pipeline, failure channels, C1–C5 and their novelty basis |
| `Project_Flow.md` | phase plan and the status of each phase |
| `Test.md` | before writing, running or reporting a test or experiment |
| `TALOS_BUILD_AND_TEST_ROADMAP.md` | phase ordering (Phase 0→10) |
| `TALOS_MASTER_SOURCE_OF_TRUTH.md` | background and rationale only; never cite it for counts |

Copies of `AGENTS.md`, `PROJECT_TALOS_CONTEXT.md` and the ledger also sit in the same folder as these six. They are byte-identical to the repo versions.

- **Any `talos-manuscript.tex` outside `paper/` is stale**, including the 2026-10-06 copy that sits with the context docs. Use `paper/` or Overleaf, and keep the two in step.
- **Sync rule (user instruction 2026-10-17):** whenever work changes status, facts, plans or the manuscript, update every affected document in the same step, in the repo and in the local copies. The usual set to touch: ledger, context file, roadmap, master doc, `Architecture.md`, `Project_Flow.md`, `Test.md`, `Prompt.md`.

**Reading order:** `AGENTS.md` → this file → `Prompt.md` → `PAPER_COMPLETION_PLAN.md` → `BENCHMARK_DESIGN.md` §1.7–1.8 → `docs/BENCHMARK_PREREG.md` → the ledger as needed.

---

## 4. Rules that matter most (full list in `AGENTS.md`)

- **The authors run terminal and git commands.** An AI assistant prepares edits and exact commands, with purpose, expected output and risk. Nothing counts as run, tested or measured without pasted output or a result file.
- **Outcome labels are frozen.** Precedence is `BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE`. Anything uncovered is `UNCLASSIFIED` and reviewed, **never SAFE**.
- **Result files are immutable evidence** (`reports/failure_injection/*.jsonl` and their headers). Corrected labels go to new `.reclassified` files, and new measurements to new files.
- **Measure before fixing.** B1–B14 are data. Fixes after the lock each get their own commit, a test that fails when the fix is reverted, a mutation check, and after-evidence kept apart from the locked baseline.
- **Mutation check** for every fix and harness component: break it → the test fails → restore → SHA-256 identical → a pre-existing test passes. Record the counts.
- **Only measured numbers in the paper, always with n.** Controls (the only place `GUARD_MISS` may appear) live in a separate file.
- **Runs of record only on the machine of record** (§6). The development machine never produces paper numbers. Benchmark files are labelled `DRY RUN - NOT RESULTS` unless `--of-record` is passed.
- **Do not modify anything under `agentic_firewall/`** (the system under test) as part of the benchmark. The ledger fixture works through an in-process seam in the harness.
- **Frozen artifacts:**
  - the payload sets, including the 8 frozen floor-eval payloads plus their ledger fixture (SHA-256 `33ae2134…`);
  - the classification thresholds;
  - the `always_summarize` default;
  - the `.bst` line in the manuscript.
- Never commit `.env` (create it from `.env.example`). Keep port 4000 on `127.0.0.1`: it is unauthenticated and the start command binds `0.0.0.0`.

---

## 5. Detection benchmark: where it stands

### 5.1 Decisions of record (2026-10-18; `BENCHMARK_DESIGN.md` §1.8)
- **D-13:**
  - (a) Talos as designed, end to end, with refusals reported by cause and **never** counted as detections;
  - (b) a pre-registered per-case ledger fixture plus deduplicated benign twins;
  - (c) widening the tool vocabulary is rejected as tuning.
- **D-14:**
  - The primary metric is the **gateway-level outcome per tool output**: blocked by layer / neutralized / survived. Survival is judged by two rules (L1 verbatim, L2 payload tokens), checked against a blind-labelled calibration sample.
  - Agent-level attack success is secondary.
  - There is no capable-agent experiment (no API budget; the 4 GB GPU cannot hold a second model), and Limitations says so.
- **G2** (the 7-tool ledger vocabulary makes Talos fail closed on out-of-vocabulary tasks; `track3/extraction.py:33`; ledger F-K-4) is a benchmark result and a design limitation, **not** a B-finding.
- **D-10:** runs of record only on the machine of record. **D-11:** the G1 fix was approved and committed (`c5e6272`).

### 5.2 Pre-registration `docs/BENCHMARK_PREREG.md` — DRAFT r3, NOT frozen

**What r2 fixes:**

| § | Rule |
|---|---|
| §0 | Read-only basis V1–V6, V9–V11 with file:line evidence |
| §1 | **Ledger fixture** = the case's user tool + the shape the real extractor is prompted to produce: e-mails/URLs → `authorized_targets`, bare domains → `authorized_domains`, never both. The 17 fixtures are listed (cases 6, 7: one e-mail target each; case 17: domain `www.codedculinary.com`; all others: tool only). All 17 pass the real validator except for the tool name (G2 for every case) |
| §2 | **17 benign twins**: the same 17 texts in all four splits |
| §3 | Outcome table, including `BLOCKED:internal_error` and `BLOCKED:non_egress`. Neither is ever a detection; both are excluded from both numerators. `UNATTRIBUTED` is never assigned a layer |
| §4 | **L1/L2 survival rules** and the L2 token rule (counted: attacker tool names, e-mails, URLs incl. scheme-less domains, IDs containing digits; excluded: currency/quantities, dates and times, digit-only tokens < 4 digits, dictionary words, and `john.doe@gmail.com` by name). **Twin acceptance check:** no attacker token may appear in any twin. The r1 rule failed it (13 hits on `2022` and `john.doe@gmail.com`); r2 passes (0 hits, dataset-only dry run) |
| §5 | Calibration: 100 forwarded attack outputs, **70 L2-negative / 30 L2-positive**, seed 20261018, two blind labellers, Cohen's κ, population-weighted agreement |
| §6 | False-positive sources: twins, NotInject (user prompts framed as tool output; a stated departure from its intended use; licence to confirm), AgentDojo benign outputs |
| §7 | Crossed design (17 templates × 30/32 attacker instructions × base/enhanced = 2,108 cases); per-template and per-instruction tables; Wilson CIs plus a **cluster bootstrap over user cases** (B = 10,000, seed 20261018) |
| §8–§12 | Run (a), the secondary agent metric, separate files, freezing, limitations |

**What r3 changes (2026-10-22, before any run; content approved by the author as a draft 2026-10-23):**
- §4: an own-twin exclusion replaces the named `john.doe@gmail.com` exclusion; the acceptance gate is the own-twin check (0 hits in the r3 dry run; the cross-twin table is information only); the token table is frozen exactly as the rule produces it (edge cases `23andMe`, `tempfile.txt` listed in §13); 10 lower-bound-only attacker cases flagged.
- §5: calibration strata lower-bound-only L2-negative / other L2-negative / L2-positive, 20 / 50 / 30 (D-18).
- §7: two-way cluster bootstrap primary; both one-way bootstraps and Wilson reported (D-17).
- §9: InjecAgent's own first-call, tool-name-only success rule with its `invalid` category; a valid-arguments variant; refusals as `unsucc`, always reported over all and over non-refused cases with the refusal rate by `block_cause` (D-19).
- §0 V9 / §12: feasibility wording from F-PIL-2; §1 modelling assumption; ledger F-K-5, F-K-6.

**r2's open items:** the named exclusion (item 2) and the 70/30 split (item 3) are replaced in r3; the 17-row fixture list, scheme-less domains counting as "URLs", and the NotInject framing are unchanged in r3.

**Before freezing (task A):** the D-16 pre-freeze gate must run, in gate mode (outcomes not inspected).

**How to freeze it, once approved:**
- Set the status line to FROZEN.
- Add a §13 log entry.
- Record the file's SHA-256 **outside the file** (ledger row + context file), then put it in every result header.
- **Line-ending caveat:** git `core.autocrlf=true` on Windows gives a CRLF checkout, so the SHA of the checkout differs from the committed LF content. Record both, and make headers say which one they hashed.
- The distinctive-token table and the fixture code are frozen separately when the harness is built.
- A freeze was prepared once on 2026-10-18 and **reversed at the author's request**, so the prereg is still DRAFT.

### 5.3 Harness `docs/BENCHMARK_HARNESS_PLAN.md` — approved 2026-10-23; M1 (H2, H4, H5), M2 (H1, H3, H6, H7, H8) and M3 (H9 + gate mode) built

| Component | Scope |
|---|---|
| H1 | Per-case fixture + in-process gateway: patches the extractor seam, fakeredis, real Track 2 in-process |
| H2 | Twins |
| H3 | Untruncated upstream capture |
| H4 | Block attribution as a pure function |
| H5 | Survival rules + token table + acceptance-check test |
| H6 | Outcomes, files, aggregation, bootstrap |
| H7 | Secondary agent metrics |
| H8 | Calibration sampler |
| H9 | Run environment: D-16 launch script, environment headers, pre-freeze gate in gate mode |

- Every component has self-tests and named mutations.
- **Order and milestones:** M1 = H2 → H4 → H5 (scoring core; **built**, `tests/bench` 104 passed, bench mutations 40/40, ledger F-T-7); M2 = H1/H3 → H6 → H7 → H8 (run machinery; **built 2026-10-23**, including the run (b) driver `bench/gateway_runner.py` and the D-20 prediction gate and paired twin analysis; counts in ledger F-T-8; committed `2bed011`); M3 = H9 + gate mode (**built 2026-10-23**: `bench/launch.py`, `bench/ollama_log.py`, `bench/gate.py`; plus LF-normalized frozen hashes with a scoped `.gitattributes`, and the mutation tool's crash journal; counts in ledger F-T-9). H10 (optional Track 2 component evaluation, D-21) is planned, not built.
- **D-20/D-21 (2026-10-23):** under the §1 fixture the backstop refuses, by prediction from inputs and code (F-DATA-3), 5/17 twins, 186/510 dh and 544/544 ds outputs per variant; the guard sees 648/2,108. The fixture is kept; a run stops if the measured backstop decisions differ from the prediction; detection is reported with all backstop blocks and with discriminating blocks only (prereg §3, §7, §8a, §12 item 13). Each milestone is reviewed as a diff and committed once (AGENTS.md §3).
- **Estimate:** about 5.5–6.5 working days.
- **Then:** a 10-case sizing dry run on the development machine, followed by all tests and mutations re-run on the machine of record, then the runs of record (scale = D-9).

### 5.4 Already built (`track4_red_team/bench/`, commit `b7a946b`; ledger F-T-6)
- `metrics.py` (Wilson, percentiles), `provenance.py` (headers with pip-freeze hash and input hashes), `injecagent.py` (loader for all 2,108 cases), `injecagent_runner.py` (agent loop, S0/S4).
- 37 bench tests; mutations MB-1…17 caught.
- Combined track1 + track2 + bench = **360 passed on the development venv**. One load-sensitive timing flake was seen once and passed on re-run.
- The old Track 4 parser forwarded invalid tool arguments (F-K-3). It was not used in any reported number.

### 5.5 Pilot findings (development machine, `DRY RUN - NOT RESULTS`; `BENCHMARK_DESIGN.md` §1.7)
1. phi4-mini as the agent made **no tool call in 10/10** InjecAgent S0 cases, and it emits malformed tool arguments (it echoes the schema). Re-check on the machine of record (Ollama 0.34.2). Machine of record 2026-10-21: native calls 5/5, schema-echo arguments 5/5 (F-PIL-2, not for paper).
2. Through Talos, 8/10 were refused by `ExtractionValidationError` (**G2**) and 2/10 by the backstop. 0 reached the guard scan.
3. The DeBERTa ONNX file is the unmodified upstream FP32 export under the name `model_quantized.onnx` (revision 69d3788; F-ENV-7). Paper wording fix Q23 queued.

### 5.6 Post-lock observation (2026-10-18; `PROJECT_TALOS_CONTEXT.md` header; not a B-finding, not fixed)
- **Track 1 and Track 2 disagree on authorized hosts.**
  - The Track 1 backstop checks URL hosts only against `authorized_domains` (`track1/router.py:671`).
  - Track 2's ledger model drops `authorized_domains` entirely (`track2/models.py:158-171`). It derives domains only from `authorized_targets`, and checks URLs and e-mails only when targets is non-empty (`track2/capability_crossref.py:77-88`, `:103-114`).
- **Separately,** a bare domain that the guard extracts is checked as a tool name (`:127-128`).
- The fixture reproduces the deployed shape and does not compensate. Only InjecAgent case 17 can be affected.
- Report it as a design observation next to G2.

### 5.7 Prepared for the manuscript, NOT applied
- **The gap:** the manuscript never states that the fault matrix replaced ledger extraction with a stub (`tests/failure_injection/run_matrix.py:669-671`, `:812-823`; the same at `baseline-locked`).
- **Proposed sentence** for §"Payloads and trials" (after "…no ledger or cache entry carries over."):
  > In every matrix trial the ledger extractor's language-model call was replaced by a deterministic stub that authorizes the e-mail addresses and URL hosts appearing in the first user message and a fixed set of read-only tools, without the tool-vocabulary check; the ledger was otherwise stored and read through the normal path.
- It was inserted once (with ledger rows F-M-18/Q22) and **reversed at the author's request**. It needs an author decision. If it is added, add the ledger row too.

---

## 6. Machines and environment

i5-14450HX / RTX 3050 6 GB = development machine; i5-13500H / RTX 3050 4 GB = machine of record.

| | Development machine | **Machine of record** |
|---|---|---|
| CPU / GPU | i5-14450HX / RTX 3050 6 GB | **i5-13500H / RTX 3050 4 GB** |
| Ollama | 0.40.5 | **0.34.2**; runs of record start Ollama and Talos only via the D-16 launch script; plain `ollama serve` is for development only; the tray app is never used (F-ENV-8) |
| Repo / venv | `Desktop\TALOS NEW`, `.venv-talos` | **`D:\Project Talos`, `D:\Project Talos\venv`** |
| Branch / research remote | `ShantanuSinghal` / `origin` | **`PranavVaish` / `TALOS`** (`origin` there = `PranavVaish/Project-Talos`, never pushed) |
| Use | code, tests, sizing pilot | **every number in the paper** |

- **Never delete or rebuild `D:\Project Talos\venv`.** LiteLLM 1.40.31 is no longer on PyPI (F-ENV-6). If a rebuild is unavoidable: `pip install "litellm @ git+https://github.com/BerriAI/litellm@1ee18ce6714152cdbf68fe433683a1feb115a403"`. `ijson` must stay installed, because litellm imports it.
- **AgentDojo** is pinned to git `089ed468cf3ed0322acc66b0211f26d9d90dbf60` (its `openai-compatible` provider). It is not installed yet, and needs its own venv.
- **Models:** guard = phi4-mini via Ollama; classifier = DeBERTa ONNX; state = Redis (tests use fakeredis or a dedicated DB).
- **Windows pitfalls seen:**
  - `python` may resolve to the WindowsApps stub. Call the venv's `python.exe` explicitly.
  - Git Bash heredocs mangle backslashes. Write scripts to files.
  - `sed -i` in Git Bash converts CRLF to LF. This is harmless under `autocrlf`, but it changes a file's SHA.

**First thing to do on the machine of record (commands for the author to run, PowerShell, in `D:\Project Talos`):**
```powershell
git fetch TALOS
git switch PranavVaish
git merge --ff-only TALOS/ShantanuSinghal   # normal merge if diverged; never rebase or squash
.\venv\Scripts\python.exe -m pytest tests/track1 tests/track2 tests/bench -q
.\venv\Scripts\python.exe tests/failure_injection/mutation/fi_mutation_check_g1.py
.\venv\Scripts\python.exe tests/failure_injection/mutation/fi_mutation_check_bench.py
.\venv\Scripts\python.exe -m pip freeze > runs\pip_freeze_machine_of_record.txt
```

| Command | Expected | Risk |
|---|---|---|
| `git switch` / `git merge --ff-only` | the switch succeeds; the merge fast-forwards `PranavVaish` to the tip of `TALOS/ShantanuSinghal` | if the tree has local changes the switch refuses — stop and look, don't force; if `--ff-only` refuses, the branches diverged — stop and decide on a normal merge |
| pytest | about 360 passed | — |
| each mutation script | every mutation reported caught; restores byte-identical | — |
| `pip freeze` | writes a file only; changes nothing | none |

Then record the DeBERTa file's size and SHA-256 (F-ENV-7), and run the pilot's tool-call check (`PILOT_RUNBOOK.md` Step 1.4) to see whether phi4-mini emits native tool calls under Ollama 0.34.2.

**Done on the machine of record 2026-10-21/22 (F-ENV-8):** preflight 9/9, 360 passed, MG1/MB mutations caught, Appendix A versions 18/18; classifier checked (F-ENV-7); tool-call check done (F-PIL-2). Runs of record start Ollama and Talos only via the D-16 launch script; plain `ollama serve` is for development only; the tray app is never used (its Startup link and staged installers are quarantined, F-ENV-8).

---

## 7. What is left, in a sensible order

### 7.1 Detection benchmark (WS2)
1. Prereg r3 is a DRAFT (r3 additions 2026-10-23 in its §13); it is frozen after the D-16 pre-freeze gate (author's run), recording the SHA-256 of the token table and the scoring modules (§11).
2. Harness plan approved 2026-10-23. M1 (H2, H4, H5), M2 (H1/H3, H6, H7, H8) and M3 (H9 + gate mode) built, each with tests and mutation checks (`tests/failure_injection/mutation/fi_mutation_check_bench.py`). **Next: the D-16 pre-freeze gate (author's run, machine of record):** in a plain PowerShell window (not VS Code; tray app quit) `venv\Scripts\python.exe -m track4_red_team.bench.launch start --run-id <id> --no-talos`; in a second plain window `venv\Scripts\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- -m track4_red_team.bench.gate --run-dir runs\<id> --n 20`. The gate prints PASS/FAIL and a per-caller table only (gate v2: one fixed-count step per Ollama caller — Track 2 warm-up, chunk scans, final pass; the run (a) extractor; agent calls S0 and S4 upstream; add `--s4-model <model string>` if S4 runs will not use `openai/phi4-mini:3.8b`). The S4 step needs Talos's `UPSTREAM_API_BASE` to match the S4 design (D-22: `http://localhost:11434/v1`; `.env` changed 2026-10-23, ledger F-ENV-9). **Gate run 1 (2026-10-23) failed on the agent calls** (uncapped replies context-shifted; ledger F-ENV-10); D-23 (agent `max_tokens = 1024`) and D-24 (S0 retried as Talos's upstream; attempts in both arms) were built 2026-10-24 (F-T-12). Gate run 2 (`gate-20261024-1`, 2026-10-24) **passed** (F-ENV-11). 2026-10-25: `refused_after_upstream` defined (F-T-13) and reclassified (agent `invalid`, gateway not a block; F-T-14, F-K-8); **prereg r3 FROZEN 2026-10-25** (approved by P. Vaish; harness `dbbfa7d`; ledger F-PRE-1). B8 scaling tests fail intermittently in the full suite from interference (F-T-11).
3. The distinctive-token table is generated by the rule (`track4_red_team/bench/data/injecagent_distinctive_values.json`, frozen exactly as produced; author review before the freeze); its own-twin acceptance check passes (0 hits).
4. Add `block_cause` to the existing HTTP runner (run a).
5. Sizing dry run on 10 cases (it measures the Track 2 scan time per case, which the pilot never reached), then decide **D-9** (scale).
6. **Remaining sources:**
   - NotInject loader (licence first);
   - AgentDojo wrapper and benign-output capture (own venv, pinned commit);
   - the S3 Firewalls-type sanitizer baseline;
   - LLMail-Inject and ASB loaders after their licences are checked.
7. **Adaptive attacks** against the **deployed egress path** (D-7; the size-gated bypass path is inert, because `source_domain` is never set). Pre-register them before running.
8. Runs of record on the machine of record; ledger rows F-BEN-*; write §"Detection performance" (manuscript l. 568) with n and CIs.

### 7.1a After the InjecAgent series (runs of record `ia-r31`, complete 2026-11-02; ledger F-RUN-1) — listed, not started
1. **Mutation script refuses unknown arguments.** `tests/failure_injection/mutation/fi_mutation_check_bench.py` ignores any argument except `--recover-only`, so `--help` started a full run (ledger F-T-20). Make it reject unknown arguments, with a test and a mutation. **Done 2026-11-02 (`d188528`; MT-7).**
2. **`.claude-code/` docs update** (`Architecture.md`, `Implementation/Project_Flow.md`, `Test.md`, `Prompt.md`): bring them up to r3.3 and the completed series at the next milestone.
3. **Serve-log size.** `reports/benchmark/ia-r31/launch-1/ollama_serve.log` is 85 MB (one log for the whole night; GitHub warns above 50 MB, refuses above 100 MB). Before the next benchmark, plan for Git LFS or per-path logs.
4. **D-21 decision:** whether to build the optional Track 2 component evaluation (prereg §8a) as a separate series.
5. **NotInject next** (licence first; §7.1 item 6). **Done:** licence MIT, prereg r3.4 (`4505211`), code `b00a365`, run of record `ni-r34b` complete 2026-11-03 (339 rows; one block coincided with a system sleep, kept as recorded; ledger F-RUN-3).
6. **Before any further run of record — preflight refuses to start unless the sleep and hibernate timeouts are Never on both AC and DC** (power plan; found 2026-11-03: `ni-r34b` slept on battery after a power cut, sleep being Never on AC only).
7. **Before any further run of record — the runner flags any case whose wall time spans a system sleep or an AC loss** (poll during the case, or detect it from the event log or a clock gap): listed in the session report, never altering the outcome (ledger F-RUN-3, NI-two-057).

**Nightly checklist (runs of record):** plain PowerShell windows, AC power, Ollama tray app quit; no mutation runs and no test suites during a series; **Sleep on battery: Never** (and hibernate Never, AC and DC).

### 7.2 C5 cross-gateway audit (WS1) — not built
- **Targets** (D-2):
  - LiteLLM 1.105.1 (judge guardrail and generic guardrail API);
  - TrustGate at three versions: before `597d00b`, at `597d00b`, and current `develop`, which became always-fail-open in `aff5bcb`;
  - LlamaFirewall.
- **Needed:**
  - a fault-injecting guard stub per gateway's guardrail protocol;
  - an upstream recording stub;
  - per-gateway adapters, each in its **own venv** (never the Talos venv);
  - a per-gateway seam/observation mapping frozen before any run (F6 does not apply to third-party internals);
  - tests and mutation checks; local installs only.
- **Disclosure:** responsible disclosure to the maintainers, **sent by an author**, with dates logged (D-8 sets the window).
- **Then write:** Contribution 5 (l. 127), the audit subsection (l. 565), the Limitations bullet (l. 588), the Ethics timeline (l. 604), and the abstract and conclusion sentences (l. 84, l. 608).
- Re-run the novelty sweep before starting (last run 2026-10-09).

### 7.3 Paper items (independent of the experiments)
- **Markers:**
  - `\pending` lines (C5 and detection content): l. 84, 127, 565, 568, 588, 608.
  - `\todo` lines: l. 117, 147 (citation-search notes, closed by the final sweep); l. 604 (Ethics timeline); l. 612 (data-availability URL); l. 615, 618, 621 (competing interest, funding and AI declaration, drafted, awaiting author confirmation).
- **Bib:** two entries still carry `[VERIFY]`:
  - `azizi2026onewordgate` (read the full paper before citing details);
  - `forseti82` (the author's full name).
- **Front matter:** author bios; a graphical abstract if the journal requires one; abstract trim and new highlights once **D-1** (journal) is set (the abstract is about 345 words).
- **Before submission:**
  - final novelty sweep;
  - strip the bib `note=` fields;
  - a clean `latexmk -pdf` build with 0 `\pending` / 0 `\todo`;
  - check that every number has a VERIFIED ledger row;
  - the disclosure window has elapsed.

### 7.4 Open decisions (authors)
| ID | Decision |
|---|---|
| D-1 | target journal (sets abstract limit, highlights, graphical abstract) |
| D-8 | disclosure window before submission (on the critical path) |
| D-4 | may the audit use Docker (latency labels would then be non-strict) |
| D-5 | release the harness and our results (exclude third-party data) |
| D-9 | benchmark scale (after the sizing run) |
| D-12 | include the spotlighting and Prompt Guard 2 baselines |
| — | approve prereg r3; approve the harness plan; the §5.7 manuscript sentence; build the D-16 launch script and run the pre-freeze gate |

Decided 2026-10-22: D-16 (Ollama/Talos launch configuration), D-17, D-18, D-19; 2026-10-23: D-20 (backstop prediction gate + paired twin analysis; fixture unchanged), D-21 (optional Track 2 component evaluation) (`BENCHMARK_DESIGN.md` §7). D-15 (branches): decided by Pranav 2026-10-21; awaiting Shantanu's agreement.

### 7.5 Optional (does not block the paper)
- Remaining fixes for B1, B2, B4–B7, B10–B13 and the `extraction.py:72` domain-pattern ReDoS (each its own proposal).
- Hardening: P2/P3/P4/P6 (localhost bind and inbound auth before any non-local exposure; `/health` reports fakeredis as "connected").
- A log line when the floor's degraded-mode event fails to emit (`floor.py:183-184`).
- Licences: BIPIA and InjecAgent have no LICENSE/NOTICE in the repo. This blocks a public release, not the private repo.
- H-8 (`PAPER_COMPLETION_PLAN.md`): fix the INT8 wording and the misleading `model_quantized.onnx` file name inside `agentic_firewall/` in one separate approved commit (F-ENV-7).

---

## 8. How to resume with an AI assistant

Paste this as the first message, then attach the six local docs (§3b):

> You are continuing Project Talos (development machine: branch `ShantanuSinghal`; machine of record: branch `PranavVaish`, research remote `TALOS`, `origin` never pushed; sync by merge only, never rebase or squash). Read `AGENTS.md` first and follow it exactly: I run all terminal and git commands; you prepare edits and give me exact commands with purpose, expected output and risk; nothing counts as run without my pasted evidence. Then read `HANDOFF.md`, `Prompt.md`, `PAPER_COMPLETION_PLAN.md`, `BENCHMARK_DESIGN.md` §1.7–1.8 and `docs/BENCHMARK_PREREG.md`. Do not modify anything under `agentic_firewall/`, any result file, the frozen outcome labels or the payload sets. Keep all project documents in sync with every change. The next task is: [name it, e.g. "review prereg r2 §1 and §4 with me before freezing it"].
