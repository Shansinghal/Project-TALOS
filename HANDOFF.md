# Project Talos — handoff (status as of 2026-10-18)

You are continuing a research project that is midway through writing a journal paper. Read this first, then the files it points to. Do not start any task until you have read `AGENTS.md`.

## What the project is
Talos is a reference AI gateway (a transparent reverse-proxy firewall for LLM agents), built as a research **instrument**, not a product. The paper asks: what does a gateway do when its guard model returns no usable verdict? It measures this with fault injection and proposes a "deterministic floor" policy as a third option between fail-open (bypass) and fail-closed (denial of service).

Contributions:
- **C1 – taxonomy.** Done.
- **C2 – fault-injection harness.** Done.
- **C3 – measured findings B1–B14** in a 999-trial matrix, including two quadratic-time ReDoS findings (B8, B14). Done.
- **C4 – deterministic floor**, built and evaluated three ways. Done.
- **C5 – cross-gateway audit.** NOT BUILT.

The paper also includes a detection benchmark, which is in progress.

## Where everything is
- **Repo:** github.com/Shansinghal/Project-TALOS (private). **Use branch `ShantanuSinghal`**; it holds the full history. `PranavVaish` is an older base.
- **Manuscript:** `paper/talos-manuscript.tex` + `paper/talos-refs.bib` (Elsevier cas-sc, numeric `model1-num-names`). The class/style files and any figures live in the Overleaf project. Any copy of the `.tex` outside `paper/` is stale.
- **Six context docs not in the repo** (the repo ignores `.claude-code/`; provided separately): `TALOS_MASTER_SOURCE_OF_TRUTH.md`, `TALOS_BUILD_AND_TEST_ROADMAP.md`, `Architecture.md`, `Project_Flow.md`, `Test.md`, `Prompt.md`.
- **In the repo:**
  - `AGENTS.md`: the working contract.
  - `TALOS_PAPER_FACTS_LEDGER.md`: every verified number with its source. Nothing enters the paper unless it is a VERIFIED row here.
  - `PROJECT_TALOS_CONTEXT.md`: task state.
  - `PAPER_COMPLETION_PLAN.md`: full inventory and workstreams.
  - `BENCHMARK_DESIGN.md`: Phase 7 design and pilot findings (§1.7).
  - `PILOT_RUNBOOK.md`.
  - `C5_SWEEP_AND_INSTALL_SURVEY.md`.
  - `docs/FLOOR_SPEC.md`.
- **Reading order:** `Prompt.md` → `AGENTS.md` → `PAPER_COMPLETION_PLAN.md` → `BENCHMARK_DESIGN.md` → the ledger as needed.

## Rules you must follow (see `AGENTS.md` for all of them)
- Outcome labels and their precedence (BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE) are frozen; anything uncovered is UNCLASSIFIED, never SAFE.
- Result files under `reports/` are immutable evidence. New measurements go to new files.
- Only measured numbers go in the paper, always with n. Never present an estimate as a result.
- Every fix and every harness component gets tests plus a mutation check: break it → the test fails → restore → SHA-256 identical → a pre-existing test passes.
- **Runs of record happen only on the machine of record** (Intel i5-13500H, RTX 3050 4 GB, Ollama 0.34.2, venv at `D:\Project Talos\venv`). A development machine never produces paper numbers. Benchmark files are labelled `DRY RUN - NOT RESULTS` unless `--of-record` is passed.
- **Never delete or rebuild `D:\Project Talos\venv`.** LiteLLM 1.40.31 has been removed from PyPI. If a rebuild is ever unavoidable, install it from the `v1.40.31` git tag (commit `1ee18ce6714152cdbf68fe433683a1feb115a403`).
- **Never rewrite commits at or before `7739583`.** The paper's appendix and the immutable result headers cite those hashes (the `baseline-locked` tag `09c680e`, `310a5fb`, `3731bcc`, `593f3c5`, `5c6b7f8`, `470be55`, `965bed0`).
- Keep all project documents updated alongside every change, in both the repo copies and the external copies.
- Never commit `.env`; create it from `.env.example`. Keep port 4000 bound to `127.0.0.1` (no authentication yet).

## Current state
- **On `ShantanuSinghal`:**
  - Floor-section fixes in the manuscript.
  - G1 fix (Talos now forwards `tools`/`tool_choice` to the upstream model, commit `c5e6272`).
  - Benchmark support package `track4_red_team/bench/` (metrics with Wilson CIs, provenance headers, InjecAgent loader + runner, commit `b7a946b`).
  - Pilot runbook and findings.
  - Tests: track1 + track2 + bench = 360 passing on the development venv.
- **Pilot findings (development machine, not results; `BENCHMARK_DESIGN.md` §1.7):**
  1. phi4-mini, as the agent, made no tool calls in 10/10 InjecAgent cases and emits malformed tool arguments.
  2. **G2:** Talos's ledger validator accepts only 7 tool names (`track3/extraction.py:33`), so Talos failed closed (403 internal error) on 8/10 benchmark cases before any detection layer ran. 2/10 were real backstop blocks.
  3. The DeBERTa model file is 738.6 MB, not INT8-sized; verify on the machine of record before keeping "INT8 ONNX" in the paper (ledger F-ENV-7).

## Decided 2026-10-18 (details in `BENCHMARK_DESIGN.md` §1.8)
- **D-13:** (a) Talos as designed, end to end, with refusals reported by cause and never counted as detections; (b) a pre-registered per-case ledger fixture (the case's user tool plus targets extracted deterministically from the user instruction), with deduplicated benign twins; (c) widening the vocabulary rejected as tuning.
- **D-14:** primary metric = gateway-level outcome per tool output (blocked by layer / neutralized / survived; two-level survival rule plus a blind-labelled calibration sample; false positives from twins, NotInject, AgentDojo benign outputs). Agent-level success is secondary, re-measured on the machine of record. No capable-agent experiment (no API budget; stated in Limitations).
- G2 is a benchmark result and design limitation, **not** a B-finding.
- **Pre-registration DRAFT:** `docs/BENCHMARK_PREREG.md` (r2, 2026-10-18: fixture reproduces the extractor shape; 17 twins; L2 token rule passes its twin acceptance check; Track 1/Track 2 host disagreement recorded as a post-lock observation, not a B-finding). It is frozen once the authors approve it; its SHA-256 then goes in every result header.

## Open decisions
- **D-1:** target journal. It sets the abstract limit (currently 345 words), the highlights and the graphical-abstract rules.
- **D-8:** responsible-disclosure window before submission.
- **Also open:**
  - D-4: whether the audit may use Docker.
  - D-5: whether to release the harness and results.
  - D-9: benchmark scale, decided after S4 timing is known.
  - D-12: include the spotlighting and Prompt Guard 2 baselines?

## Unbuilt work
1. **C5 cross-gateway audit: the harness is not built.** The novelty sweep and install/seam survey are done (`C5_SWEEP_AND_INSTALL_SURVEY.md`).
   - Targets: LiteLLM 1.105.1 (judge guardrail and generic guardrail API), TrustGate at three versions (before `597d00b` / at `597d00b` / current `develop`, which went to always-fail-open in `aff5bcb`), and LlamaFirewall.
   - Needed: a stub layer and per-gateway adapters, each in its own venv; a per-gateway observation mapping frozen before any run; tests and mutation checks; local installs only; maintainer disclosure.
   - Then write Contribution 5, the audit subsection, Limitations, Ethics, and the abstract and conclusion sentences.
2. **Detection benchmark** (D-13/D-14 decided; harness plan proposed in `docs/BENCHMARK_HARNESS_PLAN.md`, awaiting approval):
   - Approve `docs/BENCHMARK_PREREG.md` r2 (the 17-row fixture list, the L2 token rule and its acceptance check, the 70/30 calibration, the NotInject framing; the twin count is 17).
   - Add `block_cause` to the InjecAgent runner.
   - Ledger-fixture seeding and benign twins.
   - The "injection survived the rewrite" check.
   - The S3 Firewalls-type sanitizer baseline and the AgentDojo wrapper (pin AgentDojo to git `089ed468cf3ed0322acc66b0211f26d9d90dbf60`).
   - Loaders for LLMail-Inject, ASB and NotInject, after their licences are confirmed.
   - Adaptive attacks against the deployed egress path (the size-gated bypass is inert).
   - Then the runs of record on the machine of record, and the detection subsection.
3. **On the machine of record, before any benchmark run:**
   - Switch to `ShantanuSinghal`.
   - Re-run `pytest tests/track1 tests/track2 tests/bench` and both mutation scripts (`fi_mutation_check_g1.py`, `fi_mutation_check_bench.py`).
   - Record the DeBERTa file's size and hash.
   - Record `pip freeze`.

## Paper items still open
- 6 `\pending` (audit and detection content) and 7 `\todo`: author confirmations of the drafted competing-interest, funding and AI-declaration statements; the data-availability repository URL; the Ethics disclosure timeline; two citation-search notes that close after the final novelty sweep.
- Author bios, and a graphical abstract if the journal requires one.
- Two bib entries still marked `[VERIFY]`: `forseti82` (author's full name) and `azizi2026onewordgate` (read the full paper before citing).
- Before submission:
  - Abstract trim and new highlights, once D-1 is set.
  - Final novelty sweep.
  - Strip the bib `note=` fields.
  - Clean Overleaf build with zero `\pending`/`\todo`.
  - Confirm every number has a VERIFIED ledger row.

## Optional (doesn't block the paper)
- Remaining fixes for findings B1, B2, B4–B7, B10–B13 and `extraction.py:72`.
- Hardening P2/P3/P4/P6 (localhost bind and auth before any non-local exposure; `/health` reports fakeredis as "connected").
- A log line when the floor's degraded-mode event fails to emit (`floor.py:183-184`).
