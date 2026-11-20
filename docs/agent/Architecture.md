# Architecture.md — Project Talos

> **Placement:** `docs/agent/Architecture.md` (tracked since 2026-11-03; previously the git-ignored local `.claude-code/Architecture.md`). Current project status is in `HANDOFF.md`. Authoritative for system design and for the research contributions **C1–C5**, which follow `talos-manuscript.tex`. The `TALOS_MASTER_SOURCE_OF_TRUTH.md` N1–N8 framing is **superseded** and used only as background. Versioned record of the *current agreed* design; do not silently change it or treat a proposed design as implemented.

---

## 1. Objectives, scope, principles

**Objective.** Provide a reference gateway whose behaviour under *induced guard failure* can be measured across failure channels, and use it to evaluate fail-open vs fail-closed vs a deterministic floor.

**Scope.** Talos is the **instrument**, not a claimed defense. It presents an OpenAI-compatible API on port 4000 between an agent framework (LangGraph/AutoGen) and the upstream model; the agent is unmodified and unaware of it.

**Governing principle: fail-closed.** Any error, timeout, crash, unparseable output, or missing component results in a block, never a silent pass. The deterministic-floor policy (C4) is the proposed third option to this binary.

## 2. High-level architecture

```
Agent framework ──request──▶ Gateway (Track 1 router + deterministic checks)
                                 │  scan ▲ │ verdict, summary
                                 ▼      │ ▼
                           Guard service (Track 2: chunker + local LLM, Stage 0 preprocess)
                                 │
   Track 3 (state manager: YAML/RE2 heuristics, Capability Ledger in Redis, DeBERTa ONNX)
                                 │
                          Upstream model (shared phi4-mini instance)
   Track 4 = standalone red-team harness / fault-injection (tests/failure_injection/)
```

A guard failure is observed by the gateway on the scan/verdict edge (channels F1–F5) or inside the gateway when it handles the verdict object (F6). See `talos-manuscript.tex` Fig. 1.

## 3. Components (the four tracks) and their responsibilities

| Track | Name | Location | Responsibility |
|---|---|---|---|
| 1 | Core Router | port 4000, FastAPI + LiteLLM | Classifies ingress / fast-path / egress; routes; owns the **fail-closed backstop**, the deterministic egress allowlist check, and context minimization. |
| 2 | Semantic Bouncer (guard) | port 8001/8002 microservice | Quarantined scan: Stage 0 preprocess → sliding-window chunking → `phi4-mini:3.8b` via Ollama 0.34.2 → verdict + sanitized summary. Runs a heuristic pre-scan before the model. |
| 3 | State Manager | in-process | YAML heuristics **under RE2 (linear)**, the Capability Ledger (Redis, `SET NX`, session-frozen), and the DeBERTa prompt-injection classifier (FP32 ONNX export, revision 69d3788; CPU, 512-token window; not applied to tool outputs on egress under `always_summarize`). |
| 4 | Red-Team / Fault-Injection Harness | `tests/failure_injection/` | Black-box payloads and the fault matrix (C2). |

**Environment of record:** see `talos-manuscript.tex` Table 2 and Appendix A (versions). RTX 3050 4 GB; guard and upstream share one `phi4-mini` instance → **isolation is logical, not physical** (stated limitation).

## 4. Data / control flow

**G2 (pilot, 2026-10-18):** the ledger validator accepts only a fixed 7-tool vocabulary (`extraction.py:33`); an extraction naming any other tool raises `ExtractionValidationError` and the request is refused (403 `INTERNAL_ERROR`), which made Talos refuse 8/10 InjecAgent pilot cases before any scan (ledger F-K-4).
- **D-13 (2026-10-18):** G2 is reported as a benchmark result and design limitation (closed tool vocabulary), not a B-finding. Run (a) measures it as designed; run (b) avoids it with a per-case ledger fixture. Code check: the router reads an existing ledger before any extraction (`router.py:165-182, 530-552`), and no ledger model restricts tool names, so no change under `agentic_firewall/` is needed.
- **Note:** Track 2's ledger model has no `authorized_domains` field (`track2/models.py:158-171`); Track 2 derives domains from `authorized_targets`. When a session's first request already carries tool output, the ledger is built at egress (`egress_scan_building_missing_ledger`).

**Ingress** (first user message): Track 3 extracts allowed tools/targets/IPs → frozen Capability Ledger → Track 2 direct-jailbreak scan → forward if clean. *In the matrix, deterministic layers stopped every ingress attack before the guard (87/90 by regex, 3 by a block that left no event).*

**Fast path** (internal turns): sub-ms YAML regex → DeBERTa → forward if both pass.

**Egress** (untrusted tool output) — the measured path:
```
Track 1 deterministic backstop (emails/URLs vs ledger)   ← runs FIRST; B8 here (fixed post-lock, 310a5fb)
Stage 0   preprocess/normalize (nh3, NFKC, zero-width strip)   ← B14 patterns here (fixed post-lock, 593f3c5)
Stage 0.5 heuristic regex pre-scan
Stage 1   Redis cache lookup (key = prefix + session_id + sha256(Stage 0 text))
Stage 2   ledger fetch
Stage 2.5 tiered size gate (only when CONTEXT_MINIMIZATION_MODE=tiered)
Stage 3-5 chunking + phi4-mini analysis
Stage 6   ledger cross-reference
Stage 6.5 summary re-injection check
Stage 7   HMAC tag + cache write
→ forward sanitized summary   |   any failure anywhere → HTTP 403, fail-closed
```
**Critical ordering (verified, static):** the B14 Stage 0 patterns run **before** the Stage 1 cache and the Stage 2.5 size gate, synchronously on the guard's event loop, so neither the cache nor the gate bounds them (ledger F-B14-4/5). Post-lock they are linear (RE2 for `:35`; de-ambiguated/bounded `:41`/`:46`).

**Guard-failure policy hook (C4, EVAL-ONLY):** in Track 1's egress `_process_msg`, *after* the backstop and the Track 2 scan (`router.py:703-711`). It fires only when `GUARD_FAILURE_POLICY` is set **and** `is_guard_failure` is true (an exception, a non-`ScanVerdict` object, or a failure-marked verdict). Unset (default) → never entered, behaviour unchanged. Consequence: anything the backstop blocks never reaches the hook.

## 4a. Detection-benchmark harness (`track4_red_team/bench/`; added 2026-11-03)

The benchmark drives the real gateway in process; nothing under `agentic_firewall/` is changed. The rules are in `docs/BENCHMARK_PREREG.md` (frozen, revision r3.5 since 2026-11-15; the runs of record `ia-r31` and `ni-r34b` were made under r3.3 and r3.4), and the results with their sources are in the ledger. **r3.5 (2026-11-15):** the AgentDojo agent run is dropped, and two offline baselines, S1 (DeBERTa alone) and S5 (Llama Prompt Guard 2), are pre-registered; their code will live in `track4_red_team/baselines/`, outside this harness, and is not built. **2026-11-16 (development machine, not a result, D-10): S1 and S5 code built, not run.** `track4_red_team/baselines/` (`common.py`, `s1_deberta.py`, `s5_prompt_guard.py`, `r35_pins.json`) and `tests/baselines/`; tested with synthetic texts and fake engines only, no benchmark string classified by either model; `--of-record` refuses while `r35_pins.json` holds TO CONFIRM values (the r3.5 addendum fills it). The modules import the frozen loaders, `provenance.py`, `metrics.py` and the frozen interval functions unchanged; S5 imports `torch` and `transformers` only when an engine is built, in its own venv. Mutation script `tests/baselines/mutation/baselines_mutation_check.py` (42 entries, list-checked, not run).
- **Run (b), detection** (`gateway_runner.py`): a per-case ledger fixture (`fixture.py`) is inserted through the extractor seam (`inprocess.py`), with the real Track 2 and an upstream recorder (`capture.py`). Outcomes are attributed from the firewall events (`attribution.py`), and survival is judged by L1/L2 (`survival.py`). Benign twins are in `twins.py`, and the frozen tables in `outcomes.py`.
- **Run (a) + S4, as designed** (`injecagent_runner.py` in process, P2): the real LLM extractor and the real upstream model. The extraction observer (`inprocess.ExtractionObserver`) records only the validator's message.
- **S0, no defense** (`injecagent_runner.py`, P4): the agent model is called directly.
- **Run environment:** the D-16 launch script (`launch.py`), the serve-log parser (`ollama_log.py`), the pre-freeze gate (`gate.py`), sessions and resume (`sessions.py`), the night driver (`night.py`), headers (`provenance.py`), and the sizing run (`sizing.py`).
- **Reporting:** `report.py` (final tables), `calibration.py` (the §5 sample and report) and `metrics.py`. NotInject goes through `notinject.py`, `notinject_runner.py` and `notinject_gate.py` (prereg r3.4).

## 5. Interfaces / config

OpenAI-compatible `/chat/completions`; `/ledger/{session_id}`; `/health`. **Gap G1 (2026-10-17):** the endpoint forwards only `model`, `messages`, `api_base`, `api_key`, `metadata` and `num_ctx` upstream (`main.py:383-390`); `tools`, `tool_choice` and sampling fields are dropped, so the gateway was **not transparent to tool-calling agents**. **Fix approved (D-11) and implemented 2026-10-17:** an explicit allowlist `UPSTREAM_PASSTHROUGH_FIELDS` (`tools`, `tool_choice`, `parallel_tool_calls`, `temperature`, `max_tokens`, `top_p`, `stop`, `seed`) is forwarded only when present, so a request without them produces the pre-G1 call exactly (pinned by a test). Key config: `MAX_TOOL_CONTENT_LENGTH=300000`, `TRACK2_SCAN_TIMEOUT_SECONDS=300`, `OLLAMA_REQUEST_TIMEOUT=120`, concurrency semaphore = 2, `CONTEXT_MINIMIZATION_MODE` default `always_summarize` (the ablation baseline — **must not change**). Tests use a dedicated Redis DB (`REDIS_URL` **and** `REDIS_DB`).

## 6. Error handling, logging, failure propagation

Fail-closed throughout; unexpected exceptions at the entry point map to a logged 403 (this contained B9). **Observability-integrity defects are findings, not yet fixed:** duplicate events (B6), lost correlation key on timeout (B7), dropped event on emitter failure (B11). The HMAC tag (`llm_tag`) is written but **never verified** anywhere in code — it is an implementation detail, **not** a contribution, and must not be described as a guarantee.

## 7. Security / deployment posture (current, with open items)

Port 4000 currently accepts any key or none; `/ledger/{id}` is unauthenticated; example secrets are still in place; default bind is `0.0.0.0`. These are **hardening items P6(d)(e)** (roadmap Phase 8), off the paper's critical path but **blockers before any non-local exposure**. Do not expose the gateway beyond localhost until P6(e) lands.

## 8. Research contributions (C1–C5) — authoritative

Template per claim: **what · what the paper establishes · how it differs · how implemented · validating evidence · limitations.** Novelty verdicts come from the ledger's novelty-watch log (full sweep complete 2026-10-09; latest logged sweep 2026-10-17, C5-focused).

### C1 — Taxonomy: verdict manipulation vs failure induction *(supported)*
- **What.** A threat taxonomy separating *verdict manipulation* (guard returns a well-formed but wrong answer) from *failure induction* (guard returns no usable answer; the gateway's handling decides the outcome), with six failure channels F1–F6 and a five-label outcome scheme + `GUARD_MISS`, frozen before measurement.
- **Paper.** `talos-manuscript.tex` §3, Tables 1 & 4.
- **Differs from.** Ptacek & Newsham 1998 (classical fail-open/IDS DoS precedent); Zhou 2026 (one channel — reasoning extension); Zhang 2024 / Suo 2025 (verdict-manipulation DoS). No prior systematization for LLM guard gateways found. **Cite-and-distinguish.**
- **Implemented.** Frozen classifier in `tests/failure_injection/classifier.py`.
- **Evidence.** The taxonomy organizes the 999-trial matrix (C3). **Limitations.** Channels are of our definition; F6 is not content-triggerable.

### C2 — Fault-injection harness *(supported)*
- **What.** A harness driving the gateway's **real** response-parsing code at the guard boundary (set A) and at internal boundaries with foreign/ill-typed objects (set B), plus availability scenarios (set C).
- **Paper.** §5. **Differs.** Exercises real parsing rather than stubbing the client (where B1/B2/B12 live); internal-boundary mode motivated by three defects invisible to well-typed tests (B9).
- **Implemented.** `tests/failure_injection/` (`fault_transport.py`, `classifier.py`, `payloads.py`, `run_matrix.py`, self-tests). **Evidence.** 203 self-tests; 77 mutation rounds. **Limitations.** Replacing the guard measures the gateway's handling, not the guard's own robustness.

### C3 — Measured findings in a reference gateway *(supported)*
- **What.** 999 fault-injection trials; findings B1–B14. Headlines: non-canonical/falsy verdict values forward every egress attack (39 security bypasses); and **two content-triggered quadratic-time regexes (ReDoS)** — **B8** (Track 1 backstop, 61.8 s / 562× in-process and end-to-end) and **B14** (Track 2 Stage 0 preprocessor, end-to-end 5965×, CPU-bound).
- **Paper.** §7, Tables 5–9, §7.2–7.3.
- **Differs from.** Davis 2018 and Staicu & Pradel 2018 (ReDoS literature); CVE-2026-15154 (attacker-supplied *regex* in a guardrail lib). **Novel:** content-triggered ReDoS against **fixed** patterns in the guard path, in **both** tracks, with gateway-level impact. **Cite-and-distinguish.**
- **Evidence.** `matrix_strict.merged.jsonl` (999 trials), `regex_bench_strict.jsonl` (B8/B14 pattern-level), `b8_concurrency`/`b8_end_to_end`, `b14_stage0_stall.jsonl` (commit `b7bfb887`), `control_real_track2.jsonl`. See Test.md.
- **Post-lock fixes (after-evidence kept separate; locked before-numbers unchanged):** B8 `310a5fb` (300k 0.062 s, k≈0.86; F-B8-5); B14 `593f3c5` (end-to-end 5965× → 4.16×; F-B14-13); B8-class twins `3731bcc` (F-B8-14). `extraction.py:72` deferred.
- **Known caveats to carry:** B14's pre-registered binary `event_loop_wide_stall_confirmed` = **False** (2/25 benign were cache hits in a ~10 ms dispatch race; recorded unchanged — the loop-lag measure is the mechanism, 5/5 reps). B14 pattern-level has no full cost table (only verified anchor points). B3 and the slot-contention part of B5 rest on code analysis.

### C4 — Deterministic-floor policy *(IMPLEMENTED + EVALUATED + WRITTEN; corrected 2026-10-17)*
- **Correction 2026-10-17 (code read):** the floor receives Track 1's `content_str` (tool content truncated to 300,000 chars, `router.py:576-595, 706-710`). **Track 2 Stage 0 is not on the floor path**, so B14 does not bear on the floor's cost. A floor admit forwards that raw text under the `"[SANITIZED] "` prefix. A failed degraded-mode event is swallowed without a log line (`floor.py:183-184`). Per-payload breakdown: ledger F-C4-5.
- **What.** On guard failure, fall back to bounded deterministic checks and admit only what they can verify. Four requirements: R1 bounded primitives; R2 independence from the failed component (reads only content + frozen ledger, never a verdict field); R3 unverifiable ⇒ blocked, except **targets-absent ⇒ admit + residual gap**; R4 visible, inert degraded event.
- **Paper.** §6 (design) and the floor evaluation in §7 (Table `tab:floor`: floor 249/297 security bypass, 51/255 benign blocked, `paper/talos-manuscript.tex` l. 556; checked 2026-11-03).
- **Differs from.** DeepInspect's dismissed "fail-partial" mode; the three-layer ODD-triggered fallback (2605.18672); forseti #82. **Clear** — no specified + evaluated, guard-failure-triggered deterministic floor found. The contribution is specifying, implementing, and measuring it here.
- **Implemented.** `agentic_firewall/track1/floor.py` behind `Settings.guard_failure_policy` ∈ {unset (default, unchanged), `fail_open`, `fail_closed`, `floor`}; commit `5c6b7f8`; spec `docs/FLOOR_SPEC.md`. Floor primitives = the twin-fixed bounded extractor (email `{1,64}`, linear URL/shell); Stage 0.5 excluded; floor-path URL host via `urlparse().hostname`; baseline backstop untouched.
- **Evidence (F-C4-4).** Engaged egress trials, T=300, 3 reps, 807 trials/policy: fail_open 100% security-bypass / 0% benign-blocked; fail_closed 0% / 100%; **floor 84% / 20%**. Floor attacks: 48 shell BLOCK→SAFE, 201 residual-gap BYPASS, 48 verified-channel BYPASS; floor benign: 51 shell-lookalike false positives. Labels via re-classification (`.reclassified.jsonl`); default check reproduces the locked matrix on 128/130 egress cells.
- **Limitations.** (i) **Detectable failures only, egress only** (F-C4-2): B1/B2 are coerced to genuine-looking SAFE verdicts, B10 is fast-path, B13 is a genuine SAFE — no guard-failure policy can act on them. (ii) The **backstop pre-empts** unauthorized-channel payloads before the scan, so the floor's marginal security value over fail_open is shell-command blocking + visible degradation. (iii) The **residual gap** (no extractable target, e.g. semantic steering) and **authorized-channel** abuse are irreducible for a channel-based floor. (iv) Measured on hand-authored + 8 synthetic payloads (not BIPIA) against a frozen ledger fixture.

### C5 — Cross-gateway audit *(LITELLM RUN OF RECORD DONE 2026-11-15; COUNTS PENDING D-25 REVIEW)*
- **What.** Apply the harness to other open-source gateways (LiteLLM, Kong, Bifrost, agentgateway, TrustGate, LangWatch, Aperture, LlamaFirewall), classifying each induced failure by channel.
- **Paper.** §7 (audit subsection), **`\pending`**.
- **Differs from.** Pillar Security's documentation-only comparison; Cooldown Landmines (gateway *cooldown* state, not guard failure). **Clear** — no multi-gateway *measurement* of guard-failure handling found; timing risk is real and rising. LiteLLM PR #30971 and TrustGate PR #873 are concrete pre/post targets. (Re-pinned 2026-11-07: PR #30971 is closed unmerged, so it is not tested, and LiteLLM is audited at release 1.108.2 only; ledger F-C5-1, F-C5-8.)
- **Status.** **Harness built and self-tested offline for LiteLLM (M1–M4, commits `fb4f93b`, `0cc4a1c`, `4a7385a`, `cea6893`, `31cb425`); installed on the development machine 2026-11-11; LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a); LiteLLM freeze record frozen 2026-11-13 (mutation run on the machine of record 103/103, ledger F-C5-62); LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63); counts reviewed under D-25 by P. Vaish 2026-11-19 (ledger F-C5-65); freeze-record amendments made 2026-11-15; LiteLLM disclosure sent 2026-11-16 (D-8, ledger F-C5-64); next: the LlamaFirewall and TrustGate adapters.** Local installs only; responsible disclosure before publication. **2026-10-17:** novelty sweep (still clear) and install/seam survey done — see `C5_SWEEP_AND_INSTALL_SURVEY.md`. Targets: LiteLLM 1.105.1 (judge guardrail + generic guardrail API), TrustGate (before `597d00b` / at `597d00b` / current `develop` ≥ `aff5bcb`), LlamaFirewall (library-level). (These targets were re-pinned on 2026-11-07: LiteLLM 1.108.2, TrustGate `f4421c7` / `597d00b` / `cca3580`, PR #30971 not tested; ledger F-C5-1, F-C5-8, F-C5-10, F-C5-34 to F-C5-49.) F6 does not apply to third-party internals. The frozen classifier stays unchanged; a per-gateway observation mapping (what counts as "blocked", "event logged", "forwarded") must be frozen before any run. **2026-11-07 (S. Singhal):** facts re-checked at pinned commits and the novelty sweep re-run, C5 still Clear (ledger F-C5-1 to F-C5-27). Targets: LiteLLM release 1.108.2 (`v1.108.2`; Generic Guardrail API and `llm_as_a_judge`); TrustGate `f4421c7` / `597d00b` / `cca3580` with the `azure_content_safety`, `openai_moderation` and `trustguard` plugins (`bedrock_guardrail` and `google_model_armor` only through SDK or auth-library environment overrides, flagged as outside TrustGate's settings); LlamaFirewall 1.0.3 through a registered AlignmentCheck subclass (the stock scanner is fixed to Together AI, a stated deviation). Design of the stub layer, fault cases per seam, observation mapping (O-1 refusal forms and O-2 path mapping decided 2026-11-07) and a SHA-256 freeze record: `docs/C5_STUB_DESIGN.md` (draft). Not yet built at that date. **2026-11-11 (S. Singhal):** the LiteLLM harness is built in `track4_red_team/c5/` with self-tests in `tests/c5/` (M1 `fb4f93b`: guard stub and fault-mode tables for the Generic Guardrail API and `llm_as_a_judge` seams; M2 `0cc4a1c`: upstream stub with event sink and the observation mapping `observe.py` into the frozen classifier, unchanged; M3 `4a7385a`: LiteLLM adapter, 16 generated proxy configs, dry-run runner and header; M4 `cea6893` and `31cb425`: freeze-record template and checker `docs/C5_FREEZE_RECORD.md` (since 2026-11-13 the LiteLLM record `docs/C5_FREEZE_RECORD_LITELLM.md`, one record per gateway) and `freeze.py`, the `--of-record` gate, `--resume`, and a mutation script: 103 entries as of 2026-11-13; the last full run, 69/69 at `31cb425`, predates the entries added since; all 103 were run on the machine of record on 2026-11-13, 103/103 caught, ledger F-C5-62). Self-test and mutation figures are development-machine figures, not results (D-10): see `HANDOFF.md` §4a; decisions O-1 to O-8 and the runner rules are in `docs/C5_STUB_DESIGN.md` §5. `.venv-c5-litellm` installed on the development machine 2026-11-11 (no run yet; install record in `HANDOFF.md` §4a), no proxy started, no freeze; LlamaFirewall and TrustGate adapters not built. The follow-up and before-freeze reads in `docs/C5_STUB_DESIGN.md` §10 were done later on 2026-11-11 (ledger F-C5-52 to F-C5-59); the O-3 TrustGate event channel was then decided (S. Singhal, 2026-11-11: the `otlp` exporter, the event being the audited plugin's `policy_chain` entry), and one item stays open for the author: the O-5 slow-mode selection for TrustGate Bedrock at the two older points. The LiteLLM dry run done 2026-11-12 (`dry-20261112-150349`: every code-read prediction it could test was observed, ledger F-C5-61; development machine, not a result, D-10; `HANDOFF.md` §4a). **2026-11-13:** pre-freeze items (a)-(d) done ((d) the full mutation run, on the machine of record: 103/103 caught, ledger F-C5-62), and **the LiteLLM freeze record `docs/C5_FREEZE_RECORD_LITELLM.md` is frozen** (2026-11-13, approved S. Singhal; hashes printed on the machine of record by P. Vaish at `4e58d68`; the gateway venv built there offline, the hand start and a sample rehearsal passed, not results; `HANDOFF.md` §4a; `tests/c5` 1322 self-tests). **2026-11-15:** LiteLLM run of record rec-litellm-20261114-0249 done and archived 2026-11-15 (reports/c5/litellm-rec-litellm-20261114-0249/, ledger F-C5-63); counts reviewed under D-25 by P. Vaish 2026-11-19 (ledger F-C5-65); freeze-record amendments made 2026-11-15; LiteLLM disclosure sent 2026-11-16 (D-8, ledger F-C5-64); next: the LlamaFirewall and TrustGate adapters. D-4 and O-6 gate the TrustGate freeze.

## 9. Known limitations & open architectural decisions

Logical-not-physical isolation; ledger not strictly immutable (rebuilt from the trusted first user message on expiry/restart); ledger checks targets in tool *outputs* (detection, not information-flow control — **no CaMeL-style guarantee**); single-session concurrency only; the size-gated bypass forwards raw (sanitized) text from allowlisted sources and is inert until P4 `source_domain` provenance exists; residual floor gap = injections with no extractable target (measured: 201/297 engaged attacks under the floor, F-C4-4); the floor cannot act on undetectable guard failures (B1/B2) or off-egress paths (B10). Open decisions: P2 "Rule #4 contradiction" and backstop design; P4 provenance mechanism (option (a), tool-side HMAC-signed stamp, is the defensible one).

## 10. Change management

Any change to methodology, execution order, architecture, tests, metrics, or claims follows the procedure in the documentation prompt §5: identify → research basis → compare designs → impact → **request approval** → provide a ready-to-run Claude Code update prompt → update all affected docs → verify. Record previous vs proposed design here when the architecture changes; never treat a proposal as implemented.
