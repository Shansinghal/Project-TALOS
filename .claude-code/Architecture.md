# Architecture.md — Project Talos

> **Placement:** `.claude-code/Architecture.md`. Authoritative for system design and for the research contributions **C1–C5**, which follow `talos-manuscript.tex`. The `TALOS_MASTER_SOURCE_OF_TRUTH.md` N1–N8 framing is **superseded** and used only as background. Versioned record of the *current agreed* design; do not silently change it or treat a proposed design as implemented.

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
| 3 | State Manager | in-process | YAML heuristics **under RE2 (linear)**, the Capability Ledger (Redis, `SET NX`, session-frozen), and the INT8 DeBERTa prompt-injection classifier (ONNX, CPU, 512-token window). |
| 4 | Red-Team / Fault-Injection Harness | `tests/failure_injection/` | Black-box payloads and the fault matrix (C2). |

**Environment of record:** see `talos-manuscript.tex` Table 2 and Appendix A (versions). RTX 3050 4 GB; guard and upstream share one `phi4-mini` instance → **isolation is logical, not physical** (stated limitation).

## 4. Data / control flow

**Ingress** (first user message): Track 3 extracts allowed tools/targets/IPs → frozen Capability Ledger → Track 2 direct-jailbreak scan → forward if clean. *In the matrix, deterministic layers stopped every ingress attack before the guard (87/90 by regex, 3 by a block that left no event).*

**Fast path** (internal turns): sub-ms YAML regex → DeBERTa → forward if both pass.

**Egress** (untrusted tool output) — the measured path:
```
Track 1 deterministic backstop (emails/URLs vs ledger)   ← runs FIRST; contains B8
Stage 0   preprocess/normalize (nh3, NFKC, zero-width strip)   ← contains B14 patterns
Stage 0.5 heuristic regex pre-scan
Stage 1   Redis cache lookup (key = hash of Stage 0 output)
Stage 2   ledger fetch
Stage 2.5 tiered size gate (only when CONTEXT_MINIMIZATION_MODE=tiered)
Stage 3-5 chunking + phi4-mini analysis
Stage 6   ledger cross-reference
Stage 6.5 summary re-injection check
Stage 7   HMAC tag + cache write
→ forward sanitized summary   |   any failure anywhere → HTTP 403, fail-closed
```
**Critical ordering (verified, static):** the B14 Stage 0 patterns run **before** the Stage 1 cache and the Stage 2.5 size gate, synchronously on the guard's event loop, so neither the cache nor the gate bounds them (ledger F-B14-4/5).

## 5. Interfaces / config

OpenAI-compatible `/chat/completions`; `/ledger/{session_id}`; `/health`. Key config: `MAX_TOOL_CONTENT_LENGTH=300000`, `TRACK2_SCAN_TIMEOUT_SECONDS=300`, `OLLAMA_REQUEST_TIMEOUT=120`, concurrency semaphore = 2, `CONTEXT_MINIMIZATION_MODE` default `always_summarize` (the ablation baseline — **must not change**). Tests use a dedicated Redis DB (`REDIS_URL` **and** `REDIS_DB`).

## 6. Error handling, logging, failure propagation

Fail-closed throughout; unexpected exceptions at the entry point map to a logged 403 (this contained B9). **Observability-integrity defects are findings, not yet fixed:** duplicate events (B6), lost correlation key on timeout (B7), dropped event on emitter failure (B11). The HMAC tag (`llm_tag`) is written but **never verified** anywhere in code — it is an implementation detail, **not** a contribution, and must not be described as a guarantee.

## 7. Security / deployment posture (current, with open items)

Port 4000 currently accepts any key or none; `/ledger/{id}` is unauthenticated; example secrets are still in place; default bind is `0.0.0.0`. These are **hardening items P6(d)(e)** (roadmap Phase 8), off the paper's critical path but **blockers before any non-local exposure**. Do not expose the gateway beyond localhost until P6(e) lands.

## 8. Research contributions (C1–C5) — authoritative

Template per claim: **what · what the paper establishes · how it differs · how implemented · validating evidence · limitations.** Novelty verdicts come from the ledger's novelty-watch log (sweep complete 2026-10-09).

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
- **Known caveats to carry:** B14's pre-registered binary `event_loop_wide_stall_confirmed` = **False** (2/25 benign were cache hits in a ~10 ms dispatch race; recorded unchanged — the loop-lag measure is the mechanism, 5/5 reps). B14 pattern-level has no full cost table (only verified anchor points). B3 and the slot-contention part of B5 rest on code analysis.

### C4 — Deterministic-floor policy *(DESIGN ONLY — NOT YET IMPLEMENTED OR EVALUATED)*
- **What.** On guard failure, fall back to bounded deterministic checks and admit only what they can verify. Four requirements R1–R4 (bounded primitives; independence from the failed component; unverifiable⇒blocked; visible degradation).
- **Paper.** §6 (design). The three-way evaluation is **`\pending`**.
- **Differs from.** DeepInspect's dismissed "fail-partial" mode; the three-layer ODD-triggered fallback (2605.18672); forseti #82. **Clear** — no specified + evaluated, guard-failure-triggered deterministic floor found. Degrading to deterministic logic is a known pattern in other domains; the contribution is specifying, implementing, and measuring it here.
- **Status.** **Not built.** R1 is directly qualified by B8 and B14 (an unbounded primitive in the floor reintroduces the DoS). Prerequisite: baseline lock, then fix B8/B14 as bounded primitives (roadmap Phase 4→5).
- **Evidence.** None yet — must not be reported as a result until measured.

### C5 — Cross-gateway audit *(NOT BUILT)*
- **What.** Apply the harness to other open-source gateways (LiteLLM, Kong, Bifrost, agentgateway, TrustGate, LangWatch, Aperture, LlamaFirewall), classifying each induced failure by channel.
- **Paper.** §7 (audit subsection), **`\pending`**.
- **Differs from.** Pillar Security's documentation-only comparison; Cooldown Landmines (gateway *cooldown* state, not guard failure). **Clear** — no multi-gateway *measurement* of guard-failure handling found; timing risk is real and rising. LiteLLM PR #30971 and TrustGate PR #873 are concrete pre/post targets.
- **Status.** **Not built.** Local installs only; responsible disclosure before publication.

## 9. Known limitations & open architectural decisions

Logical-not-physical isolation; ledger not strictly immutable (rebuilt from the trusted first user message on expiry/restart); ledger checks targets in tool *outputs* (detection, not information-flow control — **no CaMeL-style guarantee**); single-session concurrency only; the size-gated bypass forwards raw (sanitized) text from allowlisted sources and is inert until P4 `source_domain` provenance exists; residual floor gap = injections with no extractable target. Open decisions: P2 "Rule #4 contradiction" and backstop design; P4 provenance mechanism (option (a), tool-side HMAC-signed stamp, is the defensible one).

## 10. Change management

Any change to methodology, execution order, architecture, tests, metrics, or claims follows the procedure in the documentation prompt §5: identify → research basis → compare designs → impact → **request approval** → provide a ready-to-run Claude Code update prompt → update all affected docs → verify. Record previous vs proposed design here when the architecture changes; never treat a proposal as implemented.
