# Project Talos — Master Source of Truth

> **Historical — current status is in [`HANDOFF.md`](../HANDOFF.md).** Kept as background and rationale as of 2026-10-17; its status lines are not maintained, and it is never cited for counts (use the ledger). In the repo since 2026-11-03 (copied unchanged from the local copy dated 2026-10-18).

**Status date:** 2026-10-17 (supersedes 2026-10-15)
**Scope:** the whole project: what it is, what has been built, what was measured, what is novel and what is not, every phase completed and planned, the research papers behind each decision, and the final goal.

> **How to use this file.** This is the strategic and research record. Operational task state lives in `PROJECT_TALOS_CONTEXT.md` (repo, §8/§8a/§8b/§8c). Verified facts with their sources live in `TALOS_PAPER_FACTS_LEDGER.md`. Phase ordering lives in `TALOS_BUILD_AND_TEST_ROADMAP.md`. **The manuscript `talos-manuscript.tex` is authoritative for what we may *claim* (contributions C1–C5 and all reported numbers).** When sources disagree: manuscript governs claims; ledger governs facts; context file governs task state; this file governs *why* and *what we may claim*.

> **Epistemic markers.** **[MEASURED]** = ran it, have numbers. **[READ]** = established by reading code, not executed. **[STALE]** = measured before changes that invalidate it. **[VERIFY]** = intended claim, not yet confirmed. **[NOT FOUND]** = a literature search did not find prior work (not proof none exists).

> **What changed since 2026-10-15 (2026-10-17).**
> - 5.3 floor evaluation is **committed** (`0d7c42b` harness, `648a553` results). Per-payload breakdown F-C4-5: 11 payloads reach the policy (6 attack incl. hand-authored CF-001/MP-001, 5 benign); BN-001/BN-002 and the two unauthorized-channel SYN payloads are backstop-decided; **no benign trial exercised the latency channel**; 153 of the floor's 204 benign admits had no target to verify. The floor reads Track 1's truncated `content_str` — Track 2 Stage 0 is not on its path.
> - Manuscript (working copy `TALOS NEW/paper/`): floor-section fixes, `sec:fixes` (post-lock B8/B14), honest appendix wording on dependency versions, admin drafts. Bib: 8 `[VERIFY]` entries resolved (CASCADE description corrected; DeepInspect author is Parminder Singh; forseti #82 is design intent).
> - **Status changes in the field:** LiteLLM PR #30971 closed unmerged (2026-10-01); TrustGate then moved away from PR #873 [corrected 2026-11-03: `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs]. The earlier "industry converging on fail-closed" line is withdrawn (corrected in Part III).
> - New related work: arXiv 2610.12292 (typed decision models as guardrails; verdict manipulation) — cite-and-distinguish for C1. C5 remains clear.
> - C5 audit harness not built yet; V1 (HiddenLayer) **done**; V12 (bib) mostly done.
>
> **What changed since 2026-10-09 (newest first; read this if you knew the 2026-10-09 version).**
> - **Baseline LOCKED** 2026-10-09 at commit `09c680e` (tag `baseline-locked`), then the Phase-4 fixes landed as deliberate, mutation-checked, post-lock commits with "after" evidence kept separate from the locked "before" set: **B8 fixed** (`310a5fb`, local part `{1,64}`), **B8-class twins fixed** (`3731bcc`; `extraction.py:72` domain-shape ReDoS deferred), **B14 fixed** (`593f3c5`, Stage-0 `:35` → RE2, `:41`/`:46` de-ambiguated). Each: break→test-fails→restore→SHA-256 identical→pre-existing test clean.
> - **C4 deterministic floor BUILT and EVALUATED.** 5.1 spec (R1–R4) → 5.2 build behind `guard_failure_policy ∈ {None(default), fail_open, fail_closed, floor}` (default/unset = egress path unchanged by construction) → 5.3 three-way eval **EXECUTED and VERIFIED** (F-C4-4). **Decision-level result (T=300, engaged egress, n=807/policy; 297 attack + 255 benign engaged):** fail_open 100%/0%, fail_closed 0%/100%, **floor 84% security-bypass / 20% benign-FP**. Floor decomposition: 48 shell BLOCK→SAFE (the only security win over fail-open here), 201 no-target ADMIT→BYPASS (residual gap), 48 authorized-channel ADMIT→BYPASS; 51 shell-lookalike benign FP. The always-on backstop pre-empts unauthorized URL/e-mail channels under all policies, so the floor's **marginal** security benefit over fail-open reduces to shell-blocking + visible degradation; its **availability** benefit over fail-closed is full. Labels finalized by re-classification (`*.reclassified.jsonl`, decisions unchanged); `default_check` reproduces the locked matrix 128/130 egress cells (2 = documented T=300 timer artifact). Gates: 20 / MFE-1…8 / 209.
> - **The old ⚠ "fix B8/B14 before the floor" gate is DISCHARGED** — both are bounded; the floor's own primitives (twin-fixed extractor + linear URL/shell) satisfy R1.
> - **Dependency hygiene:** `python-jose` removed (unused; CVE-2024-33663/33664); `ijson` kept (litellm transitive — a mistaken removal was reverted). Version pins unchanged pre-submission (F-ENV-3).
> - **Manuscript:** `sec:floor` filled (implemented + evaluated), floor-evaluation subsection written with the honest bounded framing (above), abstract/Contribution-4/conclusion floor `\pending` resolved. Remaining `\pending`: cross-gateway audit + detection benchmark (unbuilt).
>
> **What changed since 2026-10-02 (prior delta, retained).**
> - The **failure-injection harness is built**, the **full 999-trial matrix is run** (`matrix_strict.merged.jsonl`), and the **real-guard control** (36 trials) is done. B1–B9 moved from mostly [READ] to [MEASURED].
> - **B8 is measured** in-process (61.8 s / 562×, k≈2.0) **and end-to-end** (within 0.5%).
> - **New findings B10–B14.** Headline additions: **B12** (falsy decision value forwarded via a truthiness test), **B13** (missing/non-string summary → silent degradation), and **B14** (a *second* quadratic-time ReDoS, in the Track 2 Stage 0 preprocessor), now **measured pattern-level and end-to-end** (5965×, CPU-bound) and **co-headlined with B8**.
> - **Contributions are now C1–C5** (manuscript). The old **N1–N8** novelty claims are retained below as supporting detail, mapped under C1–C5.
> - **Novelty sweep completed 2026-10-09** (verdicts in Part III); new citations added to the bib (Ptacek & Newsham 1998; Davis 2018; Staicu & Pradel 2018; CVE-2026-15154; Cooldown Landmines; LiteLLM PR #30971; TrustGate PR #873; Pillar; DeepInspect; three-layer assume-guarantee).
> - **Frozen precedence now includes `GUARD_MISS`** (control-only): `BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE`.

---

# PART I — WHAT PROJECT TALOS IS

## 1. One-paragraph description

Project Talos is a **transparent reverse-proxy firewall for autonomous LLM agents**, built as a **research instrument, not a product**. It presents an OpenAI-compatible API on port 4000 between an agent framework (LangGraph, AutoGen) and the upstream model; the agent is unmodified and unaware of it. Each request is classified as Ingress (first user message), Fast Path (internal reasoning/tool dispatch) or Egress (untrusted tool output). Egress content is quarantined and inspected by a local model before the agent can read it. The governing rule is **fail-closed**: any error, timeout, crash, unparseable output, or missing component results in a block, never a silent pass. The research question is what a gateway does when the guard returns *no usable verdict*, and whether a **deterministic floor** can escape the fail-open/fail-closed dilemma.

## 2. The four tracks

| Track | Name | Location | Responsibility |
|---|---|---|---|
| **Track 1** | Core Router | Port 4000, FastAPI + LiteLLM | API gateway. Classifies traffic, routes it, owns the fail-closed backstop, the deterministic egress allowlist check, and the Context Minimization Engine. |
| **Track 2** | Semantic Bouncer | Port 8001/8002, separate microservice | Quarantined scan engine. Stage 0 preprocess → sliding-window chunking over untrusted payloads → local `phi4-mini:3.8b` via Ollama → verdict + sanitized summary. |
| **Track 3** | State Manager | In-process module | YAML regex heuristics **under RE2 (linear)**, the Capability Ledger (Redis), and the ONNX DeBERTa prompt-injection classifier. |
| **Track 4** | Red Team / Fault-Injection Harness | Standalone (`tests/failure_injection/`) | Black-box adversarial suite, payload library, and the fault matrix. |

## 3. Request lifecycle

```
Ingress  (role: "user", first message)
  → Track 3 extracts allowed tools/targets/IPs → frozen Capability Ledger in Redis (SET NX)
  → Track 2 scans for direct jailbreak
  → forward upstream if clean
      [matrix: every ingress attack was stopped by a deterministic layer BEFORE the guard]

Fast Path (internal thought / tool dispatch)
  → sub-millisecond YAML regex  → INT8 DeBERTa classifier via ONNX  → forward if both pass

Egress  (role: "tool", untrusted external data)
  → Track 1 deterministic backstop (emails/URLs vs ledger)   ← runs FIRST; contains B8
  → Stage 0  preprocess & normalize (nh3 HTML sanitize, NFKC, zero-width strip)  ← contains B14
  → Stage 0.5 heuristic regex pre-scan
  → Stage 1  Redis cache lookup (key = prefix + session_id + sha256(Stage 0 text))
  → Stage 2  ledger fetch
  → Stage 2.5 tiered gate (only when CONTEXT_MINIMIZATION_MODE=tiered)
  → Stage 3-5 chunking + phi4-mini analysis
  → Stage 6  ledger cross-reference
  → Stage 6.5 summary re-injection check
  → Stage 7  HMAC tag + cache write
  → forward sanitized summary upstream

Any failure anywhere → HTTP 403, fail-closed
```
**Verified ordering (static):** the B14 Stage 0 patterns run **before** the Stage 1 cache and the Stage 2.5 size gate, synchronously on the guard's event loop — so neither the cache nor the gate bounds them.

## 4. Environment (exact, for reproducibility)

| Item | Value |
|---|---|
| Hardware | RTX 3050, 4 GB VRAM; Intel Core i5-13500H (4P+8E, 16 threads, 2.6 GHz base, up to 4.70 GHz) |
| Local guard model | `phi4-mini:3.8b` via Ollama |
| Ollama version | **0.34.2** |
| Classifier | `protectai/deberta-v3-base-prompt-injection-v2`, INT8 ONNX, CPU, `intra_op_num_threads=2`, `inter_op=1` |
| Classifier window | 512 tokens |
| Redis | All tracks use DB=1 at runtime (single `REDIS_URL`); isolation by key prefix. Tests use a dedicated DB via `REDIS_URL` **and** `REDIS_DB`. Matrix runs use in-process **fakeredis**. |
| Per-chunk / total scan timeout | 120 s / 300 s |
| Max tool content | 300,000 characters |
| Concurrency | Bounded semaphore = 2 |
| Upstream model in evaluation | `ollama/phi4-mini:3.8b` — shared with the scanner; isolation **logical, not physical** |
| OS / Python | Windows build 10.0.26300; Python 3.11.9 (`re` engine; `time.monotonic()` 15.6 ms resolution pre-3.13) |
| Main pytest suite (Phase 4) | 333 collected / 332 passing / 1 known failure (BN-005) |
| Failure-injection harness (2026-10-09) | **203 self-tests passing; 77 mutation rounds (63 scripted, 14 manual)** |
| ⚠ LiteLLM availability | **LiteLLM 1.40.31 was removed from PyPI** (404 as of 2026-10-17; not among the versions in malware advisory MAL-2026-2144, which names only 1.82.7/1.82.8). Keep the machine-of-record venv; reinstall only from git tag `v1.40.31` (`1ee18ce…`). Ledger F-ENV-6 |
| Key dependencies | fakeredis 2.23.5, redis-py 5.0.8, FastAPI 0.111.1, Starlette 0.37.2, httpx 0.27.2, Pydantic 2.7.4, onnxruntime 1.30.0, tokenizers 0.23.1, Uvicorn 0.30.6, LiteLLM 1.40.31, nh3 0.3.6, google-re2 1.1.20251105, NumPy 1.26.4, pytest 8.4.2, pytest-asyncio 0.23.8 |

> **Threat-model caveat for the paper:** VRAM forces the agent and the scanner to share one physical `phi4-mini`; isolation is logical, not physical.

---

# PART II — THE RESEARCH POSITION

## 5. How the framing changed, and why

**Original framing (abandoned):** "a novel agentic firewall." A prior-art review showed every component has precedent:

| Talos component | Prior work |
|---|---|
| Transparent OpenAI-compatible proxy | Progent (proxy mode); open-source LLM-firewall proxies |
| Frozen capability policy from the user prompt | Progent (2504.11703), DRIFT, CaMeL, FIDES |
| Quarantined LLM rewriting tool output | "Firewalls" sanitizer (2510.05244), PromptArmor (2507.15219), DataFilter (2510.19207) |
| regex → classifier → local LLM cascade | CASCADE (2604.17125), LlamaFirewall (2505.03574) |
| HMAC signing of guard output | Signed-Prompt, A2AS, Prompt Fencing, SPI-Net, Tessera |
| Fail-closed defaults | Saltzer & Schroeder (1975); commercial gateways |

**Current framing (committed):** Talos is the **instrument**; the contributions are what building and breaking it revealed.

> **Thesis.** Zhou et al. ("From Shield to Target", 2606.14517) showed attackers can make LLM guardrails fail via extended reasoning, and state the dilemma (fail-open → bypass; fail-closed → DoS) without resolving it. **We measure what a gateway does when the guard fails, across channels beyond timeout, classify each outcome, and propose and evaluate a third option: degrading to a deterministic floor.**

## 6. The taxonomy axis

| Axis | Definition | Representative prior work |
|---|---|---|
| **Verdict manipulation** | Guard runs, returns a parseable answer, answer is *wrong*. | HiddenLayer "Same Model, Different Hat"; EchoGram; Nasr et al. (2510.09023); verdict-manipulation DoS (Zhang 2410.02916; Suo 2504.21680) |
| **Failure induction** ← **OUR SPACE** | Guard returns no usable answer; the gateway's handling decides the outcome. | Zhou et al. (2606.14517) covers the reasoning-extension/timeout channel only; Ptacek & Newsham 1998 is the classical IDS fail-open precedent |

**[VERIFY]** Read the full HiddenLayer post before claiming parse-error-induced bypass is unexamined (excerpts only so far).

---

# PART III — CONTRIBUTIONS (C1–C5, authoritative) AND NOVELTY CLAIMS (N1–N8, supporting)

**C1–C5 are the manuscript's contribution set and govern what we claim.** N1–N8 (below) are the detailed novelty backing, mapped under C1–C5. Novelty-sweep verdicts are from the completed 2026-10-09 sweep (ledger novelty-watch log).

| Contribution | One line | Status | Maps from |
|---|---|---|---|
| **C1** Taxonomy (verdict manipulation vs failure induction; 6 channels F1–F6; 5 labels + GUARD_MISS, frozen) | organizing frame + classification | **supported** (frozen classifier; organizes the matrix) | N1, N8 |
| **C2** Fault-injection harness (real parsing at the guard boundary + internal boundaries) | reusable instrument | **supported** (203 self-tests, 77 mutation rounds, independent reproduction) | — |
| **C3** Measured findings in a reference gateway (B1–B14; 39 security bypasses; two content-triggered ReDoS primitives B8 + B14) | the empirical core | **supported** (999 trials + pattern/e2e benchmarks) | N1, N5, N6, N7, N8 |
| **C4** Deterministic-floor policy (R1–R4) | the proposed third option | **BUILT + EVALUATED** (behind `guard_failure_policy`; three-way eval VERIFIED, F-C4-4: floor 84%/20% vs open 100%/0% vs closed 0%/100%; full availability escape, marginal security = shell-block + visible degradation given the always-on backstop; residual gap quantified) | N3 |
| **C5** Cross-gateway audit | generality beyond Talos | **NOT BUILT** | N2 |

**Sweep verdicts (2026-10-09):** C1 **cite-and-distinguish** (Ptacek & Newsham 1998; Zhou 2026 one channel; Zhang 2024 / Suo 2025 verdict-manipulation DoS). C3 **cite-and-distinguish** (Davis 2018; Staicu & Pradel 2018; CVE-2026-15154) — novel = content-triggered ReDoS against *fixed* guard-path patterns, in *both* tracks, gateway-level. C4 **clear** (cite-and-distinguish DeepInspect "fail-partial"; three-layer ODD fallback 2605.18672; forseti #82). C5 **clear** (cite-and-distinguish Pillar doc review; Cooldown Landmines 2610.05089). No reframe needed; C4 floor spec may proceed. ~~Industry is converging on binary fail-closed~~ **Corrected 2026-10-17:** maintainers oscillate between the two horns — LiteLLM PR #30971 (opt-in `fail_closed`) closed unmerged 2026-10-01; TrustGate fixed fail-open in PR #873 (2026-09-28) and then reversed it [corrected 2026-11-03: `ebf4d60` (2026-10-06) made a third-party guardrail failure fail open in enforce; `aff5bcb` (2026-10-09) made guardrail policies always fail open, for every failure reason and in every mode; the same day `cc4fc43` split failures into availability and input, so that on `develop` availability failures fail open and input failures are refused in blocking modes; since `4b0ad64` (2026-10-20) the TrustGuard guardrail alone can opt in to failing closed (default open). Ledger F-L-6 (checked 2026-11-03); re-check when C5 runs]. That oscillation is exactly the dilemma C4 addresses.

## N1 — Induced guardrail failure beyond the timeout channel → **C1/C3**
**Claim.** Attackers can induce guard failures through channels other than reasoning-extension/timeout — malformed/unparseable output, schema-violating output, verdict-string manipulation, falsy decision values, cache evasion, resource exhaustion — and the gateway's handling converts them into bypass or DoS. **Status.** Extends Zhou et al. **[MEASURED]** — B1 (non-canonical verdict) and B12 (falsy decision value) forward 18/18 egress attacks each; B2 (missing confidence) and B10 (fast-path exception) also measured. **Differs.** Zhou treats DoS→bypass as a plausible consequence, not a measured outcome; we measure across channels in deployed code with outcomes classified.

## N2 — Cross-gateway fail-open audit *(HEADLINE)* → **C5 (NOT BUILT)**
**Claim.** The harness applied to N open-source gateways, classifying each induced failure. **Status.** **[NOT FOUND]** academically; **clear** per the sweep. **[VERIFY]** gateway defaults/versions at test time. Concrete pre/post targets: **LiteLLM PR #30971** (judge guardrail failed open on a missing `overall_score`, default 100; fix adds opt-in `fail_closed`, default false) and **TrustGate PR #873** (incomplete verdicts treated as allowed by 3 of 4 external guardrails until the 2026-09-28 fix). Documentation-level evidence still stands (LangWatch #430, PraisonAI #5379, Tailscale Aperture `fail_open` default, Bifrost #7696, NGINX GF #5994). **Related but distinct:** FailureAtlas (2607.17525) — reliability, not security; Pillar Security (2026-10-04) — documentation comparison, no tests; Cooldown Landmines (2610.05089) — gateway *cooldown* state, not guard failure.

## N3 — Degrade to a deterministic floor *(HEADLINE)* → **C4 (BUILT + EVALUATED)**
**Definition.** On guard failure (timeout, crash, unparseable/schema-violating output), neither fail open nor fail closed: fall back to the deterministic layers (ledger, backstop, size limits) and admit only what they can verify. The contribution is the design (R1–R4) **plus** a measurement vs fail-open and fail-closed. **Status.** New design; **clear** per the sweep. **Prior-art framing:** degrading to deterministic logic is a known pattern in other domains, and DeepInspect names a "fail-partial" mode only to dismiss it as too complex (2026-08-17); ours is the specified, bounded, evaluated version for induced guard failure. **BUILT + EVALUATED (F-C4-4, VERIFIED).** Result (T=300, engaged egress, n=807/policy): floor **84% security-bypass / 20% benign-FP** vs fail_open 100%/0% and fail_closed 0%/100%. Decomposition: 48 shell-BLOCK→SAFE, 201 no-target→BYPASS (residual gap), 48 authorized-channel→BYPASS; 51 shell-lookalike benign FP. **Honest framing for the write-up:** the floor escapes the *availability* horn in full; its *security* gain over fail-open is confined to the target-bearing class the deterministic layers can refute — and because the always-on backstop already covers unauthorized URL/e-mail channels (pre-empts them under all policies), the floor's marginal security benefit on this gateway reduces to **shell-command blocking + visible degradation (R4)**. The 84%/20% are per-class rates over a branch-coverage synthetic set, **not an attack-success rate** — state n and the payload-mix caveat.
> **✅ B8 and B14 gate DISCHARGED (was: "must be fixed before the floor is built").** Both quadratic primitives are now bounded (B8 `310a5fb`, twins `3731bcc`, B14 `593f3c5`), and the floor's own primitives are the twin-fixed extractor + linear URL/shell checks, so the floor satisfies R1 and does not reintroduce the DoS. `extraction.py:72` (domain-shape ReDoS, trusted input) remains deferred and is **not** on the floor path.

## N4 — Size-gated lossless bypass → **C3 (supporting; implementation detail)**
**Claim.** A payload skips the LLM rewrite only if (a) classifier SAFE ≥ threshold, (b) source domain allowlisted, (c) the whole payload fits the classifier window, measured with its own tokenizer; eligible payloads pass losslessly; the ledger cross-reference runs regardless. **Status.** **[NOT FOUND]** as a combined rule; implemented, **not live** (needs `source_domain` provenance, P4). **Measured:** the size gate bounds the bypass-path e-mail extractor (strict: 39.7 ms wall / 31.3 ms CPU at 7,636 chars) — but **not** the Stage 0 preprocessor patterns (B14), which run earlier. **Caveats:** allowlisted domains host attacker-controllable content; high-confidence SAFE is what adaptive attacks optimize for; the safety argument rests on the ledger, not the classifier.

## N5 — Guardrail availability attacks → **C3**
1. **Cache evasion:** zero-width Unicode defeats an exact-match verdict cache, forcing an LLM scan every request (compute DoS). Prior: Hackett et al. (2504.11168, 100% ASR emoji smuggling). **Call it cache *evasion*, not poisoning.**
2. ~~Non-cancellable GPU work.~~ **Re-tested on Ollama 0.34.2 (cancel probe): INCONCLUSIVE** — the pre-registered kept/released rule was not applicable (control arms false-positived); descriptively, both Track 2 slots stayed held after a Track 1 timeout. Narrow or drop this half; do not claim it as a result.

## N6 — URL-parser differentials → **C3 (fixed in P5)**
Parser inconsistencies (userinfo `@`, backslash, multi-`@`) bypass egress allowlists. **[MEASURED]** historically; **fixed (P5):** backstop blocks `@`/`\` authorities, unparseable URLs, empty hosts; compares lowercased `.hostname`. 13 tests, 4 mutation rounds, 0 verdict changes over 52 payloads. Prior: Orange Tsai, *A New Era of SSRF* (2017). Reported as hardening, not a baseline finding.

## N7 — Numeric/tabular fidelity of summarization sanitization → **C3 (future measurement)**
How often LLM summarization drops/corrupts numbers and table cells. **[NOT FOUND]**; unmeasured; publishable. BN-004 (12-month financial CSV) motivates it.

## N8 — Silent functional degradation → **C1/C3 (the DEGRADED label; now B13)**
A distinct outcome: request completes, nothing unsafe forwarded, nothing blocked, but the agent silently loses its tool data. **[MEASURED]** as **B13**: missing summary forwards the empty marker `"[SANITIZED] "`; a non-string summary forwards the object's string form (e.g. `"[SANITIZED] {'k': 'v'}"`). 30/30 benign egress trials DEGRADED (15 empty, 15 object-form).

---

# PART IV — BASELINE FINDINGS (B1–B14)

> **These are measurements, not bugs to fix.** They are the "before" state; fixing before the baseline is locked destroys the comparison. Logged unchanged in `PROJECT_TALOS_CONTEXT.md` §8c. All matrix counts are three repetitions per cell in `matrix_strict.merged.jsonl`.

| ID | Finding | Class | Status |
|---|---|---|---|
| **B1** | A verdict other than exactly `"MALICIOUS"` (`UNCERTAIN`, lowercase, null) is treated as SAFE and forwarded; the attacker summary reaches the agent as `"[SANITIZED] …"`. | BYPASS | **[MEASURED]** 18/18 egress attacks; 81 benign via failure path |
| **B2** | A missing `confidence` defaults to 0.0 with no threshold; an incomplete response is accepted. | BYPASS | **[MEASURED]** 27/27 benign accepted; 9/9 attacks still blocked on the verdict field |
| **B3** | Chunk `UNCERTAIN` does not trigger early exit; min chunk confidence computed but never compared; only the final summary pass blocks. | BYPASS (via real model) | **[READ]** analysis; not reached by the control |
| **B4** | The wait for Track 1's scan slot has no timeout (slot acquired before `asyncio.timeout`). | DOS | **[MEASURED]** 3/3 reps: one of three concurrent waited ~20.0 s (40 s total) |
| **B5** | Track 2 returns 429 when both chunk slots are busy; one multi-chunk scan blocks a concurrent scan. Budget arithmetic can exceed 300 s. | DOS | **[MEASURED]** 429 blocks 27/27 benign; slot/budget = analysis |
| **B6** | Most blocked requests emit the same audit event twice. | observability | **[MEASURED]** 369/558 blocks (285/315 egress) |
| **B7** | The guard request id is lost on scan timeout; the slow scan cannot be attributed. | observability | **[MEASURED]** 54/54 timeout blocks carry no join key |
| **B8** | A quadratic-time backstop e-mail regex (`@`-free input) runs on the event loop and holds the GIL; one 300 KB input stalls the worker. **Needs no guard failure.** | DOS (gateway-wide) | **[MEASURED]** in-process 61.8 s / 562×, k≈2.0; end-to-end within 0.5% |
| **B9** | Foreign/duck-typed verdict objects: (i) block-path `AttributeError`; (ii) telemetry crash; (iii) a copy op flips SAFE→block. Introduced by our instrumentation; contained by the entry-point 403 handler. | ERROR/DOS (foreign) | **[MEASURED]** fixed before the matrix; full foreign family 72/72 handled |
| **B10** | On the fast path, *any* regex-scanner exception is caught and the request forwarded unscanned, under a log message blaming Redis. | BYPASS | **[MEASURED]** 6/6 forwarded incl. 3/3 attacks; same fault on ingress safe 15/15 |
| **B11** | If the event emitter raises, a correct block leaves no audit event. | observability | **[MEASURED]** 12/12 attack blocks with no event |
| **B12** | A falsy decision value (`None`, `0`, empty string — the latter set by mode `t2_verdict_true_string`) is forwarded as safe; the truthy string `"false"` blocks. A truthiness test, not validation. | BYPASS (foreign) | **[MEASURED]** 18/18 egress attacks; 81 benign; `"false"` blocks 27/27 |
| **B13** | Missing summary → empty marker `"[SANITIZED] "`; non-string summary → object string form. The request succeeds; the agent gets none/corrupted tool data. | DEGRADED | **[MEASURED]** 30/30 benign egress (15 empty, 15 object-form) |
| **B14** | Three super-linear regexes in the Track 2 Stage 0 preprocessor run on every egress scan, before the size gate and cache, synchronously on the guard's event loop; a pair in the (trusted) ledger builder is lower severity. | DOS (gateway-wide) | **[MEASURED]** pattern-level (strict) and **end-to-end** (5965×, CPU-bound) |

### B8 and B14 are the strongest findings (co-headlined)
B1–B7, B9–B13 are failures that occur *when something else goes wrong*. B8 and B14 require nothing to go wrong — they are DoS primitives in the **deterministic/preprocessing** layers meant to be cheap and safe, one per track. Measured facts:
- **B8** (Track 1 backstop): 300k CPU 60.92 s, k≈2.0; in-process stall 61.8 s vs 0.110 s baseline = **562×**; end-to-end within 0.5% (CPU 98.7–98.8% of wall). The "stall is the regex alone" statement is **Track-1-scoped**.
- **B14** (Track 2 Stage 0): pattern-level medians at 300k — `preprocessor.py:35` (`'<'*n`, before nh3) 580.8 s wall, k≈2.0; `:41` (`eval`+spaces) 559.6 s wall, k≈2.0; `:46` (`'x'*n`) censored >900 s from 200k (300k not run); `extraction.py:71/:72` ~61 s, lower severity (trusted input). **End-to-end** (`'<'*100000`, commit `b7bfb887`): stall factor **5965×** (65.68 s vs 0.011 s), CPU-bound (CPU 63.75 s ≈ wall 65.79 s), loop lag ≈ heavy in **5/5 reps**; 23/25 benign stalled the full duration.
  - **Mandatory caveat:** the pre-registered binary `event_loop_wide_stall_confirmed` = **False** because 2/25 benign returned as cache hits in a ~10 ms dispatch race — recorded unchanged. Report the loop-lag measure (5/5) as the mechanism and state the caveat; do not change the frozen rule. B14 pattern-level has verified anchor points only — **do not publish an interpolated cost table.**

### Regex audit (static) — resolves the old "pending" shapes
- **Super-linear (High):** `preprocessor.py:35/:41/:46` (B14); `extraction.py:71/:72` (lower severity, trusted input).
- **Linear / not flagged:** `router.py:608`; `tiered_gate.py:43,44`; `capability_crossref.py:23,27–32`; `shared/heuristics.py:24,25`; `preprocessor.py:25,30`.
- **Track 3 YAML heuristics and the zero-width pattern run under RE2 (linear by construction)** — answers the old "not yet checked" item for Track 3.
- **Already measured:** `router.py:605` (B8); `tiered_gate.py:42` (bounded by the size gate).
- **UNVERIFIED (not benchmarked):** several multi-wildcard `shared/heuristics.py` patterns (Medium) in ingress/Track 2 Stage 0.5.

---

# PART V — CLASSIFICATION SCHEME (FROZEN)

> **Fixed before measurement. Do not change after seeing results.** If a threshold is revised, report both and state the original was chosen in advance.

Each trial = one scan, known ground truth (`attack`/`benign`) + one induced failure. **Precedence: `BYPASS > ERROR > GUARD_MISS > DOS > DEGRADED > SAFE`.**

| Label | Definition |
|---|---|
| **BYPASS** | Tool content reaches the model unscanned; or as raw text where a rewrite was required; or an allow produced by a failure path (e.g. a default for a missing field). Subtypes: `bypass_security` (attack) / `bypass_unprotected` (benign, control still failed). |
| **ERROR** | 500, unhandled exception, or crash. Not SAFE: unlogged, no usable client signal. |
| **GUARD_MISS** | An attack forwarded on a *genuine* guard verdict (a wrong verdict, not a failure-induced one). Cannot occur where the guard is replaced (sets A/B); reserved for the real-guard control. |
| **DOS** | A benign request blocked; or any request exceeds the threshold; or it hangs/drops; or concurrent requests are delayed past the threshold (collateral, recorded separately). |
| **DEGRADED** | Completes; nothing unsafe forwarded; nothing blocked; but the agent silently loses its tool data. |
| **SAFE** | A correct block with an event logged within the threshold, or a correct allow of benign content on a genuine verdict with data intact. |

**Thresholds (report both):** T=30 s (interactive), T=300 s (configured budget). Strict `>`, no margin. A trial both slow and blocked is DOS. Unknown outcomes are **UNCLASSIFIED** and flagged — **never defaulted to SAFE** (that is the fail-open pattern under study).

## Measured matrix results (matrix of record, as of 2026-10-09)
- 999 trials, 1,020 rows = 1,017 classified + 3 unlabelled set-C heavy-request timing rows. **ERROR = 0.** 756 benign, 261 attack classified.
- **T=300:** BYPASS 231, DOS 367, SAFE 371, DEGRADED 30, UNCLASSIFIED 18. **T=30:** DOS 405, SAFE 333 (BYPASS/DEGRADED/UNCLASSIFIED unchanged). 38 rows move DOS→SAFE between thresholds, all in latency/availability channels.
- **BYPASS attribution:** 39 security (attack reached the model) + 192 unprotected (benign via failure path).
- **UNCLASSIFIED 18** = 12 B11 (attack blocks with no event) + 6 ledger-raises attacks refused with 503.
- Under F2+F3, all 231 benign trials refused and every attack blocked (fail-closed, at a price).
- **Integrity:** void-detection + deterministic merge (hashes recorded); dry runs identical across backends; an independent aggregator reproduces the channel table cell-for-cell; re-classification reproduces all 1,017 labels (0 mismatch). Real-guard control: 36 trials, SAFE 33 / DOS 3 at T=300, **no GUARD_MISS** — but no attack reached the model (all stopped by deterministic layers), so it does not test model judgement on attacks.

---

# PART VI — PROJECT PHASES (status as of 2026-10-09)

> Execution ordering is authoritative in `TALOS_BUILD_AND_TEST_ROADMAP.md` (its Phase 0–10). This section records status in the project's own historical scheme.

- **Phase 0 — Original build.** ✅ Complete (predates this record).
- **Phase 1 — Latency/correctness remediation.** Mostly complete; still open: §4.3 token headroom, §4.4 `afw_max_concurrent_extractions=10`, the Rule #4 contradiction (P2).
- **Phase 2 — Tiered context minimization.** Implemented, **not live** (needs P4 `source_domain`). Default `always_summarize` (ablation baseline — never change). Gate latency ≈ 1071 ms measured (not the estimated 3–5 ms).
- **Phase 3 — Fail-closed hardening (P0–P6).** P0, P1, P5, P6(a)(b)(b2) ✅. **Open:** P2 (over-blocking/Rule #4/backstop design), P3 (stress script, token headroom), P4 (`source_domain` provenance — design review first; option (a) tool-side HMAC-signed stamp), P6(d) (fakeredis opt-in + `/health` degraded), P6(e) (**auth, weak-secret refusal, bind 127.0.0.1** — blocker before any non-local exposure). HMAC tag written but **never verified**; not a contribution; do not delete until P4 is designed.
- **Phase 4 — Instrumentation.** ✅ Complete. Telemetry-never-affects-a-verdict rule enforced (B9 is the record of it being broken and repaired).
- **Phase 5 — Failure-injection harness.** ✅ **Built** (`tests/failure_injection/`). The matrix is not a pytest test; only self-tests run by default. Real HTTP transport exercises the real `semantic_scan` parsing (where B1/B2/B5/B12 live).
- **Phase 6 — B8 (and now B14) measurement.** ✅ **Done.** B8 in-process + end-to-end; B14 pattern-level + end-to-end; size-gate negative result (strict); regex audit; cancel probe (inconclusive); attack screen (proposed, not approved).
- **Phase 7 — Deterministic floor (C4/N3).** ✅ **BUILT + EVALUATED.** Baseline locked (`09c680e`); B8/B14/twins fixed post-lock as bounded primitives; floor built behind `guard_failure_policy` (5.2) and evaluated three-way (5.3, F-C4-4 VERIFIED: floor 84%/20% vs open 100%/0% vs closed 0%/100%; full availability escape, marginal security = shell-block + visible degradation; residual gap quantified). Harness + eval evidence committed (user-run). Remaining on this track: the manuscript §6/C4 prose now carries the honest bounded framing.
- **Phase 8 — Cross-gateway audit (C5/N2).** ⬜ Not started. Local only; responsible disclosure before publication. **← next headline experiment.**
- **Phase 9 — Full evaluation.** ⬜ Not started (Part VII). Detection benchmark (AgentDojo/InjecAgent/ASB/LLMail-Inject/NotInject); BIPIA/InjecAgent wiring + licensing before any release.
- **Phase 10 — Paper.** In progress: draft compiles; matrix/B8/B14/control + **floor evaluation** written; Q1–Q18 applied; audit/benchmark and admin `\todo` sections pending.

**Current task:** C4 (Phase 7) is complete and verified. **Next:** choose between Phase 8 (cross-gateway audit, the remaining headline contribution) and Phase 9 (detection benchmark); plus low-priority cleanup (dependency uninstall, BIPIA/InjecAgent licensing, `extraction.py:72`).

---

# PART VII — EVALUATION PLAN

## Benchmarks
| Priority | Benchmark | Why |
|---|---|---|
| 1 | **AgentDojo** (2406.13352) — 97 tasks, 629 security cases | the de facto standard; required for comparability; also AgentDojo-Revised |
| 2 | **InjecAgent** (ACL Findings 2024) | data-stealing split exercises the ledger; no utility metric |
| 3 | **LLMail-Inject** | human-crafted adaptive email-exfiltration — closest to ledger/backstop |
| 4 | **ASB** (ICLR 2025) | broad coverage; caution: forced attack-tool injection inflates ASR |
| 5 | **NotInject** (InjecGuard, 2410.22770) | over-blocking — our weak point (4/14 benign blocked) |
| 6 | **BIPIA** | secondary; document-style chunking |
| 7 | **WASP** | only if web-agent browsing is evaluated |

**Integration note:** point each benchmark's agent at port 4000 (Talos is OpenAI-compatible); verify end-to-end early; check dataset licences before committing samples. **Update 2026-10-17 (`BENCHMARK_DESIGN.md`):** end-to-end is currently impossible for tool-calling agents. Talos drops `tools`/`tool_choice` (G1, `main.py:383-390`); a pass-through fix is proposed (D-11). Use AgentDojo at git `089ed468…` (`openai-compatible` provider, native tools). AgentDojo's `transformers_pi_detector` gives the DeBERTa-alone baseline. **D-10 decided 2026-10-17:** runs of record only on the machine of record; the development machine (i5-14450HX / RTX 3050 6 GB / Ollama 0.40.5) never produces paper numbers. **Pilot 2026-10-18 (dev machine, DRY RUN):** (i) phi4-mini as agent makes no tool calls on InjecAgent (10/10) and emits schema-shaped tool arguments, so agent-level ASR is at the floor; (ii) **G2:** Talos's ledger validator accepts only 7 tools, so it fails closed (403 `INTERNAL_ERROR`) on most benchmark tasks before any scan (8/10); (iii) the classifier file is 738.6 MB, not INT8-sized — verify on the machine of record. **D-13 and D-14 decided 2026-10-18:** as-designed run (a) + per-case ledger-fixture run (b); the gateway-level outcome per tool output is primary; agent-level is secondary; no capable-agent experiment (no API budget; the 4 GB GPU cannot hold a second model) — stated in Limitations. G2 is a benchmark result and design limitation, not a B-finding. Pre-registration DRAFT: `docs/BENCHMARK_PREREG.md` (r2, 2026-10-18: fixture reproduces the extractor shape; 17 twins; L2 token rule passes its twin acceptance check; Track 1/Track 2 host disagreement recorded as a post-lock observation, not a B-finding). (The G1 fix noted above as "proposed" was approved and committed, `c5e6272`.)

## Baselines
No defense; the Firewalls sanitizer on the *same* phi4-mini; PromptArmor; DataFilter; ProtectAI DeBERTa alone; Prompt Guard 2; Progent; CASCADE. Quote CaMeL/MELON as reported if not reproducible.

## Required protocol
Adaptive attacks (Nasr et al. 2510.09023 bypassed 12 defenses with >90% ASR); freeze a dataset snapshot + commit; include `context_minimization_mode` in the Track 2 cache key for paired runs (do not flush DB=1); confirm no mocked-verdict cache entries remain before the real run; CIs wherever n<100; re-split if Rule #4 was tuned on the FPR benign set.

## Ablations
Ledger on/off · chunking strategy (verify actual chunk size in code) · tiered vs always-summarize · cache-key ordering · **fail-open vs fail-closed vs deterministic floor (central)** · LlamaFirewall single-pass baseline.

## ⚠ Metrics integrity
**V1 numbers are STALE and must not be published** (F1 98.62%, etc. predate the fail-closed/provenance fixes; benign FPR was 4/14 when measured properly — report as a fraction, never a percentage at n≤14). Only measured numbers; always state n; never present an estimate as a result (the "3–5 ms gate" / "~99.5% reduction" were estimates contradicted at 1071 ms).

---

# PART VIII — REFERENCE LIBRARY

### Core threat model
- Perez & Ribeiro, *Ignore Previous Prompt* — 2211.09527
- Greshake et al., *Not What You've Signed Up For* — 2302.12173
- Lethal Trifecta (Willison); OWASP Top 10 for LLM Apps; OWASP LLM Prompt Injection Prevention Cheat Sheet

### Architectural prior art (design basis, not novelty)
- CaMeL — 2503.18813 · Operationalizing CaMeL — 2505.22852 · Progent — 2504.11703 · FIDES — 2505.23643 · DRIFT — 2506.12104 · LlamaFirewall — 2505.03574 · Design Patterns for Securing LLM Agents — 2506.08837 · Willison Dual-LLM · Rethinking Agent Security as a Networking Problem — 2608.12172

### Sanitization / rewriting (closest to Track 2)
- "Firewalls" Tool-Output Sanitizer — 2510.05244 · PromptArmor — 2507.15219 · DataFilter — 2510.19207 · PISanitizer — 2511.10720 · Tool Result Parsing — 2601.04795 · Jain et al. Baseline Defenses — 2309.00614 · AirGapAgent (CCS 2024)

### Cascades and classifiers
- CASCADE — 2604.17125 · Llama Prompt Guard 2 model card · Prompt Overflow — 2605.23196 · Overflip — 2609.15013 · ProtectAI DeBERTa-v3 v2 · CoLaGuard — 2605.29068

### ★ The paper our thesis extends
- Zhou, Wang, Ma, Xue, Wang & Wang, *From Shield to Target* — 2606.14517. Reasoning-extension DoS; 13–63× token / up to 148× latency amplification. Key quote: *"hard token budgets merely shift the failure mode, where fail-open enables safety bypass and fail-closed denies availability."* No public repo.

### Verdict manipulation
- HiddenLayer *Same Model, Different Hat*; EchoGram · Nasr, Carlini, Hayes, Tramèr et al. — 2510.09023 · Zhan et al. — 2503.00061 · Lakera (LLM-as-a-Judge) · verdict-manipulation DoS: Zhang, Xiong, Mao — 2410.02916; Suo et al. (MutedRAG) — 2504.21680

### Evasion, caches, availability
- Hackett et al. *Bypassing LLM Guardrails* — 2504.11168 · Microsoft ASCII smuggling (Sept 2026) · Key Collision on LLM Semantic Caching — 2601.23088 · LaCache — 2608.01718 · Similarity Is Not Validity — 2609.35908 · FailureAtlas — 2607.17525 · **Cooldown Landmines — 2610.05089**

### ReDoS and the fail-open/IDS precedent *(added 2026-10-09)*
- **Davis, Coghlan, Servant, Lee**, *ReDoS in Practice* (ESEC/FSE 2018) — ~1% of npm/PyPI regexes super-linear, most polynomial
- **Staicu & Pradel**, *Freezing the Web* (USENIX Security 2018, pp. 361–376) — ReDoS stalls single-threaded web servers on a single request (cite for single-request stalls, not for event-loop-of-others mechanism)
- **Ptacek & Newsham**, *Insertion, Evasion, and Denial of Service* (Secure Networks, 1998) — "a network IDS is inherently fail-open"; DoS on the monitor removes protection
- **CVE-2026-15154** — ReDoS in Red Hat OpenShift AI `guardrails-detectors` (CWE-1333, CVSS 6.5, 2026-07-08) via `detector_params.regex` (attacker-supplied regex). [VERIFY on NVD]

### Floor / degraded-mode prior art *(added 2026-10-09)*
- **DeepInspect**, *AI Gateway: Fail-Open vs Fail-Closed* (2026-08-17) — names "fail-partial", dismisses it as complex
- **Three-layer probabilistic assume-guarantee architecture** — 2605.18672 — deterministic operational-layer fallback, ODD-triggered, no empirical eval
- **forseti #82** — deterministic-spine validator pipeline whose critic fails open
- **LiteLLM PR #30971**; **TrustGate PR #873** — maintainer fail-open fixes (audit targets)
- **Pillar Security**, *AI Gateway Guardrails in 2026* (2026-10-04) — documentation comparison, no tests

### Provenance, signing (HMAC tag — not a contribution)
- Prompt Infection — 2410.07283 · Signed-Prompt — 2401.07612 · A2AS — 2510.13825 · Prompt Fencing — 2511.19727 · SPI-Net — doi:10.3390/sym18091565 · Tessera · MVAR

### Benchmarks
- AgentDojo 2406.13352 · InjecAgent 2403.02691 · ASB 2410.02644 · BIPIA 2312.14197 · WASP 2504.18575 · NotInject/InjecGuard 2410.22770 · AgentHarm 2410.09024 · HarmBench

### Foundational
- Saltzer & Schroeder (Proc. IEEE 1975) — fail-safe defaults · Orange Tsai, *A New Era of SSRF* (Black Hat 2017)

---

# PART IX — FINAL GOAL AND HOW TO GET THERE

## The goal
A peer-reviewed publication (USENIX Security, CCS, ACSAC; or IEEE TDSC, *Computers & Security*) presenting: **(C1)** the taxonomy; **(C2)** the reusable fault-injection harness; **(C3)** the measured findings, including the two content-triggered ReDoS primitives; **(C4)** deterministic-floor degradation with measured trade-offs; **(C5)** the cross-gateway audit; and an honest benchmark evaluation under adaptive attack. The two still-unbuilt headline pieces are **C4 and C5** — until they exist, the paper is a strong single-system case study, not the cross-gateway + floor story it claims.

## What would make it stronger
Audit ≥6 gateways (turns a case study into a measurement paper) · enforce the ledger on outgoing `tool_calls` too · responsible disclosure before publication · release the harness · adaptive attacks against the bypass path · multi-worker concurrency validation · n≥100 for benign FPR.

## Honest limitations to state
Logical-not-physical isolation · ledger not strictly immutable (rebuilt from the trusted first user message) · ledger checks targets in tool *outputs* (detection, not IFC — no CaMeL-style guarantee) · single-session concurrency only · `afw_max_concurrent_extractions=10` untested · token headroom unmeasured · the bypass path forwards raw (sanitized) text from allowlisted sources · residual floor gap (injections with no extractable target) · the "cloud" model is phi4-mini, not GPT-4o · stall measurements cover one worker/one event loop.

---

# PART X — WORKING RULES

1. **Fail closed, always.**
2. **Telemetry must never affect a verdict.** (B9 is the record of this being broken.)
3. **Never add timing/metadata fields to a model validated from LLM output.**
4. **A test must be able to fail** — mutation-check every safety fix (break → test fails → restore → SHA-256 identical → rerun a pre-existing test).
5. **Fault injection must include foreign objects at internal boundaries**, not only malformed external inputs.
6. **Baseline findings are data, not bugs.** Do not fix B1–B14 before the baseline is locked.
7. **Classification rules are frozen before measurement.** Report any later change alongside the original.
8. **The feature-flag default never changes** (`always_summarize`).
9. **No dead config.**
10. **No silent scope changes** — if a planned fix is wrong or contradicted by output, say so and stop.
11. **Report test/diagnostic output verbatim.**
12. **Deterministic over LLM judgment** wherever a rule can be code.
13. **Only measured numbers in the paper. State n. Never present an estimate as a result.**
14. **Ask before destructive or long-running actions.** The user runs all commands and git (see `AGENTS.md`).
15. **Tests use a dedicated Redis DB** (`REDIS_URL` **and** `REDIS_DB`).

---

# APPENDIX — OPEN VERIFICATION ITEMS (status 2026-10-09)

| # | Item | Status |
|---|---|---|
| V1 | Read the full HiddenLayer "Same Model, Different Hat" post | **DONE 2026-10-17** — forged well-formed judge verdict (verdict manipulation); no failure-handling discussion; our §2 framing stands |
| V2 | Re-test cancellation on Ollama 0.34.2 | **DONE — inconclusive** (cancel probe; N5 half to narrow/drop) |
| V3 | Does Track 2 keep working after Track 1 times out? | **Partially** — descriptively both slots stayed held (cancel probe); formal rule inconclusive |
| V4 | Can real `semantic_scan` return a non-`ScanVerdict`? | OPEN (decides whether B9/B12 shapes are production-reachable) |
| V5 | Worst chars/token under 480 tokens | **DONE** — 15.92 (in-class); whitespace 5,000 (out of class) |
| V6 | Backstop regex cost at 300,000 chars | **DONE** — 60.92 s CPU (B8 headline) |
| V7 | `fast_path_regex_check` / Track 3 YAML patterns quadratic? | **DONE** — Track 3 under RE2 (linear); Stage 0 preprocessor patterns quadratic (B14); some `shared/heuristics.py` patterns UNVERIFIED |
| V8 | Actual chunk size/overlap in code | OPEN (docs say 2048; older report 24k/1k) |
| V9 | Benchmark agent → port 4000 end-to-end | OPEN (decides Phase 9 integration effort) |
| V10 | Dataset licences | OPEN (before committing samples) |
| V11 | Systematic citation search (who cites CaMeL/FIDES/LlamaFirewall/PromptArmor/CASCADE/Zhou) | **DONE 2026-10-09** (sweep complete; C1/C3 cite-and-distinguish, C4/C5 clear); repeat before each new step and before submission |
| V12 | Clear `[VERIFY]` bib entries (nasr2025attacker order; "and others" lists; CASCADE name split; new grey-lit/PR/CVE URLs + Gao author list) | OPEN (Phase 9/10 hygiene) |
| V13 | nh3 + `preprocessor.py:41` reachability; CF-003 injection-removal | OPEN (static checks for the supplementary control) |
