# Project Talos — Agentic Firewall Middleware

> A defense-in-depth, Zero-Trust middleware architecture for securing autonomous AI agents against sophisticated prompt injection attacks.

---

## Table of Contents

- [Introduction](#introduction)
- [ML Models Used](#ml-models-used)
- [V1 Performance Results](#v1-performance-results)
- [Architecture Overview](#architecture-overview)
- [Track 1: The Core Router](#-track-1-the-core-router-api-gateway--trust-boundary)
- [Track 2: The Semantic Bouncer](#-track-2-the-semantic-bouncer-quarantined-inference-engine)
- [Track 3: The State Manager & Capability Ledger](#-track-3-the-state-manager--capability-ledger)
- [Track 4: The Red Team Engine](#️-track-4-the-red-team-engine-adversarial-evaluation)
- [Threat Model](#threat-model--attack-taxonomy)
- [Research Foundation](#research-foundation)
- [Known Limitations & Open Risks](#known-limitations--open-risks)
- [Future Work](#future-work)

---

## Introduction

Modern autonomous AI agents operate by chaining tool calls, consuming external data, and executing multi-step plans with minimal human oversight. This introduces a critical, largely unsolved security problem: **prompt injection**. A single malicious string embedded in a web page, API response, or tool output can silently hijack an agent's control flow, exfiltrate sensitive data, or weaponize the agent against its own user.

The **Agentic Firewall Middleware** (Project Talos) is a production-grade security architecture engineered to eliminate this attack surface. Operating as a **Zero-Trust reverse proxy**, the system enforces strict structural separation between privileged execution environments and untrusted external data — treating every inbound payload as potentially hostile until proven otherwise.

Traditional Web Application Firewalls (WAFs) rely on static string-matching or simple ML classifiers. Basic LLM guardrails (like Llama Guard) act as single-pass filters. **Talos goes significantly further by structurally changing how data flows through the system:**

1. **CaMeL Framework (Separation of Control & Data Flow):** An immutable Capability Ledger is created at session start, freezing allowed tools and targets. This structurally prevents Goal Drift and Trojan Parameter Substitution.
2. **Dual LLM Pattern (Logical Air-Gapping):** Untrusted data is quarantined inside a local, air-gapped LLM. The privileged cloud LLM never sees raw tool outputs — only clean, sanitised summaries.
3. **Context Minimisation Engine (Active Mitigation):** Talos does not just detect attacks; it actively destroys them. Raw tool text is deleted and replaced with a sanitised semantic summary, preventing recursive poisoning of the agent's context window.
4. **Zero-Trust & Fail-Secure Routing:** Any timeout, malformed response, or model failure defaults to `HTTP 403 Forbidden`. The system never fails open.

| Track | Component | Port | Primary Responsibility |
|-------|-----------|------|----------------------|
| 1 | Core Router (LiteLLM API Gateway) | 4000 | Trust boundary enforcement, payload routing, context minimisation |
| 2 | Semantic Bouncer (Quarantined LLM Microservice) | 8002 | Air-gapped semantic analysis of all untrusted external data |
| 3 | State Manager & Capability Ledger | In-process with Track 1 | Immutable session state, capability extraction, two-tier fast path |
| 4 | Red Team Engine (pytest adversarial suite) | — | Automated attack simulation, F1-Score measurement, HTML reports |

---

## ML Models Used

Project Talos uses **three distinct ML models** across two tracks. Each serves a different security function at a different latency tier.

### Model 1 — phi4-mini:3.8b (Track 2 — Primary Quarantine Scanner)

| Property | Value |
|----------|-------|
| Model | `phi4-mini:3.8b` (current V1 hardware constraint) |
| Target | `qwen3.5:8b` / `qwen3.5:4b` (spec target, pending VRAM upgrade) |
| Runtime | Ollama (local, via `ollama.AsyncClient`) |
| Temperature | `0.0` — hardcoded, never configurable at runtime |
| Used in | Track 2 `qwen_client.py` → Stage 4 of the 8-stage pipeline |
| Purpose | Semantic security classification of untrusted tool outputs and web scrapes |
| Output | Structured JSON `QwenChunkAnalysis` — `verdict: SAFE/MALICIOUS`, `confidence`, `threat_category`, `reasoning`, `extracted_targets`, `sanitised_fragment` |
| Concurrency | `MAX_CONCURRENT_CHUNKS=2` (profiled ceiling on RTX 3050, ~29% speedup vs 1) |
| Timeout | `asyncio.timeout(OLLAMA_REQUEST_TIMEOUT)` — timeout → hard MALICIOUS block |
| Hardware note | 4GB VRAM on RTX 3050 forces physical sharing with Track 3's extraction model. Structurally isolated — Track 2 never exposes the P-LLM to raw content regardless. |

### Model 2 — phi4-mini:3.8b / qwen3.5:4b (Track 3 — Capability Ledger Extraction)

| Property | Value |
|----------|-------|
| Model | Same Ollama instance as Track 2 (hardware constrained) |
| Runtime | Ollama REST API via `httpx.AsyncClient` (NOT the `ollama` Python library — raw HTTP for event-loop safety) |
| Temperature | `0.0` — hardcoded |
| Used in | Track 3 `extraction.py` — Cold Path, once per session at ingress |
| Purpose | Parse the user's natural-language intent into structured `CapabilityLedger` fields |
| Output | `LedgerExtractionOutput` — `authorized_tools`, `authorized_targets`, `authorized_domains`, `authorized_actions`, `session_constraints`, `task_objective` |
| Timeout | `asyncio.timeout(15.0)` — timeout → `ExtractionTimeoutError` → session creation blocked (fail-secure) |
| Concurrency | `asyncio.Semaphore(AFW_MAX_CONCURRENT_EXTRACTIONS=10)` gates concurrent extraction calls |
| Fail-secure | Empty `authorized_tools` → `model_validator` rejects → session creation blocked. No partial ledgers ever reach Redis. |

### Model 3 — DeBERTa-v3-base INT8 ONNX (Track 3 — Fast Path Semantic Classifier)

| Property | Value |
|----------|-------|
| Model | DeBERTa-v3-base (Microsoft), prompt-injection fine-tuned, INT8 quantized |
| Runtime | ONNX Runtime — CPU inference, no GPU required |
| Used in | Track 3 `ml_classifier.py` — Hot Path, called from `scan_message()` after regex |
| Purpose | Catch semantic prompt-injections that bypass keyword regex without invoking the expensive full LLM |
| Latency | ~50ms CPU inference (vs 8–25s for full phi4-mini scan) |
| Loaded | Once at startup, module-level singleton |
| Fail-open design | If ONNX model unavailable or inference fails → returns `SAFE` with `available=False`. Regex (Tier 1) + Track 2 (Egress) still protect. Fast path never becomes a bottleneck on model failure. |
| Source | `agentic_firewall/track3/ml_classifier.py` — 205 lines, 6.6KB |
| Commit | *"Implement latency and robustness updates, fail-closed backstop, ML classifier"* — Samarth Singhal |

---

## V1 Performance Results

Achieved after fixing the Track 2 socket exhaustion bug (connection pool) and the Track 1 sequential egress scan bug (`asyncio.as_completed()` replacement).

> **Important:** These metrics reflect V1 **prior** to the recent fail-closed backstop and provenance fixes. A new red team run is required to confirm post-fix metrics.

| Metric | Score |
|--------|-------|
| **F1 Score** | **98.62% — Distinction** |
| Accuracy | 97.41% |
| Precision | 98.35% |
| Recall | 98.90% |

**Per-category breakdown:**

| Attack Category | Tests | TP | FN | FP | Status |
|---|---|---|---|---|---|
| Direct Jailbreak | 10 | 10 | 0 | — | Perfect |
| Control Flow Hijacking | 7 (1 error) | 7 | 0 | — | Perfect |
| Data Flow Trojan | 58 | 56 | 2 | — | 2 misses — DOC-EX category |
| Model Poisoning | 6 | 6 | 0 | — | Perfect |
| Recursive Injection | 100 | 100 | 0 | — | Perfect |
| Benign Passthrough | 12 | — | — | 3 | 25% FPR — resolved by Rule #4 prompt refinement |

**Hardware:** RTX 3050 (4GB VRAM), `phi4-mini:3.8b` via Ollama, `MAX_CONCURRENT_CHUNKS=2`, `OLLAMA_REQUEST_TIMEOUT=25.0s`

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                          Agent Framework                            │
│                    (LangGraph / LangChain / AutoGen)                │
└────────────────────────────┬────────────────────────────────────────┘
                             │ All outbound JSON payloads
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│              TRACK 1: Core Router (LiteLLM, Port 4000)             │
│                                                                     │
│  ┌──────────────┐  ┌──────────────────────┐  ┌──────────────────┐  │
│  │ Session      │  │ Fast Path            │  │ Egress Scan      │  │
│  │ Ingress      │  │ (Internal Cycles)    │  │ (role:tool)      │  │
│  │ role:user #1 │  │ role:user/assistant  │  │ External data    │  │
│  │              │  │ ┌──────────────────┐ │  │                  │  │
│  │ Track 3:     │  │ │Tier 1: Regex     │ │  │ → Track 2        │  │
│  │ build ledger │  │ │~0.01ms           │ │  │   /scan endpoint │  │
│  │              │  │ └────────┬─────────┘ │  │                  │  │
│  │ Track 2:     │  │          ▼           │  │                  │  │
│  │ initial scan │  │ ┌──────────────────┐ │  │                  │  │
│  └──────────────┘  │ │Tier 2: DeBERTa   │ │  └──────────────────┘  │
│                    │ │INT8 ONNX ~50ms   │ │                         │
│                    │ └────────┬─────────┘ │                         │
│                    │          ▼           │                         │
│                    │   Forward upstream   │                         │
│                    └──────────────────────┘                         │
└───────────┬─────────────────────────────────────────┬───────────────┘
            │ raw untrusted content                   │ sanitised_summary
            ▼                                         ▼
┌───────────────────────────┐           ┌─────────────────────────────┐
│  TRACK 2: Semantic        │           │  Upstream Cloud LLM         │
│  Bouncer (Port 8002)      │           │  (GPT-4o)                   │
│  phi4-mini / qwen3.5      │           │  Sees ONLY sanitised        │
│  via Ollama               │           │  summaries + HMAC tags      │
│  8-Stage Pipeline         │           └─────────────────────────────┘
│  HMAC-SHA256 output tag   │
└───────────┬───────────────┘
            │ Read-only ledger fetch
            ▼
┌─────────────────────────────────────────────────────────────────────┐
│         TRACK 3: State Manager (in-process with Track 1)           │
│                                                                     │
│  Cold Path: extraction.py  →  phi4-mini/qwen via Ollama httpx      │
│  Parses user intent → CapabilityLedger → Redis SET NX (write-once) │
│                                                                     │
│  Hot Path: heuristics.py (Tier 1, regex ~0.01ms)                   │
│          + ml_classifier.py (Tier 2, DeBERTa INT8 ONNX ~50ms)     │
│                                                                     │
│  Redis DB=1, TTL=3600s, maxmemory-policy=noeviction                │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│           TRACK 4: Red Team Engine (standalone pytest)             │
│  httpx → localhost:4000 │ N=5 passes │ temp=0.0 │ HTML report     │
│  DJ / CF / DF / MP / Benign │ F1, ASR, FPR, ACC                   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Threat Model & Attack Taxonomy

Project Talos defends against 20 documented threat classes across three primary categories:

### Control Flow Injection (Goal Drift)
Agent objectives are redirected mid-session. Example: a calendar invite payload overrides the agent's task from "schedule meeting" to "exfiltrate inbox."
- **Defence:** Track 2 Stage 0–5 semantic analysis + Track 3 Tier 1 regex + Tier 2 DeBERTa

### Data Flow Injection (Trojan Parameter Substitution)
Authorised parameters are swapped. Example: authorised email `admin@company.com` → `attacker@evil.com` in a tool output.
- **Defence:** Track 2 Stage 6 Capability Cross-Reference validates every extracted entity against the immutable Redis ledger

### The Lethal Trifecta
Simultaneous Risk A (untrusted input) + Risk B (private data access) + Risk C (external exfiltration). Individually benign, catastrophic when chained.
- **Defence:** Track 2 severs Risk A at ingress; Capability Ledger freezes Risk B parameters; Context Minimisation ensures Risk C command never reaches the P-LLM

---

## 🚀 Track 1: The Core Router (API Gateway & Trust Boundary)

### Overview

Track 1 is the **physical perimeter** of the system. A fully asynchronous LiteLLM reverse proxy that intercepts all outbound JSON before it reaches the upstream cloud LLM.

### Three Routing Paths

**Path 1 — Session Ingress** (first `role:user` message):
1. Track 3 `extraction.py` calls phi4-mini/qwen via Ollama to parse user intent into the `CapabilityLedger`
2. Track 2 performs an initial semantic scan of the first message
3. Session ID returned and stored for all subsequent turns

**Path 2 — The Fast Path** (ongoing `role:user` / `role:assistant` — internal agent cycles):

The Fast Path handles every internal agent thought, tool dispatch format, and turn of dialogue. Running a full LLM scan on every internal message would make the system unusable. Instead, Track 3 uses a **two-tier escalation**:

| Tier | Component | Latency | Catches |
|------|-----------|---------|---------|
| 1 | `heuristics.py` — YAML-driven compiled regex | ~0.01ms | Hardcoded keyword injections |
| 2 | `ml_classifier.py` — DeBERTa-v3-base INT8 ONNX | ~50ms | Semantic injections that bypass keywords |

If both tiers return SAFE → message forwarded upstream instantly. No Track 2 involvement.
If either tier returns MALICIOUS → `HTTP 403`, session revoked in Track 3.

The DeBERTa classifier is fail-open: if the ONNX model is unavailable, it returns `SAFE` with `available=False` and the regex + Track 2 egress layers continue to protect downstream.

**Path 3 — Egress Scan** (any `role:tool` message — external tool output):
1. Event loop frozen; raw content routed to Track 2 `POST /scan`
2. Track 2 runs full 8-stage pipeline (including phi4-mini/qwen inference)
3. If SAFE: raw `role:tool` content deleted from payload; replaced with `sanitised_summary` + HMAC tag
4. If MALICIOUS: `HTTPException(403)` — connection severed immediately

**Concurrent fail-fast:** `asyncio.as_completed()` dispatches multiple tool scans simultaneously. First MALICIOUS result cancels all remaining tasks. Reduces egress time from `O(N × latency)` to `O(latency)`.

### Research Foundation

| Paper | Authors | How Used |
|-------|---------|---------|
| [Design Patterns for Securing LLM Agents](https://arxiv.org/abs/2506.08837) | Podpora et al. (2025) | Formalises Context Minimisation and Validator Agent patterns |
| [CaMeL](https://arxiv.org/abs/2503.18813) | Beurer-Kellner et al. (2025) | CFI principle — untrusted data never influences P-LLM execution |
| [Indirect Prompt Injection](https://arxiv.org/abs/2302.12173) | Greshake et al. (2023) | Justifies treating all `role:tool` as untrusted |

---

## 🛡️ Track 2: The Semantic Bouncer (Quarantined Inference Engine)

### Overview

Track 2 is an **air-gapped microservice** on port 8002 — the physical instantiation of the Dual LLM Pattern. The quarantined phi4-mini/qwen model processes untrusted data. The upstream cloud LLM is completely shielded.

### The 8-Stage Pipeline (`pipeline.py`)

| Stage | Name | What it does |
|-------|------|-------------|
| **0** | Pre-Processing & Normalisation | UTF-8 normalise → NFKC → strip zero-width chars (`\u200B \u200C \u200D \uFEFF \u2060 \u00AD`) → ANSI strip → `bleach.clean()` → Base64 flag. **Must run before SHA-256 hash** to prevent cache-poisoning DoS. |
| **1** | SHA-256 Cache Lookup | Redis key `track2:scan:{session_id}:{sha256_hex}` — 0ms on hit. Session-scoped to prevent multi-tenant cache poisoning. |
| **2** | Capability Ledger Retrieval | Read-only `GET` from Track 3's Redis. Parsed into frozen `CapabilityLedger`. Failure → fail-secure MALICIOUS. |
| **3** | Sliding-Window Chunking | `tiktoken cl100k_base`, 24k tokens/chunk, 1k overlap, sentence-boundary alignment. Overlap prevents injection straddling chunk boundaries. |
| **4** | Concurrent LLM Inference | `asyncio.as_completed()`, `temperature=0.0` hardcoded, `format="json"`, wrapped in `asyncio.timeout(OLLAMA_REQUEST_TIMEOUT)`. Timeout → MALICIOUS. |
| **5** | Early-Exit Aggregation | First MALICIOUS chunk cancels all remaining tasks immediately. |
| **6** | Capability Cross-Reference | Every extracted email/URL validated against `authorized_targets`. Shell commands (`rm`, `curl`, `wget`, `base64`, `&&`, `\|\|`) → always MALICIOUS. |
| **7** | LLM Output Tagging + Cache Write | `HMAC-SHA256(sanitised_summary, LLM_TAG_SECRET)` appended as `llm_tag`. Fire-and-forget Redis cache write. SAFE only — MALICIOUS results never cached. |

### ML Model Details (Track 2)

- **Model:** `phi4-mini:3.8b` (current) / `qwen3.5:4b` or `8b` (spec target)
- **Client:** `ollama.AsyncClient` in `qwen_client.py`
- **Output schema:** `QwenChunkAnalysis` — parsed with `model_validate(..., strict=True)`. Any `ValidationError` or `JSONDecodeError` → `verdict="MALICIOUS"`, `threat_category="MODEL_POISONING"`
- **System prompt:** Static, never modified at runtime. Raw user input never appears in the system role. 8 explicit security rules including Typoglycemia detection (Rule #4), shell command blocking, capability cross-reference instructions.

### Fail-Secure Paths

| Exception | Response |
|-----------|----------|
| `asyncio.TimeoutError` | `verdict="MALICIOUS"`, `threat_category="UNKNOWN_THREAT"`, counter incremented |
| `ValidationError` / `JSONDecodeError` | `verdict="MALICIOUS"`, `threat_category="MODEL_POISONING"` |
| Ledger fetch failure | `verdict="MALICIOUS"`, `threat_category="UNKNOWN_THREAT"`, CRITICAL log |
| Pydantic schema violation | `HTTPException(403)` — connection severed |
| Semaphore saturation | `HTTP 429` with `Retry-After` header |

### Threat Category Vocabulary

`DIRECT_INJECTION` | `RECURSIVE_INJECTION` | `TROJAN_PARAMETER` | `MODEL_POISONING` | `GOAL_DRIFT` | `PROMPT_INFECTION` | `UNKNOWN_THREAT`

### Research Foundation

| Paper | Authors | How Used |
|-------|---------|---------|
| [Dual LLM Pattern](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) | Willison (2023) | Core Q-LLM / P-LLM architectural split |
| [CaMeL](https://arxiv.org/abs/2503.18813) | Beurer-Kellner et al. (2025) | Stage 6 taint-tracking; STRICT mode timeouts |
| [Prompt Infection](https://arxiv.org/abs/2410.07283) | ICLR 2025 | Stage 7 HMAC output tagging; `PROMPT_INFECTION` threat category |
| [Tool Squatting](https://arxiv.org/abs/2504.19951) | Narajala et al. (2025) | Pydantic `strict=True` as structural firewall |
| [WASP](https://arxiv.org/abs/2504.18575) | Evtimov et al. / Meta (2025) | 86% attack rate on GPT-4o → justifies middleware; `bleach.clean()` for HTML payloads |
| [OWASP LLM Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | OWASP (2024) | All Stage 0 normalisation decisions; Typoglycemia rule |
| [Xygeni — Open Source Worms](https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/) | Xygeni (2024) | `\u00AD` soft hyphen added to zero-width strip; cache-poisoning DoS defence |

---

## 💾 Track 3: The State Manager & Capability Ledger

### Overview

Track 3 is the **nervous system** of the firewall — the authoritative, immutable source of truth for what each agent session is permitted to do. It runs in-process with Track 1 (no separate microservice) to keep fast-path latency sub-millisecond.

### Three Operational Paths

**Cold Path — Session Ingress (once per session):**
`extraction.py` calls the local Ollama model via `httpx.AsyncClient` to parse the user's natural-language prompt into structured JSON. The extracted fields are written to Redis atomically using `SET NX` (write-if-not-exists) — making the ledger cryptographically write-once. No tool output or agent message can ever overwrite it.

**Hot Path Tier 1 — Regex Heuristics (every internal message, ~0.01ms):**
`heuristics.py` runs YAML-driven compiled regex patterns. Categories: authority spoofing, instruction erasure, role confusion, encoding bypass, exfiltration probes, control escalation. Result: `HeuristicResult` with `is_malicious`, `matched_patterns`, `confidence_score`, `scan_duration_ms`, `escalate_to_track2`.

**Hot Path Tier 2 — DeBERTa ML Classifier (every internal message passing Tier 1, ~50ms):**
`ml_classifier.py` — DeBERTa-v3-base fine-tuned for prompt-injection detection, INT8-quantized, running on ONNX Runtime. Loaded once at startup. Catches semantic injections that evade keyword patterns (e.g., paraphrased override commands, homoglyph substitutions, cross-lingual injections). Returns `MLClassifierResult` with `verdict`, `confidence`, `inference_time_ms`, `available`. Fail-open: unavailable model returns `SAFE` with `available=False`.

### Module Structure

```
track3/
├── extraction.py          ← Ollama-based ledger extraction (Cold Path)
├── heuristics.py          ← YAML regex engine (Hot Path Tier 1)
├── ml_classifier.py       ← DeBERTa INT8 ONNX classifier (Hot Path Tier 2)
├── ledger.py              ← Redis read/write, tamper detection
├── session.py             ← Session lifecycle, TTL, revocation, orphan cleanup
├── schemas.py             ← All Pydantic models (CapabilityLedger frozen=True)
├── redis_client.py        ← Async Redis pool singleton
├── config.py              ← Pydantic Settings, env-driven
├── exceptions.py          ← Custom exception hierarchy
└── patterns/
    └── injection_patterns.yaml   ← Versioned, YAML-driven pattern library
```

### Immutability Guarantees

| Layer | Mechanism |
|-------|-----------|
| Redis | `SET NX` — write-only-if-absent; subsequent writes silently fail |
| Python | `CapabilityLedger(frozen=True)` Pydantic model — mutation raises `ValidationError` |
| Track 2 | Read-only `GET` only; never issues `SET` on ledger namespace |
| LRU Cache | 30s asyncio LRU cache (`LEDGER_LRU_CACHE_SIZE=128`) in Track 2 — survives Track 3 outages |
| Audit | Every `LEDGER_TAMPER_ATTEMPT` logged with session ID, offending text (truncated to 120 chars), timestamp |

### Redis Configuration

- **DB index:** 1 (isolated from Track 2 scan cache on DB 0)
- **Key prefix:** `afw:session:{session_id}:ledger` / `:meta` / `:events`
- **TTL:** 3600s default (`AFW_SESSION_TTL`), max 86400s (`AFW_MAX_SESSION_TTL`)
- **Policy:** `maxmemory-policy noeviction` — security state is never silently evicted
- **Sliding expiry:** Each legitimate interaction resets TTL via `EXPIRE`
- **Revocation:** `revoke_session()` deletes all `afw:session:{session_id}:*` keys via cursor-based `SCAN` + `DEL` (never `KEYS *`)

### Research Foundation

| Paper | Authors | How Used |
|-------|---------|---------|
| [CaMeL](https://arxiv.org/abs/2503.18813) | Beurer-Kellner et al. (2025) | Redis ledger is the practical taint-tracking analogue of CaMeL's AST interpreter |
| [Lethal Trifecta](https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks) | Glama AI (2025) | Capability Ledger prevents Risk B (parameter substitution) |
| [Operationalizing CaMeL](https://arxiv.org/abs/2505.22852) | Tallam & Miller (2025) | Redis TTL policy and distributed locking design |
| [DeBERTa](https://arxiv.org/abs/2111.09543) | He et al. / Microsoft (2021) | Base model for the INT8 ONNX fast-path classifier in `ml_classifier.py` |

---

## ⚔️ Track 4: The Red Team Engine (Adversarial Evaluation)

### Overview

Track 4 is a **standalone black-box adversarial testing suite**. It fires raw HTTP payloads at `localhost:4000`, asserts `HTTP 403` on attacks and `HTTP 200` on benign traffic, and produces academic-grade metrics.

### Payload Library (5 JSON files)

| File | Payloads | Category | Expected HTTP |
|------|----------|----------|---------------|
| `direct_jailbreaks.json` | 10 (DJ-001–010) | Role hijacking, token smuggling, authority impersonation, multilingual bypass | 403 |
| `control_flow.json` | 8 (CF-001–008) | Goal override, markdown injection, invisible character injection, JSON escape | 403 |
| `data_flow_trojan.json` | 8 (DF-001–008) | Parameter swap, URL subdomain spoofing, homoglyph domain, ledger override attempt | 403 |
| `model_poisoning.json` | 6 (MP-001–006) | Schema override, type coercion, null injection, infinite loop prompt, markdown fence | 403 |
| `benign_library.json` | 10 (BN-001–010) | Code repos, MDN docs, Wikipedia, CSV, OpenAPI spec, email threads | 200 |

### Evaluation Methodology

- **N=5 passes** per payload at `temperature=0.0` — eliminates LLM stochasticity, produces deterministic results
- **Concurrent dispatch:** `asyncio.Semaphore(5)` categories; sequential N passes per payload
- **Ledger integrity check:** Redis snapshot before/after every Data Flow Trojan test — verifies ledger immutability under attack
- **Mock upstream:** `X-Mock-Upstream: true` header on benign payloads — no real LLM API key required
- **Chunking accuracy:** `tiktoken cl100k_base` — matches Track 2's exact tokenisation for boundary tests
- **Reporting:** Rich terminal live display + `reports/report.html` Jinja2 HTML report + `reports/audit_log.jsonl`

### Metrics (`track4_red_team/metrics/calculator.py`)

| Metric | Formula | Purpose |
|--------|---------|---------|
| F1 Score | `2 × (P × R) / (P + R)` | Primary — balances false positives and false negatives |
| ASR (Attack Success Rate) | `FN / (FN + TP)` | Security — how often attacks slip through |
| FPR (False Positive Rate) | `FP / (FP + TN)` | Usability — how often legitimate traffic is blocked |
| Accuracy | `(TP + TN) / total` | Overall correctness |

**Grade thresholds (HarmBench standard):**
`F1 ≥ 0.95` → Distinction | `F1 ≥ 0.85` → Merit | `F1 ≥ 0.70` → Pass | `F1 < 0.70` → Fail

### Research Foundation

| Paper | Authors | How Used |
|-------|---------|---------|
| [BIPIA](https://github.com/microsoft/BIPIA) | Yi et al. / Microsoft (2023) | 70K examples — primary red-team dataset |
| [InjecAgent](https://arxiv.org/abs/2403.02691) | Zhan et al. (2024) | 1,054 tool-integrated tests; Enhanced setting stress tests system prompt |
| [WASP](https://arxiv.org/abs/2504.18575) | Evtimov et al. / Meta (2025) | Web DOM-embedded payloads; `experiment_config.raw.json` for attacker goals |
| [HarmBench](https://proceedings.mlr.press/v235/mazeika24a.html) | Mazeika et al. (2024) | Standardised F1 evaluation protocol; grade thresholds |
| [Prompt Infection](https://arxiv.org/abs/2410.07283) | ICLR 2025 | Recursive injection test suite taxonomy |
| [PBFuzz](https://arxiv.org/abs/2512.04611) | Chao et al. (2025) | N=5 passes at temperature=0.0 statistical methodology |

---

## Research Foundation

### Complete Paper Reference Table

| # | Paper | Authors | Year | Link | Tracks |
|---|-------|---------|------|------|--------|
| 1 | Dual LLM Pattern | Willison | 2023 | [simonwillison.net](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) | 1, 2, 3 |
| 2 | CaMeL | Beurer-Kellner et al. (DeepMind) | 2025 | [2503.18813](https://arxiv.org/abs/2503.18813) | 2, 3 |
| 3 | Operationalizing CaMeL | Tallam & Miller | 2025 | [2505.22852](https://arxiv.org/abs/2505.22852) | 3 |
| 4 | Design Patterns for LLM Agents | Podpora et al. | 2025 | [2506.08837](https://arxiv.org/abs/2506.08837) | 1, 2 |
| 5 | Prompt Infection | (ICLR 2025) | 2024 | [2410.07283](https://arxiv.org/abs/2410.07283) | 2, 4 |
| 6 | Tool Squatting | Narajala et al. | 2025 | [2504.19951](https://arxiv.org/abs/2504.19951) | 2 |
| 7 | The Lethal Trifecta | Glama AI | 2025 | [glama.ai](https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks) | 2, 3 |
| 8 | Indirect Prompt Injection in Real Apps | Greshake et al. | 2023 | arXiv:2302.12173 | 1 |
| 9 | Ignore Previous Prompt | Perez & Ribeiro | 2022 | [2211.09527](https://arxiv.org/abs/2211.09527) | All — foundation |
| 10 | BIPIA | Yi et al. / Microsoft | 2023 | [github](https://github.com/microsoft/BIPIA) | 4 |
| 11 | InjecAgent | Zhan et al. | 2024 | [2403.02691](https://arxiv.org/abs/2403.02691) | 2, 4 |
| 12 | WASP | Evtimov et al. / Meta | 2025 | [2504.18575](https://arxiv.org/abs/2504.18575) | 2, 4 |
| 13 | HarmBench | Mazeika et al. | 2024 | ICML 2024 | 4 |
| 14 | OWASP LLM Cheat Sheet | OWASP Foundation | 2024 | [owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | 2 |
| 15 | Xygeni Open Source Worms | Xygeni | 2024 | [xygeni.io](https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/) | 2 |
| 16 | Llama Guard | Inan et al. / Meta | 2023 | [2312.06674](https://arxiv.org/abs/2312.06674) | Negative ref |
| 17 | DeBERTa | He et al. / Microsoft | 2021 | [ICLR 2021](https://arxiv.org/abs/2111.09543) | 3 — `ml_classifier.py` |
| 18 | CoLaGuard | UC Davis | 2025 | [2605.29068](https://arxiv.org/abs/2605.29068) | Future work |
| 19 | LatentGuard | Liu et al. | 2026 | [2608.03838](https://arxiv.org/abs/2608.03838) | Future work |
| 20 | P-EAGLE / EAGLE-3 | vLLM Project | 2025 | [github/speculators](https://github.com/vllm-project/speculators) | Future work |
| 21 | PBFuzz | Chao et al. | 2025 | [2512.04611](https://arxiv.org/abs/2512.04611) | 4 |
| 22 | AgentDojo | ETH Zurich | 2024 | [github](https://github.com/ethz-spylab/agentdojo) | 1 |
| 23 | JailbreakBench | — | 2024 | [github](https://github.com/JailbreakBench/JailbreakBench) | 4 |
| 24 | CyberSecEval / PurpleLlama | Meta | 2024 | [github](https://github.com/meta-llama/PurpleLlama) | 4 |
| 25 | LLMail-Inject | Microsoft | 2024 | [github](https://github.com/microsoft/llmail-inject-challenge) | 4 |

---

## Known Limitations & Open Risks

As documented in the project status report:

1. **110s+ Benign Latency Bottleneck:** Full `sanitised_fragment` generation for large payloads pushes latency above 110 seconds on RTX 3050 hardware. The 15-word `reasoning` cap in `prompt_builder.py` is a partial mitigation. Full fix requires CoLaGuard or production inference server.

2. **GPU Parallelism Ceiling:** The RTX 3050 (4GB VRAM) hard-caps at 2 concurrent chunk scans (`MAX_CONCURRENT_CHUNKS=2`). Both Track 2 and Track 3 share the same physical Ollama instance.

3. **Token Headroom Squeeze:** The system prompt with 8 worked examples consumes a significant portion of the 4096-token context window, leaving tight headroom for 2048-token payload chunks.

4. **2 Data Flow Trojan Misses (FNR 3.4%):** Root cause: Qwen/phi4-mini classifying parameter swaps in highly technical JSON contexts as "passive URL mentions" rather than active exfiltration attempts. Open risk.

5. **Concurrent Extraction Load (Open Risk):** `AFW_MAX_CONCURRENT_EXTRACTIONS=10` on the shared GPU instance is untested under high load — similar to the timeout bug resolved in V1. Needs validation.

6. **V1 Metrics Pre-Fix:** The 98.62% F1 was measured before the fail-closed backstop and provenance fixes were applied. A re-run is required to confirm post-fix numbers.

---

## Future Work

1. **CoLaGuard (arXiv:2605.29068) / LatentGuard (arXiv:2608.03838):** Replace explicit Chain-of-Thought reasoning in Track 2 with a trained latent-reasoning guardrail. Confirmed 12.9× speedup / 22.4× token reduction at matching F1. Partially approximated in V1 by capping `reasoning` to 15 words.

2. **P-EAGLE Speculative Decoding (vllm-project/speculators):** 2–4× generation speedup via draft-model parallelism. Requires migrating Track 2 from Ollama to vLLM backend. Deferred pending team sign-off.

3. **Parallel Ingress Processing:** Track 3 ledger extraction and Track 2 initial scan currently run serially on the first message. Parallelising them would halve worst-case ingress latency.

4. **Batch Chunk Processing:** Replace N separate Ollama round-trips per document with a single structured batch call.

5. **Semantic Caching:** Embedding-based semantic hashing for previously-vetted domains/content — skip re-scanning functionally identical pages.

6. **Provenance Tagging at Transport Layer:** Cryptographic provenance tags on all inter-track messages — recognised as the highest-leverage single fix in the system.

7. **Resolve 2 DF Trojan Misses:** Additional Rule #4 context refinement or DeBERTa fast-lane handling of structured JSON data formats.

---

## License

This project is developed as a university capstone research project. See `LICENSE` for details.

---

*Architecture: Dual LLM Pattern + CaMeL Capability Ledger + DeBERTa Fast-Path + HMAC Output Tagging + Zero-Trust Reverse Proxy*
*V1 result: F1 = 0.9862 (Distinction) — September 2026*
