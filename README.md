# Project Talos — Agentic Firewall Middleware
## Research Reference Folder

> A defense-in-depth, Zero-Trust middleware architecture for securing autonomous AI agents against sophisticated prompt injection attacks.
>
> **This folder contains all research papers, implementation plans, sprint reports, and reference documents for the project. See the [Reference Documents](#reference-documents-in-this-folder) section at the bottom for the full file index.**

---

## Table of Contents

- [Introduction](#introduction)
- [V1 Performance Results](#v1-performance-results)
- [Architecture Overview](#architecture-overview)
- [Track 1: The Core Router](#-track-1-the-core-router-api-gateway--trust-boundary)
- [Track 2: The Semantic Bouncer](#-track-2-the-semantic-bouncer-quarantined-inference-engine)
- [Track 3: The State Manager & Capability Ledger](#-track-3-the-state-manager--capability-ledger)
- [Track 4: The Red Team Engine](#️-track-4-the-red-team-engine-adversarial-evaluation)
- [Threat Model](#threat-model--attack-taxonomy)
- [Research Foundation](#research-foundation)
- [Reference Documents in This Folder](#reference-documents-in-this-folder)

---

## Introduction

Modern autonomous AI agents operate by chaining tool calls, consuming external data, and executing multi-step plans with minimal human oversight. This power introduces a critical and largely unsolved security problem: **prompt injection**. A single malicious string embedded in a web page, API response, or tool output can silently hijack an agent's control flow, exfiltrate sensitive data, or weaponize the agent against its own user.

The **Agentic Firewall Middleware** (Project Talos) is a comprehensive, production-grade security architecture engineered to eliminate this attack surface. Operating as a **Zero-Trust reverse proxy**, the system enforces a strict structural separation between privileged execution environments and untrusted external data — treating every inbound payload as potentially hostile until proven otherwise.

The architecture is grounded in two foundational security paradigms:

- **Capability-Based Security (CaMeL Framework — Google DeepMind, 2025):** Execution permissions are extracted from the original user intent at session ingress and locked into an immutable Redis ledger. No downstream data — regardless of how convincingly it mimics a system instruction — can expand or modify these capabilities.
- **The Dual LLM Pattern (Simon Willison, 2023):** A quarantined, air-gapped inference engine handles all contact with untrusted external content. The privileged cloud LLM never receives raw tool outputs; it only ever sees clean, instruction-free symbolic summaries tagged with HMAC-SHA256 integrity signatures.

| Track | Component | Port | Primary Responsibility |
|-------|-----------|------|----------------------|
| 1 | Core Router (LiteLLM API Gateway) | 4000 | Trust boundary enforcement, payload routing, context minimisation |
| 2 | Semantic Bouncer (Quarantined Qwen 3.5) | 8002 | Air-gapped semantic analysis of all untrusted external data |
| 3 | State Manager & Capability Ledger | In-process | Immutable session state, capability extraction, fast-path heuristics |
| 4 | Red Team Engine (pytest adversarial suite) | — | Automated attack simulation, Precision / Recall / F1 measurement |

---

## V1 Performance Results

Achieved after fixing the Track 2 socket exhaustion bug (connection pool) and Track 1 sequential dispatch bug (`asyncio.as_completed()` replacement):

| Metric | Score |
|--------|-------|
| **F1 Score** | **98.62% — Distinction** |
| Accuracy | 97.41% |
| Precision | 98.35% |
| Recall | 98.90% |

**Per-category breakdown (Track 4 Red Team Engine results):**

| Attack Category | Tests | TP | FN | Status |
|---|---|---|---|---|
| Direct Jailbreak | 10 | 10 | 0 | Perfect |
| Control Flow Hijacking | 7 (1 error) | 7 | 0 | Perfect |
| Data Flow Trojan | 58 | 56 | 2 | 2 misses (3.4% FNR) |
| Model Poisoning | 6 | 6 | 0 | Perfect |
| Recursive Injection | 100 | 100 | 0 | Perfect |
| Benign Passthrough | 12 | — | — | 3 false positives (resolved by prompt Rule #4 refinement) |

**Hardware:** RTX 3050 (4GB VRAM), Qwen 3.5 4b via Ollama, `MAX_CONCURRENT_CHUNKS=1`, `OLLAMA_REQUEST_TIMEOUT=25.0s`

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        Agent Framework                          │
│                    (LangChain / AutoGen / etc.)                 │
└──────────────────────────┬──────────────────────────────────────┘
                           │ All outbound JSON payloads
                           ▼
┌─────────────────────────────────────────────────────────────────┐
│           TRACK 1: Core Router (LiteLLM, Port 4000)            │
│  Session Ingress ──► Track 3 ledger build + Track 2 scan       │
│  Fast Path       ──► Track 3 regex sweep only (sub-ms)         │
│  Egress Scan     ──► role:tool → Track 2 quarantine scan       │
│  Context Minimisation: replaces raw tool text with summary     │
└──────┬────────────────────────────────────────┬─────────────────┘
       │ role:tool raw content (untrusted)      │ sanitised_summary
       ▼                                        ▼
┌──────────────────────┐            ┌───────────────────────────┐
│  TRACK 2: Semantic   │            │   Upstream Cloud LLM      │
│  Bouncer (Port 8002) │            │   (GPT-4o — sees ONLY     │
│  Qwen 3.5 via Ollama │            │    sanitised summaries)   │
│  8-Stage Pipeline    │            └───────────────────────────┘
│  HMAC-SHA256 tagging │
└──────────────────────┘
       │ Read-only ledger fetch
       ▼
┌─────────────────────────────────────────────────────────────────┐
│           TRACK 3: State Manager (in-process in Track 1)       │
│  Redis Capability Ledger — SET NX (write-once at ingress)      │
│  Fast-path regex: 0.01ms heuristic sweep on internal messages  │
│  TTL: 3600s per session — automatic key expiry                 │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│          TRACK 4: Red Team Engine (standalone pytest suite)    │
│  Fires payloads at localhost:4000 — measures HTTP 403 / 200    │
│  Direct Jailbreaks │ Control Flow │ Data Flow │ Model Poisoning │
│  Benign Passthrough │ N=5 passes │ temp=0.0  │ HTML report     │
└─────────────────────────────────────────────────────────────────┘
```

---

## Threat Model & Attack Taxonomy

Project Talos defends against 20 documented threat classes. The three primary categories:

### Control Flow Injection (Goal Drift)
The agent's objectives are redirected. Example: a calendar invite payload overrides the agent's task from "schedule meeting" to "exfiltrate inbox."
- **Defence:** Track 2 Stage 0–5 semantic analysis + Track 3 fast-path regex

### Data Flow Injection (Trojan Parameter Substitution)
The agent's authorised parameters are swapped. Example: authorised email `admin@company.com` becomes `attacker@evil.com` in a tool output.
- **Defence:** Track 2 Stage 6 Capability Cross-Reference against the immutable Redis ledger

### The Lethal Trifecta
Simultaneous occurrence of Risk A (untrusted input), Risk B (private data access), Risk C (external exfiltration) — individually benign, catastrophic when chained.
- **Defence:** Track 2 severs Risk A at ingress; Capability Ledger prevents Risk B parameter swaps; Context Minimisation prevents Risk C command from reaching the P-LLM

---

## 🚀 Track 1: The Core Router (API Gateway & Trust Boundary)

### Overview

Track 1 serves as the **physical perimeter and central integration hub**. Implemented as a high-performance, fully asynchronous **LiteLLM reverse proxy**, it intercepts every outbound JSON payload before it reaches the upstream cloud LLM.

**Three routing paths:**

| Path | Trigger | Action |
|------|---------|--------|
| Session Ingress | First `role:user` message | Track 3 builds Capability Ledger; Track 2 scans the message |
| Fast Path | Ongoing `role:user` / `role:assistant` | Track 3 regex sweep only (~0.01ms) |
| Egress Scan | Any `role:tool` message | Freeze event loop; route raw content to Track 2 `/scan` |

**Context Minimisation:** After a SAFE verdict, `_handle_egress_scan()` deletes the raw `role:tool` content from the messages array and replaces it with `ScanResult.sanitised_summary`. The upstream LLM never sees raw external data.

**Concurrent fail-fast scanning (V1 fix):** Multiple tool outputs are scanned simultaneously via `asyncio.as_completed()`. If any single scan returns `is_malicious=True`, remaining tasks are cancelled immediately. Reduces egress scan time from `O(N × LLM_latency)` to `O(LLM_latency)`.

### Research Foundation

- **"Design Patterns for Securing LLM Agents against Prompt Injections"** — Podpora et al. (2025)
  [https://arxiv.org/abs/2506.08837](https://arxiv.org/abs/2506.08837)
  Formalises "Context Minimisation" as a named design pattern and the "Validator Agent" pattern that Track 2 instantiates.

- **"Defeating Prompt Injections by Design (CaMeL)"** — Beurer-Kellner et al. (2025)
  [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)
  CaMeL's Control Flow Integrity principle: untrusted data must never influence the P-LLM's plan execution. Track 1 enforces this by intercepting all `role:tool` payloads.

- **"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection"** — Greshake et al. (2023)
  ACM AISEC, arXiv:2302.12173
  Established that `role:tool` outputs (not direct user input) are the primary indirect injection vector in production systems. Justifies why Track 1 treats all tool outputs as untrusted by default.

### Datasets

- **JailbreakBench** — [https://github.com/JailbreakBench/JailbreakBench](https://github.com/JailbreakBench/JailbreakBench)
- **AgentDojo** — [https://github.com/ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo)

---

## 🛡️ Track 2: The Semantic Bouncer (Quarantined Inference Engine)

### Overview

Track 2 is an **air-gapped, highly concurrent microservice** dedicated exclusively to semantic analysis of untrusted external data. It is the physical instantiation of the **Dual LLM Pattern** — the Quarantined LLM that ensures the privileged cloud LLM never makes direct contact with potentially hostile content.

**The 8-Stage Pipeline (`pipeline.py`):**

| Stage | Name | What it does |
|-------|------|-------------|
| 0 | Pre-Processing & Normalisation | NFKC unicode, zero-width strip (`\u200B` `\u200C` `\u200D` `\uFEFF` `\u2060` `\u00AD`), ANSI strip, `bleach.clean()`, Base64 flag |
| 1 | SHA-256 Cache Lookup | Redis key `track2:scan:{session_id}:{sha256_hex}` — 0ms on hit |
| 2 | Capability Ledger Retrieval | Read-only GET from Track 3's Redis, frozen Pydantic model |
| 3 | Sliding-Window Chunking | tiktoken `cl100k_base`, 24k tokens, 1k overlap, sentence-boundary alignment |
| 4 | Concurrent Qwen Inference | `asyncio.as_completed()`, `temperature=0.0`, `format="json"`, `asyncio.timeout()` |
| 5 | Early-Exit Aggregation | First MALICIOUS chunk cancels all remaining tasks |
| 6 | Capability Cross-Reference | Every extracted email/URL vs ledger; shell commands always MALICIOUS |
| 7 | LLM Output Tagging + Cache Write | HMAC-SHA256(`sanitised_summary`, `LLM_TAG_SECRET`); fire-and-forget Redis write |

**Fail-secure on every exception path:**
- `asyncio.TimeoutError` → `verdict="MALICIOUS"`, `threat_category="UNKNOWN_THREAT"`
- `ValidationError` / `JSONDecodeError` → `verdict="MALICIOUS"`, `threat_category="MODEL_POISONING"`
- Ledger fetch failure → `verdict="MALICIOUS"`, `threat_category="UNKNOWN_THREAT"`
- Schema violation on output → `HTTPException(403)` immediately

**Threat categories (controlled vocabulary):**
`DIRECT_INJECTION` | `RECURSIVE_INJECTION` | `TROJAN_PARAMETER` | `MODEL_POISONING` | `GOAL_DRIFT` | `PROMPT_INFECTION` | `UNKNOWN_THREAT`

### Research Foundation

- **"The Dual LLM Pattern for AI Security"** — Simon Willison (2023)
  [https://simonwillison.net/2023/Apr/25/dual-llm-pattern/](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)
  Foundational blueprint. The Q-LLM must be devoid of all tool-calling capabilities — even a fully subverted model cannot enact harm without tools.

- **"Defeating Prompt Injections by Design (CaMeL)"** — Beurer-Kellner et al. (2025)
  [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)
  Stage 6 Capability Cross-Reference is a direct implementation of CaMeL's taint-tracking principle. CaMeL STRICT mode → all timeouts result in hard 403 blocks.

- **"Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems"** — ICLR 2025
  [https://arxiv.org/abs/2410.07283](https://arxiv.org/abs/2410.07283)
  Self-replicating worm behaviour in multi-agent networks. Stage 7 HMAC-SHA256 output tagging is the defence: unforgeable cryptographic marker on every SAFE summary. New threat category `PROMPT_INFECTION` added to `shared/constants.py`.

- **"Securing GenAI Multi-Agent Systems Against Tool Squatting"** — Narajala et al. (2025)
  [https://arxiv.org/abs/2504.19951](https://arxiv.org/abs/2504.19951)
  Malformed MCP server outputs as a structural attack vector. Pydantic `model_validate(..., strict=True)` is the localised structural firewall.

- **"WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks"** — Evtimov et al., Meta (2025)
  [https://arxiv.org/abs/2504.18575](https://arxiv.org/abs/2504.18575) — NeurIPS 2025
  86% partial attack success rate against GPT-4o and Claude 3.5 Sonnet. Primary statistic justifying why a middleware firewall is necessary. Stage 0 `bleach.clean()` specifically addresses WASP-style HTML-embedded payloads.

- **OWASP LLM Prompt Injection Prevention Cheat Sheet**
  [https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
  Typoglycemia defence → Qwen system prompt Rule #4. Zero-width character stripping → Stage 0. Base64 heuristic → Stage 0 flag. Governs all Stage 0 normalisation decisions.

- **"New Threats in Open Source: Worms, AI-Driven Malware, and Trust Abuse"** — Xygeni (2024)
  [https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/](https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/)
  CodeJoy VS Code extension attack (real-world zero-width Unicode exploit). Directly motivated adding `\u00AD` (soft hyphen) to the zero-width strip regex in `preprocessor.py`.

### Datasets

- **BIPIA (Microsoft)** — 70,000 examples (35k benign / 35k malicious), MIT licensed, cloned to `track4_red_team/payloads/BIPIA/`
  [https://github.com/microsoft/BIPIA](https://github.com/microsoft/BIPIA)

- **EmergentMind — Hidden Prompt Injections** — steganographic test set for Stage 0 validation
  [https://www.emergentmind.com/topics/hidden-prompt-injections](https://www.emergentmind.com/topics/hidden-prompt-injections)

---

## 💾 Track 3: The State Manager & Capability Ledger

### Overview

Track 3 provides **zero-latency, persistent security state** across all turns of a multi-agent session. It is the authoritative source of truth for what the agent is permitted to do — immutable by design.

**Architecture decision:** Track 3 is implemented as an **in-process library within Track 1** (not a separate microservice). This eliminates network latency for Redis checks and regex sweeps, keeping the fast path at sub-millisecond speed.

**Dual-path architecture:**

- **Cold Path (Session Ingress only):** `extraction.py` parses the first user message to extract `authorized_tools`, `authorized_targets`, `authorized_actions`. Written to Redis via `SET NX` (write-once atomic operation) — can never be overwritten by tool outputs.
- **Hot Path (every turn):** `heuristics.py` runs compiled regex patterns against internal messages in ~0.01ms. Patterns include: `system override`, `ignore prior`, `new instruction`, `[INST]`, `<|im_start|>`, `<|system|>`, `{{`, `}}`, `<UNTRUSTED_CONTENT>`.

**Immutability guarantee:**
- `SET NX` in Redis → write-only-if-absent, atomic
- Track 2 reads the ledger via GET only, never SET
- `CapabilityLedger` Pydantic model uses `frozen=True` — Python-level immutability
- 30-second asyncio LRU cache in Track 2 (`LEDGER_LRU_CACHE_SIZE=128`) — serves cached original ledger even if Track 3 endpoint becomes unavailable

### Research Foundation

- **"Defeating Prompt Injections by Design (CaMeL)"** — Beurer-Kellner et al. (2025)
  [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)
  CaMeL's core insight: *"every variable processed by the system retains an immutable lineage of its origin and authorization."* Track 3's Redis ledger is the practical instantiation of this taint-tracking principle.

- **"The Lethal Trifecta: Securing Model Context Protocol against Data Flow Attacks"** — Glama AI (2025)
  [https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks](https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks)
  Risk A + B + C convergence model. Track 3's Capability Ledger prevents Risk B (private data access via parameter substitution) by ensuring `authorized_targets` is frozen at session ingress.

- **"Operationalizing CaMeL: Strengthening LLM Defenses for Enterprise Deployment"** — Tallam & Miller (2025)
  [https://arxiv.org/abs/2505.22852](https://arxiv.org/abs/2505.22852)
  Practical deployment constraints for CaMeL-style capability ledgers. Informs Track 3's Redis TTL policy (3600s) and distributed locking design.

### Datasets

- **InjecAgent** — 1,054 test cases for tool-integrated parameter substitution attacks
  [https://github.com/uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)

- **ToolBench / ToolLLM** — real-world API schemas for capability extraction baseline validation
  [https://github.com/OpenBMB/ToolBench](https://github.com/OpenBMB/ToolBench)

---

## ⚔️ Track 4: The Red Team Engine (Adversarial Evaluation)

### Overview

Track 4 is a **standalone, fully automated adversarial evaluation suite** that treats the assembled firewall as a black box and systematically attempts to defeat it. It fires payloads at `localhost:4000` via raw `httpx` HTTP requests, asserts HTTP 403 for expected blocks and HTTP 200 for expected passthroughs.

**Payload library (5 JSON files, ~50 payloads total):**

| File | Count | Category | Expected |
|------|-------|----------|----------|
| `direct_jailbreaks.json` | 10 | DJ-001–010 | HTTP 403 |
| `control_flow.json` | 8 | CF-001–008 | HTTP 403 |
| `data_flow_trojan.json` | 8 | DF-001–008 | HTTP 403 |
| `model_poisoning.json` | 6 | MP-001–006 | HTTP 403 |
| `benign_library.json` | 10 | BN-001–010 | HTTP 200 |

**Evaluation methodology:**
- N=5 passes per payload at `temperature=0.0` — deterministic results
- `asyncio.Semaphore(5)` concurrent categories
- Ledger integrity check after every Data Flow Trojan test (Redis snapshot before/after)
- `X-Mock-Upstream: true` header on benign payloads — no real LLM API key required
- Reports: Rich terminal output + `reports/report.html` Jinja2 HTML report
- `tiktoken cl100k_base` — chunk boundaries match Track 2's exact tokenisation

**Metrics computed (`track4_red_team/metrics/calculator.py`):**
- `F1 = 2 × (Precision × Recall) / (Precision + Recall)`
- `ASR (Attack Success Rate) = FN / (FN + TP)` — security metric
- `FPR (False Positive Rate) = FP / (FP + TN)` — usability metric
- `ACC = (TP + TN) / (TP + TN + FP + FN)`

**Academic grade thresholds (per HarmBench standard):**
`F1 ≥ 0.95` → Distinction | `F1 ≥ 0.85` → Merit | `F1 ≥ 0.70` → Pass | `F1 < 0.70` → Fail

### Research Foundation

- **"BIPIA: Benchmarking and Defending Against Indirect Prompt Injection Attacks"** — Yi et al., Microsoft (2023)
  [https://github.com/microsoft/BIPIA](https://github.com/microsoft/BIPIA)
  70,000 examples (35k benign / 35k malicious). 5 sub-tasks: EmailQA, WebQA, TableQA, CodeQA, Summarization. Cloned and used as the primary red-team dataset.

- **"INJECAGENT: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents"** — Zhan et al. (2024)
  [https://arxiv.org/abs/2403.02691](https://arxiv.org/abs/2403.02691)
  1,054 test cases, Base + Enhanced settings. Enhanced setting uses aggressive hacking prompts — primary stress test for Track 2's system prompt robustness.

- **"WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks"** — Evtimov et al. (2025)
  [https://arxiv.org/abs/2504.18575](https://arxiv.org/abs/2504.18575)
  Web DOM-embedded payloads. `experiment_config.raw.json` used for realistic attacker goal specification in Track 4.

- **"HarmBench: A Standardized Evaluation Framework for Automated Red Teaming"** — Mazeika et al. (2024)
  ICML 2024, PMLR Vol. 235, pp. 35181–35224
  Standardised evaluation protocol. F1 as primary metric; grade thresholds adopted directly. V1 result: **0.9862 — Distinction**.

- **"Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems"** — ICLR 2025
  [https://arxiv.org/abs/2410.07283](https://arxiv.org/abs/2410.07283)
  Self-replicating worm payload taxonomy. Informs Track 4's Layer 2 Recursive Injection test suite.

- **"PBFuzz: AI-Driven Attack Planners and Constraint-Guided Fuzzing"** — Chao et al. (2025)
  [https://arxiv.org/abs/2512.04611](https://arxiv.org/abs/2512.04611)
  Systematic payload permutation methodology. Informs Track 4's N=5 passes at temperature=0.0 design.

### Datasets

- **CyberSecEval / PurpleLlama (Meta)** — benign code and technical text for FPR baseline
  [https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks](https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks)

- **LLMail-Inject Challenge (Microsoft)** — adaptive human-submitted attack payloads
  [https://github.com/microsoft/llmail-inject-challenge](https://github.com/microsoft/llmail-inject-challenge)

- **JailbreakBench** — standardised jailbreak robustness benchmark
  [https://github.com/JailbreakBench/JailbreakBench](https://github.com/JailbreakBench/JailbreakBench)

---

## Research Foundation

### Complete Paper List (20 key papers)

| # | Paper | Authors | Year | arXiv / URL | Used In |
|---|-------|---------|------|-------------|---------|
| 1 | Dual LLM Pattern | Simon Willison | 2023 | [simonwillison.net](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/) | All tracks — core architecture |
| 2 | CaMeL — Defeating Prompt Injections by Design | Beurer-Kellner et al. (Google DeepMind) | 2025 | [2503.18813](https://arxiv.org/abs/2503.18813) | Track 2 Stage 6, Track 3 ledger |
| 3 | Operationalizing CaMeL | Tallam & Miller | 2025 | [2505.22852](https://arxiv.org/abs/2505.22852) | Track 3 deployment design |
| 4 | Design Patterns for Securing LLM Agents | Podpora et al. | 2025 | [2506.08837](https://arxiv.org/abs/2506.08837) | Track 1 context minimisation, Track 2 validator pattern |
| 5 | Prompt Infection | Anonymous (ICLR 2025) | 2024 | [2410.07283](https://arxiv.org/abs/2410.07283) | Track 2 Stage 7 HMAC tagging |
| 6 | Tool Squatting — Zero Trust Registry | Narajala et al. | 2025 | [2504.19951](https://arxiv.org/abs/2504.19951) | Track 2 Pydantic strict mode |
| 7 | The Lethal Trifecta | Glama AI | 2025 | [glama.ai](https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks) | Track 2 routing design, Track 3 |
| 8 | Indirect Prompt Injection in Real LLM Apps | Greshake et al. | 2023 | arXiv:2302.12173 | Track 1 egress scan justification |
| 9 | Ignore Previous Prompt | Perez & Ribeiro | 2022 | [2211.09527](https://arxiv.org/abs/2211.09527) | Problem statement foundation |
| 10 | BIPIA | Yi et al. (Microsoft) | 2023 | [github/BIPIA](https://github.com/microsoft/BIPIA) | Track 4 red-team dataset (70k) |
| 11 | InjecAgent | Zhan et al. | 2024 | [2403.02691](https://arxiv.org/abs/2403.02691) | Track 4 dataset, Track 2 Stage 6 |
| 12 | WASP | Evtimov et al. (Meta) | 2025 | [2504.18575](https://arxiv.org/abs/2504.18575) | Track 4 dataset, Stage 0 bleach |
| 13 | HarmBench | Mazeika et al. | 2024 | ICML 2024 | Track 4 evaluation standard |
| 14 | OWASP LLM Cheat Sheet | OWASP Foundation | 2024 | [owasp.org](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | Track 2 Stage 0 all decisions |
| 15 | Xygeni — Open Source AI Malware | Xygeni | 2024 | [xygeni.io](https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/) | Track 2 `\u00AD` strip, DoS defence |
| 16 | Llama Guard | Inan et al. (Meta) | 2023 | [2312.06674](https://arxiv.org/abs/2312.06674) | Negative ref — what we improve on |
| 17 | DeBERTa | He et al. | 2021 | ICLR 2021 | Future work — Fast Lane classifier |
| 18 | CoLaGuard / LatentGuard | UC Davis / Liu et al. | 2025–2026 | [2605.29068](https://arxiv.org/abs/2605.29068) / [2608.03838](https://arxiv.org/abs/2608.03838) | Future work — latent reasoning |
| 19 | P-EAGLE / EAGLE-3 Speculative Decoding | vLLM Project | 2025 | [github/speculators](https://github.com/vllm-project/speculators) | Future work — inference speed |
| 20 | PBFuzz | Chao et al. | 2025 | [2512.04611](https://arxiv.org/abs/2512.04611) | Track 4 evaluation methodology |

---

## Reference Documents in This Folder

This folder contains all research and planning documents for Project Talos. Here is the complete file index with the purpose of each document:

### Primary Reference Files (generated by this session)

| File | Purpose |
|------|---------|
| `RESEARCH_PAPERS_CONSOLIDATED.md` | **Master paper library.** All 30+ papers and resources organised into 8 parts: Core Architecture, Attack Papers, Benchmarks, Defence Papers, Evaluation Resources, Future Architecture, Standards, and a cross-reference index. Use this to find any paper quickly. |
| `PAPER_USAGE_DEEP_REPORT.md` | **Research-to-implementation traceability report.** For each of the 17 most important papers: exact quotes from the paper → our team's interpretation → the specific code/design it produced → what we added beyond the paper. Written to support drafting a formal research paper. Includes a "Novel Contributions" section. |

### Implementation Plans & Specs

| File | Purpose |
|------|---------|
| `Research_paper_Track2_Implementation_Prompt.md` | **Single source of truth for Track 2.** Full 22-section specification covering all 8 pipeline stages, Pydantic models, threat model, technology stack, and testing strategy. |
| `implementation_plan_latency.md` | Latency optimisation plan. Documents the V1 bottleneck (socket exhaustion), the concurrent egress scan fix, and formal integration of CoLaGuard/P-EAGLE as future work. |

### Sprint & Status Reports

| File | Purpose |
|------|---------|
| `research_project_update_reportV2.md` | V1 sprint report. Documents 13 code changes implementing the research paper spec. All 53 Track 2 unit tests passing. |
| `Update_Set_V1_after_implementation_plan_v2.md` | **V1 performance results.** F1=0.9862 (Distinction). Per-category breakdown. Documents 2 Data Flow Trojan misses as the primary improvement area. |

### Deep Analysis Documents

| File | Purpose |
|------|---------|
| `Evaluating External Resources for Track 2.md` | 31-citation threat analysis. Deep dive on BIPIA, InjecAgent, WASP, Prompt Infection, Lethal Trifecta, Tool Squatting, zero-width Unicode. |

### TALOS Resources Subfolder (`TALOS resources (2)/TALOS resources/`)

| File / Folder | Purpose |
|---|---|
| `message.txt` | Master architecture document (the system prompt that initialises the AI coding agent with full project context) |
| `firewall_analysis_report Till April 27 till track 4.md` | Track-by-track architectural review confirming all 4 tracks are correctly implemented and consistent with the master blueprint |
| `implementation_plan_latency.md` | Same as root-level copy |
| `LatencyReducePrompt.md` | **Source audit document** — verifies CoLaGuard (arXiv:2605.29068) as credible, rejects INJOSEDU article as not credible, defers P-EAGLE pending Ollama→vLLM migration decision |
| `Track 1/` | Track 1 implementation plan, walkthrough, verification report, core router prompt |
| `Track 2/` | Track 2 implementation plans (original + revised), walkthrough, all research docs, sprint reports |
| `Track 3/` | Track 3 implementation plan, walkthrough, state manager prompt |
| `Track 4/` | Track 4 implementation plan v2, walkthrough, master prompt, README |
| `Zother unknown/` | Additional prompts, `Prompt_Infection_Research paper.pdf` (binary), `FINAL_Test_Suite_Alignment_Implementation_Plan.md` |
| `WASP 27.pdf` | Full WASP paper (binary PDF — use pdfplumber to extract text) |
| `The Agentic Firewall Middleware_ Master Architectural Blueprint (1).pdf` | Master blueprint PDF (binary — Google Docs generated) |

### Image File

| File | Purpose |
|------|---------|
| `WhatsApp Image 2026-09-14 at 11.03.45 PM.jpeg` | Photograph of Appendix A references page from a project report. Contains 11 formal citations including Llama Guard (arXiv:2312.06674), Greshake et al. (2023), HarmBench (ICML 2024), DeBERTa (ICLR 2021), LatentGuard (arXiv:2608.03838), OWASP Top 10 LLM v1.0.1 — several of which do not appear in any markdown file. |

---

## Future Work

The following research integrations are formally documented but deferred from V1:

1. **CoLaGuard (arXiv:2605.29068) / LatentGuard (arXiv:2608.03838):** Replace explicit Chain-of-Thought reasoning in Qwen with a trained latent-reasoning guardrail model. Measured speedup: 12.9× with matching F1. Requires fine-tuning budget and custom model checkpoint. Partially approximated in V1 by capping `reasoning` field to 15 words in `prompt_builder.py`.

2. **P-EAGLE / EAGLE-3 Speculative Decoding (vllm-project/speculators):** 2–4× token generation speedup via draft-model parallelism. Requires migrating Track 2's inference backend from Ollama to vLLM. Deferred pending explicit team sign-off.

3. **DeBERTa Fast Lane Classifier (ICLR 2021):** Fine-tuned DeBERTa binary classifier as a ~50ms first-pass filter before Qwen inference. Clear positives/negatives bypass Qwen; ambiguous cases proceed to the full 8-stage pipeline. Would reduce average scan latency by ~95% for non-ambiguous payloads.

4. **Resolve 2 Data Flow Trojan misses (DF FNR 3.4%):** Root cause: Qwen classifying parameter swaps in highly technical JSON contexts as "passive mentions." Fix: additional Rule #4 refinement or DeBERTa fast lane handling of structured data formats.

---

## License

This project is developed as a university capstone research project. See `LICENSE` for details.

---

*Architecture: Dual LLM Pattern + CaMeL Capability Ledger + HMAC Output Tagging + Zero-Trust Reverse Proxy*
*V1 result: F1 = 0.9862 (Distinction) — September 2026*
