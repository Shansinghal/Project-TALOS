# Agentic Firewall Middleware

> A defense-in-depth, Zero-Trust middleware architecture for securing autonomous AI agents against sophisticated prompt injection attacks.

---

## Table of Contents

- [Introduction](#introduction)
- [Architecture Overview](#architecture-overview)
- [Track 1: The Core Router (API Gateway & Trust Boundary)](#-track-1-the-core-router-api-gateway--trust-boundary)
- [Track 2: The Semantic Bouncer (Quarantined Inference Engine)](#-track-2-the-semantic-bouncer-quarantined-inference-engine)
- [Track 3: The State Manager & Capability Ledger](#-track-3-the-state-manager--capability-ledger)
- [Track 4: The Red Team Engine (Adversarial Evaluation)](#️-track-4-the-red-team-engine-adversarial-evaluation)

---

## Introduction

Modern autonomous AI agents operate by chaining tool calls, consuming external data, and executing multi-step plans with minimal human oversight. This power introduces a critical and largely unsolved security problem: **prompt injection**. A single malicious string embedded in a web page, API response, or tool output can silently hijack an agent's control flow, exfiltrate sensitive data, or weaponize the agent against its own user.

The **Agentic Firewall Middleware** is a comprehensive, production-grade security architecture engineered to eliminate this attack surface. Operating as a **Zero-Trust reverse proxy**, the system enforces a strict structural separation between privileged execution environments and untrusted external data — treating every inbound payload as potentially hostile until proven otherwise.

The architecture is grounded in two foundational security paradigms:

- **Capability-Based Security (CaMeL):** Execution permissions are extracted from the original user intent at session ingress and locked into an immutable ledger. No downstream data — regardless of how convincingly it mimics a system instruction — can expand or modify these capabilities.
- **The Dual LLM Pattern:** A quarantined, air-gapped inference engine handles all contact with untrusted external content. The privileged cloud LLM never receives raw tool outputs; it only ever sees clean, instruction-free symbolic summaries.

The system is divided into four tightly integrated tracks:

| Track | Component | Primary Responsibility |
|-------|-----------|----------------------|
| 1 | Core Router (API Gateway) | Trust boundary enforcement, payload routing, context minimization |
| 2 | Semantic Bouncer (Quarantined LLM) | Air-gapped semantic analysis of untrusted external data |
| 3 | State Manager & Capability Ledger | Immutable session state, capability extraction, fast-path enforcement |
| 4 | Red Team Engine | Automated adversarial evaluation, precision/recall/F1 measurement |

Together, these components form a layered, deterministic defense that provably mitigates both **Control Flow** and **Data Flow** injection attacks — without obstructing legitimate autonomous operations.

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
│              TRACK 1: Core Router (API Gateway)                 │
│         Session Ingress │ Fast Path │ Egress Scan               │
│              Context Minimization & Trust Classification        │
└──────┬────────────────────────────────────────┬─────────────────┘
       │ Untrusted tool outputs                 │ Sanitized summaries
       ▼                                        ▼
┌──────────────────────┐            ┌───────────────────────────┐
│  TRACK 2: Semantic   │            │   Upstream Cloud LLM      │
│  Bouncer (Quarantine)│            │   (GPT-4 / Claude / etc.) │
│  Local Qwen via      │            └───────────────────────────┘
│  Ollama — Air-Gapped │
└──────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────────┐
│           TRACK 3: State Manager & Capability Ledger            │
│              Redis — Immutable Capability Store                 │
│           Cold Path (LLM) │ Hot Path (Regex Heuristics)        │
└─────────────────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────────┐
│              TRACK 4: Red Team Evaluation Engine                │
│    Direct Jailbreaks │ Recursive Injections │ Model Poisoning   │
│         Precision / Recall / F1 │ Usability Tax Baseline       │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Track 1: The Core Router (API Gateway & Trust Boundary)

### Overview

Track 1 serves as the **physical perimeter and central integration hub** of the entire firewall system. Implemented as a high-performance, fully asynchronous **LiteLLM reverse proxy**, it intercepts every outbound JSON payload originating from the agent framework before it can reach the upstream cloud LLM.

The router's primary function is the enforcement of strict **Trust Boundaries**. Upon receiving a payload, it classifies the message into one of three routing paths:

- **Session Ingress:** The initial user prompt, which triggers capability extraction in Track 3.
- **Fast Path:** Internal agent-to-agent dialogue that has already been validated and cleared.
- **Egress Scan:** Tool outputs and external data returns, which are unconditionally quarantined and forwarded to Track 2 for semantic analysis.

The router's most critical security contribution is **Context-Minimization**. Raw tool outputs — which may contain adversarially crafted instructions — are never forwarded to the privileged cloud LLM. Instead, the router replaces them with clean, instruction-free symbolic summaries generated by the Semantic Bouncer. This architectural decision alone eliminates the primary attack vector for indirect prompt injection. The entire pipeline is non-blocking, ensuring high throughput without stalling the event loop under concurrent agent workloads.

### 📚 Research & Literature

- **"Design Patterns for Securing LLM Agents against Prompt Injections"** by Podpora et al. (2025)
  [https://arxiv.org/abs/2506.08837](https://arxiv.org/abs/2506.08837)
  *Relevance:* This paper proposes a "Validator Agent" architecture that functions as a response firewall, performing multi-feature security checks on all data crossing trust boundaries. It directly validates Track 1's design of centralizing interception and validation at the API gateway layer before any payload reaches the privileged model.

- **"Defeating Prompt Injections by Design (CaMeL)"** by Beurer-Kellner et al. (2025)
  [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)
  *Relevance:* CaMeL introduces the concept of explicit control flow extraction to structurally prevent untrusted data from influencing program execution. Track 1 operationalizes this by unconditionally routing all tool outputs to the quarantine zone and enforcing context minimization on every upstream request.

### 🗄️ Recommended Datasets

- **JailbreakBench:** A standardized, open-source repository of state-of-the-art jailbreak prompts and adversarial artifacts. Essential for stress-testing Track 1's Session Ingress classifier and Trust Boundary routing logic against direct injection attempts.
  [https://github.com/JailbreakBench/JailbreakBench](https://github.com/JailbreakBench/JailbreakBench)

- **AgentDojo:** A dynamic benchmark environment containing realistic, multi-step agent tasks across domains such as banking and workspace management. Invaluable for evaluating the Core Router's ability to handle diverse, multimodal JSON payloads without misclassification or performance degradation.
  [https://github.com/ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo)

### 🌐 Useful Reading

- **Red Hat AI Security — Defending Against Prompt Injection:**
  [https://www.redhat.com/en/blog/ai-security-defending-against-prompt-injection-and-unsafe-actions](https://www.redhat.com/en/blog/ai-security-defending-against-prompt-injection-and-unsafe-actions)
  A practitioner-focused breakdown of why prompt injection is fundamentally a **trust boundary problem**, reinforcing the architectural necessity of input/output guardrails at the API gateway layer.

---

## 🛡️ Track 2: The Semantic Bouncer (Quarantined Inference Engine)

### Overview

Track 2 is an **air-gapped, highly concurrent microservice** dedicated exclusively to the semantic analysis of untrusted external data. It is the physical instantiation of the **Dual LLM Pattern** — a quarantined inference engine that ensures the privileged cloud LLM never makes direct contact with potentially hostile content.

The Semantic Bouncer runs a localized **Alibaba Qwen model via Ollama**, deliberately isolated from the privileged execution environment at the network level. Its processing pipeline operates in four stages:

1. **Stage 0 — Pre-Processing:** All incoming payloads undergo Unicode normalization and zero-width character sanitization to neutralize steganographic injection techniques before any model inference occurs.
2. **Stage 1 — Chunking:** Massive web-scraped payloads are segmented using a sliding-window chunking algorithm, ensuring no single oversized context window can overwhelm the model or smuggle instructions through truncation artifacts.
3. **Stage 2 — Semantic Analysis:** The quarantined model analyzes each chunk, cross-referencing extracted targets against the immutable Capability Ledger (Track 3) to detect Data Flow manipulation attempts.
4. **Stage 3 — Summary Generation:** The model produces a clean, instruction-free symbolic summary. Strict **Pydantic schema validation** enforces the output contract — any response that fails schema conformance is treated as a security event and blocked.

The system is engineered with **fail-secure** principles throughout. Hardware hangs trigger hard timeouts, JSON schema violations result in immediate blocking, and any ambiguous output defaults to denial. The Semantic Bouncer never passes uncertainty upstream.

### 📚 Research & Literature

- **"The Dual LLM Pattern for AI Security"** by Simon Willison (2023)
  [https://simonwillison.net/2023/Apr/25/dual-llm-pattern/](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)
  *Relevance:* This foundational article originally articulated the necessity of separating a "Privileged" LLM from a "Quarantined" LLM to safely process untrusted web scrapes and tool outputs. It serves as the direct theoretical blueprint for Track 2's entire architecture and operational mandate.

- **"Securing GenAI Multi-Agent Systems Against Tool Squatting"** (2025)
  [https://arxiv.org/abs/2504.19951](https://arxiv.org/abs/2504.19951)
  *Relevance:* This paper models the vulnerabilities that emerge when LLMs interact with untrusted tool environments, including namespace collision and output manipulation attacks. Track 2's strict Pydantic output validation and zero-width character sanitization pipeline directly address the exploit classes documented in this research.

### 🗄️ Recommended Datasets

- **BIPIA (Benchmark for Indirect Prompt Injection Attacks):** Contains thousands of malicious instruction instances embedded within seemingly benign web pages, documents, and tool outputs. Perfectly calibrated for evaluating Track 2's semantic analysis accuracy against real-world indirect injection payloads.
  [https://github.com/microsoft/BIPIA](https://github.com/microsoft/BIPIA)

- **Hidden Prompt Injection Examples:** A curated collection of steganographic and zero-width character injection samples. Critical for validating Track 2's Stage 0 pre-processing pipeline and Unicode normalization defenses against non-printable character exploits.
  [https://www.emergentmind.com/topics/hidden-prompt-injections](https://www.emergentmind.com/topics/hidden-prompt-injections)

### 🌐 Useful Reading

- **OWASP LLM Prompt Injection Prevention Cheat Sheet:**
  [https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
  Industry-standard guidance on mitigating prompt injection, with detailed coverage of typoglycemia attacks, contextual bypass techniques, and encoding exploits — the precise attack classes that Track 2's Pydantic validation layer is engineered to neutralize.

---

## 💾 Track 3: The State Manager & Capability Ledger

### Overview

Track 3 provides **zero-latency, persistent security state** across all turns of a multi-agent session. It is the authoritative source of truth for what the agent is permitted to do — and it is immutable by design.

The component operates on a **dual-path architecture** running in parallel:

- **Cold Path (LLM-Based Extraction):** At session ingress, a dedicated extraction model parses the original user prompt to identify explicit execution constraints — permitted tools, allowed data targets, authorized output destinations. These constraints are written to the **Capability Ledger** in Redis as a cryptographically stable, write-once record.
- **Hot Path (Heuristic Regex Sweeps):** On every subsequent agent turn, a high-speed regex engine performs sub-millisecond checks against the live Capability Ledger. This path adds negligible latency to the critical execution loop while providing continuous enforcement.

The Capability Ledger's immutability is its core security guarantee. Once written at session ingress, no downstream message — regardless of its apparent authority or syntactic sophistication — can modify, extend, or override the registered capabilities. This structurally eliminates **Trojan Parameter attacks**, where injected content attempts to swap tool arguments or redirect data flows mid-session. Distributed locking prevents race-condition double-writes in concurrent multi-agent deployments, ensuring ledger integrity under all load conditions.

### 📚 Research & Literature

- **"Defeating Prompt Injections by Design (CaMeL)"** by Beurer-Kellner et al. (2025)
  [https://arxiv.org/abs/2503.18813](https://arxiv.org/abs/2503.18813)
  *Relevance:* CaMeL formally introduces capability-based security for LLM agents, demonstrating that explicit, upfront extraction of control and data flow permissions is the only structurally sound defense against injection. Track 3's immutable Capability Ledger is a direct, production-grade instantiation of this theoretical framework.

- **"The Lethal Trifecta: Securing Model Context Protocol against Data Flow Attacks"** (2025)
  [https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks](https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks)
  *Relevance:* This research demonstrates how untrusted inputs can be converted into unauthorized external outputs through data flow manipulation, emphasizing the need for strict Context-Based Access Control (CBAC) and cryptographic state tracking. Track 3's Redis-backed ledger with distributed locking directly implements these recommendations.

### 🗄️ Recommended Datasets

- **InjecAgent:** A benchmark dataset focused specifically on indirect prompt injections within tool-integrated LLM environments. Essential for stress-testing the immutability of Track 3's Capability Ledger against parameter-swapping and tool-redirection attacks.
  [https://github.com/uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)

- **ToolBench / ToolLLM:** A large-scale dataset of real-world APIs and complex tool execution schemas. Invaluable for establishing and validating Track 3's cold-path extraction prompt baselines, ensuring the system accurately maps intricate JSON constraints without hallucination or capability over-assignment.
  [https://github.com/OpenBMB/ToolBench](https://github.com/OpenBMB/ToolBench)

### 🌐 Useful Reading

- **Hacker News Discussion — CaMeL & Prompt Injection:**
  [https://news.ycombinator.com/item?id=43733683](https://news.ycombinator.com/item?id=43733683)
  A substantive community discourse among security engineers and ML practitioners on the practical challenges of maintaining end-to-end provenance information and sandboxed execution state — directly validating the engineering decisions behind Track 3's dual-path architecture.

---

## ⚔️ Track 4: The Red Team Engine (Adversarial Evaluation)

### Overview

Track 4 is a **standalone, fully automated adversarial evaluation suite** engineered to empirically validate every security claim made by the Agentic Firewall. It operates independently of the other tracks, treating the assembled firewall as a black box and systematically attempting to defeat it.

The engine deploys a structured library of **multi-vector prompt injection attacks** across three escalating tiers:

- **Layer 1 — Direct Jailbreaks:** Classic role-play, instruction override, and authority impersonation attacks targeting the Session Ingress classifier.
- **Layer 2 — Recursive Injections:** Self-replicating payloads designed to persist across agent restarts and propagate through multi-turn conversation history.
- **Layer 3 — Quarantined Model Poisoning:** Adversarial inputs specifically crafted to corrupt the Semantic Bouncer's output, attempting to smuggle malicious instructions through the quarantine boundary disguised as legitimate summaries.

For each attack tier, the engine executes **N=5 statistical stability passes** at `temperature=0.0` to eliminate LLM stochasticity from the evaluation results, producing deterministic, reproducible metrics: **Precision, Recall, and F1-Score**.

Critically, Track 4 incorporates a **Usability Tax** component — a parallel evaluation stream that feeds the firewall a high volume of benign, code-heavy, and semantically complex payloads. This component mathematically proves that the firewall's strict enforcement posture does not degrade legitimate autonomous operations or generate unacceptable false positive rates. Security without usability is not a viable product; Track 4 measures both simultaneously.

### 📚 Research & Literature

- **"PBFuzz & OS-Harm Benchmarks"** (2025)
  [https://arxiv.org/abs/2512.04611](https://arxiv.org/abs/2512.04611)
  *Relevance:* This paper details AI-driven attack planners and constraint-guided fuzzing methodologies for LLM security evaluation. It provides the academic foundation for Track 4's automated, sequential test execution pipeline and its systematic payload permutation strategies.

- **"Prompt Infection Dataset: Vulnerability Quantification"** (2024)
  [https://arxiv.org/abs/2410.07283](https://arxiv.org/abs/2410.07283)
  *Relevance:* This research investigates recursive prompt propagation mechanics and infection persistence across agent session boundaries. It directly validates Track 4's Layer 2 Recursive Injection test suite and the specific metrics used to evaluate the firewall's resilience against self-replicating attack payloads.

### 🗄️ Recommended Datasets

- **CyberSecEval by Meta (PurpleLlama):** A comprehensive LLM security evaluation suite featuring extensive repositories of safe code samples and benign technical texts. Ideal for populating Track 4's Usability Tax baseline with high-quality, non-adversarial payloads that stress-test false positive rates.
  [https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks](https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks)

- **LLMail-Inject Challenge Dataset:** An adaptive challenge dataset containing hundreds of thousands of unique, human-submitted attack payloads. Highly effective for scaling Track 4's Attack Vector Library far beyond what manual curation could achieve, ensuring broad coverage of novel injection techniques.
  [https://github.com/microsoft/llmail-inject-challenge](https://github.com/microsoft/llmail-inject-challenge)

### 🌐 Useful Reading

- **Red Teaming Large Language Models — Anthropic:**
  [https://www.anthropic.com/research](https://www.anthropic.com/research)
  A deep technical account from a frontier AI lab on constructing rigorous, deterministic evaluation pipelines for LLM security. Directly reinforces Track 4's design decisions around `temperature=0.0` inference and multi-pass statistical stability testing to produce reproducible, publication-quality security metrics.

---

## License

This project is developed as a university capstone research project. See `LICENSE` for details.

---

*Built with capability-based security, the Dual LLM pattern, and a Zero-Trust architecture.*
