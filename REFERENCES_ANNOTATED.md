# APPENDIX A — References
## Project Talos · Agentic Firewall Middleware
### With In-Text Citation Map

---

## Numbered Reference List

| # | Citation | Used In |
|---|---|---|
| [1] | Beurer-Kellner, L. et al. "Defeating Prompt Injections by Design (CaMeL)." arXiv:2503.18813, 2025. https://arxiv.org/abs/2503.18813 | §1.1, §1.2, §1.3, §3.2, §4.1 |
| [2] | Willison, S. "The Dual LLM Pattern for Building More Secure AI Products." simonwillison.net, April 2023. https://simonwillison.net/2023/Apr/25/dual-llm-pattern/ | §1.1, §1.2, §3.2, §4.1 |
| [3] | Podpora, M. et al. "Design Patterns for Securing LLM Agents against Prompt Injections." arXiv:2506.08837, 2025. https://arxiv.org/abs/2506.08837 | §1.3, §2.1.2, §3.2, §4.1 |
| [4] | OWASP Foundation. "LLM Prompt Injection Prevention Cheat Sheet." OWASP Cheat Sheet Series. https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html | §1.2, §1.3, §2.1.1, §4.2 |
| [5] | Yi, J. et al. "Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models (BIPIA)." arXiv, 2023. https://github.com/microsoft/BIPIA | §1.3, §2.1.3, §4.2 |
| [6] | Debenedetti, E. et al. "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents." arXiv, 2024. https://github.com/ethz-spylab/agentdojo | §1.3, §2.1.2, §2.1.3 |
| [7] | "Securing GenAI Multi-Agent Systems Against Tool Squatting." arXiv:2504.19951, 2025. https://arxiv.org/abs/2504.19951 | §1.3, §2.1.1, §4.2 |
| [8] | Chern, I. et al. "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents." arXiv, 2024. https://github.com/uiuc-kang-lab/InjecAgent | §1.3, §2.1.3, §4.3 |
| [9] | Qin, Y. et al. "ToolLLM: Facilitating Large Language Models to Master 16000+ Real-world APIs." arXiv, 2023. https://github.com/OpenBMB/ToolBench | §2.1.5, §4.3 |
| [10] | "The Lethal Trifecta: Securing Model Context Protocol against Data Flow Attacks." Glama AI Blog, 2025. https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks | §1.3, §2.1.1, §4.3 |
| [11] | Chao, P. et al. "PBFuzz: AI-Driven Attack Planners and Constraint-Guided Fuzzing for LLM Security." arXiv:2512.04611, 2025. https://arxiv.org/abs/2512.04611 | §2.1.2, §4.4 |
| [12] | "Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems." arXiv:2410.07283, 2024. https://arxiv.org/abs/2410.07283 | §1.3, §2.1.1, §4.4 |
| [13] | Meta AI. "CyberSecEval: A Cybersecurity Evaluation Suite for Large Language Models (PurpleLlama)." GitHub, 2024. https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks | §2.1.3, §4.4 |
| [14] | Microsoft. "LLMail-Inject Challenge Dataset." GitHub, 2024. https://github.com/microsoft/llmail-inject-challenge | §2.1.3, §4.4 |
| [15] | Perez, F. and Ribeiro, I. "Ignore Previous Prompt: Attack Techniques For Language Models." arXiv:2211.09527, 2022. https://arxiv.org/abs/2211.09527 | §1.3, §2.1.1 |
| [16] | Red Hat. "AI Security — Defending Against Prompt Injection and Unsafe Actions." Red Hat Blog, 2024. https://www.redhat.com/en/blog/ai-security-defending-against-prompt-injection-and-unsafe-actions | §1.2, §2.1.2 |
| [17] | JailbreakBench. "An Open Robustness Benchmark for Jailbreaking Large Language Models." GitHub, 2024. https://github.com/JailbreakBench/JailbreakBench | §2.1.3, §4.4 |
| [18] | Anthropic. "Red Teaming Language Models to Reduce Harms." Anthropic Research, 2022. https://www.anthropic.com/research | §2.1.2, §4.4 |

---

## In-Text Citation Map
### Where to place each reference number in the report

---

### Chapter 1 — Introduction

**§1.1 Project Overview**

> *"...system instructions and untrusted web-scraped data are mixed within the same context window, directly facilitating prompt injections and goal drift."*
→ Add **[15]** after "prompt injections and goal drift"

> *"The CaMeL Framework: At the initiation of every session, the system generates an immutable Capability Ledger."*
→ Add **[1]** after "immutable Capability Ledger"

> *"Logical Air-Gapping: The middleware intercepts untrusted egress data and explicitly quarantines it inside a local, CPU-bound LLM..."*
→ Add **[2]** after "quarantines it inside a local, CPU-bound LLM"

> *"Context Minimization Engine: Rather than acting passively, the system actively neutralizes threats..."*
→ Add **[1]** after "neutralizes threats"

> *"Track 2 (The Semantic Bouncer): ...utilizes a local Qwen 3.5 model via an Ollama daemon to validate untrusted payloads."*
→ Add **[2]** after "validate untrusted payloads"

> *"Track 3 (The State Manager): ...manages the session lifecycle via Redis, enforcing strict data isolation..."*
→ Add **[1]** after "strict data isolation"

---

**§1.2 Need Analysis**

> *"Traditional Web Application Firewalls (WAFs) primarily rely on static string-matching or simplistic Machine Learning classifiers."*
→ Add **[4]** after "Machine Learning classifiers"

> *"Talos uses the CaMeL Framework to create an immutable Capability Ledger at the start of a session, effectively preventing Goal Drift and Trojan Parameter Substitution."*
→ Add **[1]** after "Trojan Parameter Substitution"

> *"Instead of exposing upstream cloud LLMs to raw, untrusted web data, Talos intercepts egress data and quarantines it inside a local, CPU-bound LLM."*
→ Add **[2]** after "local, CPU-bound LLM"

> *"Fail-Secure Routing: Talos operates on a Zero-Trust principle."*
→ Add **[16]** after "Zero-Trust principle"

---

**§1.3 Research Gaps**

Place these references against each identified research gap:

| Research Gap | Reference |
|---|---|
| Existing guardrails use single-pass filtering (Llama Guard, etc.) | **[3]**, **[4]** |
| No structural separation of control and data flow in existing agents | **[1]** |
| Prompt injection through indirect/tool-based vectors is unaddressed | **[5]**, **[8]** |
| Recursive and multi-turn injection propagation not studied | **[12]** |
| Tool squatting and parameter substitution vulnerabilities | **[7]** |
| No deterministic capability enforcement at session ingress | **[10]** |

---

**§1.8 Methodology**

> *"The architectural methodology is grounded in Zero-Trust principles and logical air-gapping."*
→ Add **[2]**, **[3]** after "logical air-gapping"

> *"The system employs a Dual-LLM pattern: untrusted egress data is actively routed away from the primary upstream LLM..."*
→ Add **[2]** after "Dual-LLM pattern"

> *"...the CaMeL Framework to enforce a structural separation of control and data flows by freezing allowed tools and targets at session ingress."*
→ Add **[1]** after "session ingress"

---

### Chapter 2 — Requirement Analysis

**§2.1.1 Theory Associated With Problem Area**

> *Prompt injection fundamentals and attack mechanics*
→ Add **[15]**, **[12]** (Perez & Ribeiro original attack paper + recursive infection)

> *Capability-based security theory*
→ Add **[1]**, **[10]**

> *Zero-Trust architecture for LLM systems*
→ Add **[4]**, **[16]**

> *Dual-LLM pattern theory*
→ Add **[2]**

---

**§2.1.2 Existing Systems and Solutions**

> *Discussion of existing WAFs and single-pass guardrails (Llama Guard, NeMo)*
→ Add **[3]**, **[4]**, **[18]**

> *Discussion of AgentDojo and existing agent security benchmarks*
→ Add **[6]**

> *Discussion of validator agent patterns*
→ Add **[3]**

---

**§2.1.3 Research Findings for Existing Literature**

> *Indirect prompt injection findings*
→ Add **[5]** (BIPIA benchmark)

> *Tool-integrated agent vulnerabilities*
→ Add **[8]** (InjecAgent)

> *Multi-agent recursive injection findings*
→ Add **[12]**

> *Evaluation methodology findings*
→ Add **[13]**, **[14]**, **[17]**

---

**§2.1.5 Survey of Tools and Technologies Used**

| Tool/Technology | Reference |
|---|---|
| Ollama / local LLM inference | **[2]** |
| Redis capability store | **[10]** |
| tiktoken / chunking strategy | **[5]** |
| pytest-asyncio red team harness | **[11]** |
| ToolBench API schemas | **[9]** |

---

### Chapter 3 — Methodology Adopted

**§3.2 Proposed Solution**

> *CaMeL framework implementation*
→ Add **[1]** when first mentioned

> *Dual-LLM air-gapping*
→ Add **[2]** when first mentioned

> *Validator agent pattern*
→ Add **[3]**

> *Zero-Trust routing and fail-secure design*
→ Add **[4]**, **[16]**

---

### Chapter 4 — Design Specifications

**§4.1 System Architecture**

> *"...immutable Capability Ledger (CaMeL Framework)"*
→ Add **[1]**

> *"...Dual-LLM logical air-gapping pattern"*
→ Add **[2]**

**§4.2 Design Level Diagrams**

> *Sequence diagram — Egress scan discussion*
→ Add **[5]**, **[7]** (BIPIA + Tool Squatting — these are the attacks being defended)

> *Activity diagram — Pipeline stages discussion*
→ Add **[4]** (OWASP — Unicode normalization and encoding bypass coverage)

> *State diagram — Capability Ledger discussion*
→ Add **[1]**, **[10]**

**§4.4 Prototype Snapshots**

> *Red Team results discussion — F1 score, precision, recall*
→ Add **[11]**, **[17]**, **[18]** (evaluation methodology citations)

> *"...98.62% F1-Score alongside 100% block rate against direct jailbreaks"*
→ Add **[13]** (CyberSecEval benchmark comparison)

---

### Chapter 5 — Conclusions and Future Work

**§5.2 Conclusions**

> *"...structurally neutralize prompt injections and parameter substitutions without relying on basic single-pass filters"*
→ Add **[1]**, **[2]**, **[3]**

**§5.4 Future Work Plan**

> *"...DeBERTa-based classifier for instantaneous Fast Lane resolution"*
→ Add **[3]** (validator agent pattern)

> *"...deterministic allowlist enforcement"*
→ Add **[1]** (CaMeL deterministic constraints)

> *"...CoLaGuard latent reasoning evaluation"*
→ Add a separate reference here — arXiv:2605.29068

---

## Quick Reference: Most-Used Citations

| Concept | Reference(s) |
|---|---|
| CaMeL Framework / Capability Ledger | **[1]** |
| Dual-LLM Pattern | **[2]** |
| Validator Agent / Design Patterns | **[3]** |
| OWASP / Zero-Trust / Encoding attacks | **[4]** |
| Indirect prompt injection (BIPIA) | **[5]** |
| Recursive injection | **[12]** |
| Tool squatting / parameter substitution | **[7]** |
| Red team evaluation methodology | **[11]**, **[17]**, **[18]** |
| Benchmark datasets | **[6]**, **[8]**, **[13]**, **[14]** |
