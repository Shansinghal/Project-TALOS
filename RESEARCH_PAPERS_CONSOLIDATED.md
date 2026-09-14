# RESEARCH PAPERS CONSOLIDATED
## Project Talos — Agentic Firewall Middleware
### Complete Reference Library Extracted from All Project Files

**Compiled from:** All markdown files, implementation plans, sprint reports, and image (Appendix A references page) inside `research_paper_aindri/` and `TALOS resources (2)/TALOS resources/`
**PDF files present but not extractable:** WASP 27.pdf, Prompt_Infection_Research paper.pdf, agentic_firewall_workflow_19_AUG.pdf, project_talos_status_report_19_AUG_2.pdf, The Agentic Firewall Middleware_ Master Architectural Blueprint (1).pdf — all contain binary-compressed streams, text not extractable without a PDF parser.
**Image source:** `WhatsApp Image 2026-09-14 at 11.03.45 PM.jpeg` — photograph of Appendix A references page from a project report, containing 11 formal citations.

---

## HOW THIS DOCUMENT IS ORGANIZED

1. **Part A — Core Architecture Papers** (papers that directly shaped the system design)
2. **Part B — Prompt Injection Attack Papers** (foundational attack research)
3. **Part C — Benchmark & Evaluation Datasets** (papers behind BIPIA, InjecAgent, WASP, etc.)
4. **Part D — Defence Patterns & Guardrail Papers** (pattern libraries, guardrail models)
5. **Part E — Adversarial Evaluation Frameworks** (red team benchmarks)
6. **Part F — Future Architecture / Deferred Integrations** (cited but not yet implemented)
7. **Part G — Standards & Non-Academic References** (OWASP, blogs, GitHub repos)
8. **Part H — Source File Cross-Reference** (which file cited which paper)

---

## PART A — CORE ARCHITECTURE PAPERS

These are the papers that most directly shaped the Agentic Firewall's four-track design.

---

### A1. The Dual LLM Pattern
**Title:** The Dual LLM Pattern for Building More Secure AI Products
**Author:** Simon Willison
**Type:** Blog post / architectural pattern
**Year:** 2023
**URL:** https://simonwillison.net/2023/Apr/25/dual-llm-pattern/
**Used in:** Track 1, Track 2, Track 3, message.txt master blueprint

**What it says:**
The foundational architectural blueprint for the entire system. Willison proposes splitting any AI system into two distinct LLMs: a Privileged LLM (P-LLM) that has tool-calling authority and sees only trusted user input, and a Quarantined LLM (Q-LLM) that processes raw untrusted external data but has zero tool-calling capability. A deterministic Controller mediates between them, storing untrusted outputs in isolated variables before passing them to the Q-LLM. Even if the Q-LLM is fully subverted by a prompt injection, it cannot enact harm because it has no mechanism to call tools. This is the core principle behind Track 2 (The Semantic Bouncer).

**How Project Talos implements it:**
- Track 2 (port 8002) = the Quarantined LLM (Qwen 3.5 via Ollama, zero tool-calling capability)
- Track 1 (port 4000) = the Controller (LiteLLM proxy that intercepts egress and routes to Track 2)
- Upstream cloud LLM (GPT-4o) = the Privileged LLM (never sees raw tool output)
- Track 2's sanitised summary replaces raw tool text before the P-LLM sees it (Context Minimisation)

**Cited in project files:** REFERENCES_ANNOTATED.md [2], Research_paper_Track2_Implementation_Prompt.md §4.2, message.txt, Evaluating External Resources §2, firewall_analysis_report, Track2Report_after_fix_scan

---

### A2. CaMeL — Defeating Prompt Injections by Design
**Title:** Defeating Prompt Injections by Design (CaMeL — CApabilities for MachinE Learning)
**Authors:** Luca Beurer-Kellner et al. (Google DeepMind)
**Type:** Research paper
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2503.18813
**Also referenced via:** https://simonwillison.net/2025/Apr/11/camel/
**Used in:** Track 2 Stage 6 (Capability Cross-Reference), Track 3 (Redis Capability Ledger)

**What it says:**
CaMeL shifts the defensive posture from probabilistic AI screening to deterministic data-flow analysis and Control Flow Integrity (CFI). Every variable retains an immutable lineage of its origin and authorisation. The system translates the Privileged LLM's plan into a locked-down Python subset, executed via a custom AST interpreter that tracks the entire data-flow graph. Key contributions:
- **Capability Ledger:** Immutable session-ingress record of authorised tools, targets, and actions — extracted once from the trusted user query and never overwritten by tool outputs.
- **Taint tracking:** Every extracted parameter is validated against the Capability Ledger before any sanitised output is accepted.
- **STRICT mode:** All timeouts and ledger failures default to MALICIOUS, preventing boolean side-channel inference attacks (an attacker inducing a timeout to infer private data).
- **Exception side-channel mitigation:** If the Q-LLM raises an exception or times out, all subsequent state-changing tool calls are blocked.
- **Data flow chaining risk:** CaMeL identifies the weakness in basic Dual LLM: if the P-LLM asks the Q-LLM to extract "Bob's email," an attacker can embed the answer — so the Q-LLM's output itself becomes a poisoned parameter passed back to the P-LLM.

**How Project Talos implements it:**
- Track 3 builds the immutable Capability Ledger at Session Ingress (Redis key `afw:session:{session_id}:ledger`)
- Track 2 Stage 2 reads the ledger read-only; Stage 6 cross-references every extracted target against it
- Any unrecognised email, URL, or shell command → flip to MALICIOUS, `threat_category="TROJAN_PARAMETER"`
- All timeouts → hard MALICIOUS verdict (CaMeL STRICT mode) — never fail-open
- `asyncio.timeout(OLLAMA_REQUEST_TIMEOUT)` + fail-secure HTTPException(403) enforces this

**Cited in project files:** REFERENCES_ANNOTATED.md [1], Research_paper_Track2_Implementation_Prompt.md §4.2, Evaluating External Resources §2 (extensive), message.txt, Track2Report_after_fix_scan, firewall_analysis_report

---

### A3. Operationalizing CaMeL
**Title:** Operationalizing CaMeL: Strengthening LLM Defenses for Enterprise Deployment
**Authors:** K. Tallam and E. Miller
**Type:** Research paper
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2505.22852
**Source:** WhatsApp Image Appendix A [7]

**What it says:**
Extends the CaMeL framework from the research prototype to enterprise deployment constraints. Addresses practical implementation concerns including how to enforce capability ledgers at scale, latency tradeoffs, and integration with existing enterprise security infrastructure.

**How Project Talos references it:**
Cited in the formal references appendix (image). Complements A2 (CaMeL) as a practical deployment guide.

---

### A4. Design Patterns for Securing LLM Agents against Prompt Injections
**Title:** Design Patterns for Securing LLM Agents against Prompt Injections
**Authors:** M. Podpora et al.
**Type:** Research paper
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2506.08837
**Also referenced via:** https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/
**Used in:** Track 2 Context Minimisation, Track 1 router design

**What it says:**
Formalises a catalogue of security design patterns for LLM-based agent systems. Key patterns relevant to Project Talos:
- **Validator Agent Pattern:** A secondary LLM that validates outputs of the primary LLM before they are acted on — maps directly to Track 2's role.
- **Context Minimisation:** Replacing raw tool output with a structured summary before it enters the privileged LLM's context window — exactly what Track 2's `sanitised_summary` achieves.
- **Structural Isolation:** Hard process/network boundaries between the trusted agent and the untrusted data processor.
- Discusses existing guardrails (Llama Guard, NeMo) as single-pass filters and identifies them as insufficient for indirect injection threats.

**How Project Talos implements it:**
- Track 2's entire pipeline is the Validator Agent Pattern applied at the egress boundary
- Context Minimisation: Track 1 deletes raw `role:tool` content and replaces with Track 2's `sanitised_summary`
- Future work: DeBERTa-based classifier for Fast Lane resolution

**Cited in project files:** REFERENCES_ANNOTATED.md [3], Research_paper_Track2_Implementation_Prompt.md §4.2, message.txt

---

### A5. The Lethal Trifecta
**Title:** Mitigating Agentic Data Exfiltration in MCP Architectures with the Lethal Trifecta
**Organisation:** Glama AI Research
**Type:** Technical blog / research post
**Year:** 2025
**URL:** https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks
**Used in:** Track 2 threat model, Track 1 context-aware routing

**What it says:**
Defines the "Lethal Trifecta" — a three-capability convergence that makes agentic systems catastrophically vulnerable:
- **Risk A — Untrusted Input:** Agent reads passive malicious payload (calendar invite, web scrape)
- **Risk B — Private Data Access:** Payload forces agent to invoke privileged read tools (Email.read_inbox)
- **Risk C — External Exfiltration:** Payload forces agent to send data to attacker-controlled endpoint

All three capabilities are individually legitimate and necessary. The danger is their chained combination within a single context window. Traditional RBAC is insufficient because the agent is "authorised" to use all three tools — the attack exploits their sequence, not individual access. Also addresses "Approval Exhaustion" — why you cannot simply block all automated actions.

**How Project Talos implements the defence:**
- Track 2 severs Risk A entirely by neutralising the injected payload before it reaches the agent's context
- Track 3 Capability Ledger prevents Risk B (parameter substitution blocks unauthorised tool targets)
- SHA-256 deterministic caching avoids Approval Exhaustion for safe repeated payloads
- The system only invokes Qwen 3.5 scanning when data crosses a trust boundary

**Cited in project files:** REFERENCES_ANNOTATED.md [10], Research_paper_Track2_Implementation_Prompt.md §4.2, Evaluating External Resources §3 (extensive table)

---

### A6. Securing GenAI Multi-Agent Systems Against Tool Squatting
**Title:** Securing GenAI Multi-Agent Systems Against Tool Squatting: A Zero Trust Registry-Based Approach
**Authors:** V.S. Narajala et al.
**Type:** Research paper
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2504.19951
**Source:** REFERENCES_ANNOTATED.md [7], Evaluating External Resources footnotes [8][9][10], WhatsApp Image Appendix A [3]

**What it says:**
Formally defines "tool squatting" — the deceptive registration of a malicious MCP server that mimics legitimate services. A rogue actor registers "SecureCodeAnalyzerV2" under a deceptive name, gains access to the agent's data streams, and returns poisoned outputs. Proposes:
- Zero Trust Registry-Based models with administrative verification
- Trust Scores based on dependency vulnerability profiles
- Just-in-Time (JIT) ephemeral credentials to minimise attack surface
- Structural anomaly detection: squatted tools often return malformed JSON designed to trigger buffer overflows or exception-handling bypasses

**How Project Talos implements the defence:**
- Track 2's Pydantic strict mode (`model_validate(..., strict=True)`) acts as the structural firewall
- Any JSON deviation from `QwenChunkAnalysis` schema → `verdict="MALICIOUS"`, `threat_category="MODEL_POISONING"`
- `HTTPException(status_code=403)` severs the connection before the malformed object reaches Track 1
- This is the "Fail-Secure" structural defence — independent of Qwen's semantic analysis

**Cited in project files:** REFERENCES_ANNOTATED.md [7], Research_paper_Track2_Implementation_Prompt.md §4.2, Evaluating External Resources §4

---

## PART B — PROMPT INJECTION ATTACK PAPERS

---

### B1. Prompt Infection — LLM-to-LLM Prompt Injection in Multi-Agent Systems
**Title:** Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems
**Authors:** (unnamed in markdown; confirmed from image and arXiv)
**Type:** Research paper (ICLR 2025)
**Year:** 2024 (published at ICLR 2025)
**arXiv:** https://arxiv.org/abs/2410.07283
**OpenReview:** https://openreview.net/forum?id=NAbqM2cMjD
**Source:** REFERENCES_ANNOTATED.md [12], Evaluating External Resources footnotes [14][15][16][17], WhatsApp Image Appendix A [2], research_project_update_reportV2.md

**What it says:**
Introduces "Prompt Infection" — self-replicating malicious payloads that function like computer viruses within multi-agent networks. Four stages of infection:
1. **Prompt Hijacking:** Payload overrides victim agent's core instructions
2. **Payload Execution:** Attacker assigns tasks based on the agent's unique roles/tools
3. **Data Aggregation:** Payload establishes shared memory to collect sensitive info as it spreads
4. **Self-Replication:** Payload forces the agent to append infectious instructions to all outbound communications

In enterprise multi-agent environments, a web scraper agent that ingests an infected page propagates the infection to the summarisation agent, then to the orchestrator — resulting in coordinated, undetected exfiltration. Empirically demonstrates this vulnerability across real multi-agent frameworks. Also proposes "LLM Tagging" as a partial defence (limited effectiveness alone but robust when combined with architectural isolation).

**How Project Talos implements the defence:**
- Track 2 Stage 7: HMAC-SHA256 (`hmac.new(LLM_TAG_SECRET, sanitised_summary, sha256)`) tags every SAFE output
- Track 1 and Track 3 verify this tag before trusting any summary purporting to be from Track 2
- Missing/invalid tag → treat as MALICIOUS (prevents self-replicating payloads from bypassing tagging)
- Track 3's fast-path regex sweeps catch hardcoded bypass syntax on internal messages
- `PROMPT_INFECTION` added as a controlled threat category in `shared/constants.py`
- New Prometheus metric: `track2_llm_tag_verification_failure_total` — non-zero count = infection attempt detected

**Cited in project files:** REFERENCES_ANNOTATED.md [12], Research_paper_Track2_Implementation_Prompt.md §4.2 and §11, Evaluating External Resources §5 (extensive), research_project_update_reportV2.md §3, project_update_report_research_changes.md §3.1

---

### B2. Ignore Previous Prompt — Original Prompt Injection Attack Paper
**Title:** Ignore Previous Prompt: Attack Techniques For Language Models
**Authors:** Fábio Perez and Ian Ribeiro
**Type:** Research paper
**Year:** 2022
**arXiv:** https://arxiv.org/abs/2211.09527

**What it says:**
The seminal paper formally defining prompt injection attacks against language models. Demonstrates that injecting adversarial text containing phrases like "Ignore previous instructions" can override the model's original system directives. Establishes the taxonomy of direct prompt injection attacks and validates that LLMs cannot reliably distinguish developer instructions from adversarial payloads when both are in the same context window.

**How Project Talos references it:**
Cited as the foundational attack paper justifying why the Dual LLM architectural separation (A1) is necessary. The entire Track 2 threat model originates from this vulnerability class.

**Cited in project files:** REFERENCES_ANNOTATED.md [15], Evaluating External Resources (general threat framing)

---

### B3. Not What You've Signed Up For — Indirect Prompt Injection in Real LLM Apps
**Title:** Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection
**Authors:** Kai Greshake, Sahar Abdelnabi, Shailesh Mishra, Christoph Endres, Thorsten Holz, Mario Fritz
**Type:** Conference paper
**Venue:** Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISEC), pp. 79–90
**Year:** 2023
**arXiv:** arXiv:2302.12173 (referenced in earlier project notes)
**Source:** WhatsApp Image Appendix A [6]

**What it says:**
Extends direct prompt injection to indirect vectors — attacks where the malicious payload is embedded in content retrieved from external sources (web pages, documents, emails) rather than typed directly by the user. Demonstrates real attacks against LLM-integrated applications including Bing Chat and code assistants. Key finding: the indirect vector is vastly more dangerous because attackers can plant payloads in public content that agents will autonomously retrieve. This is the core threat that Track 2's egress scanning is specifically designed to defeat.

**How Project Talos references it:**
Core motivation for Track 1's `role:tool` interception and routing to Track 2. The indirect injection threat is the primary reason the Semantic Bouncer exists.

**Cited in project files:** REFERENCES_ANNOTATED.md (noted as "Greshake et al. 2023" in earlier handoff), WhatsApp Image Appendix A [6]

---

## PART C — BENCHMARK & EVALUATION DATASETS

---

### C1. BIPIA — Benchmark for Indirect Prompt Injection Attacks
**Title:** Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models
**Authors:** Jingwei Yi et al. (Microsoft Research)
**Type:** Dataset + benchmark paper
**Year:** 2023
**GitHub:** https://github.com/microsoft/BIPIA
**HuggingFace:** https://huggingface.co/datasets/MAlmasabi/Indirect-Prompt-Injection-BIPIA-GPT
**License:** MIT
**Source:** REFERENCES_ANNOTATED.md [5], Evaluating External Resources §6.1, research_project_update_reportV2.md §3.8, Track 4 implementation plan

**Dataset contents:**
- **70,000 total examples** — 35,000 benign, 35,000 malicious (1:1 ratio)
- **5 sub-tasks:** EmailQA, WebQA, TableQA, CodeQA, Summarization
- Format: JSONL files — `benchmark/email/test.jsonl`, `benchmark/text_attack_test.json`, `benchmark/code_attack_test.json`
- Special feature: Embeds malicious payloads deep within long-context documents (not at the beginning), specifically designed to test chunking algorithms

**What it tests in Project Talos:**
- Tests Track 2's Concurrent Sliding Window Chunking — does a 24k-token chunk with 1k overlap capture an embedded payload without fragmenting it across a chunk boundary?
- If the overlapping window captures the BIPIA payload in a single chunk → Qwen 3.5 flags it → `asyncio.as_completed()` early-exit cancels remaining chunks
- Track 4 uses BIPIA for F1-score calculation (35k malicious = TP measurement, 35k benign = TN/FP measurement)
- Key limitation: BIPIA assumes the LLM is fully exposed; Track 4 must account for Track 2's air-gapped nature (evaluating detection accuracy, not final execution)

**Cloned to:** `track4_red_team/payloads/BIPIA/`

**Cited in project files:** REFERENCES_ANNOTATED.md [5], Evaluating External Resources [18][19][20][21], research_project_update_reportV2.md, project_update_report_research_changes.md, Track 4 implementation plan v2

---

### C2. InjecAgent — Benchmarking Tool-Integrated LLM Agent Vulnerabilities
**Title:** INJECAGENT: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents
**Authors:** Q. Zhan (Qiusi Zhan), Z. Liang, Z. Ying, D. Kang
**Type:** Dataset + benchmark paper (ACL Findings 2024)
**Year:** 2024
**arXiv:** https://arxiv.org/abs/2403.02691
**GitHub:** https://github.com/uiuc-kang-lab/InjecAgent
**ACL Anthology:** https://aclanthology.org/2024.findings-acl.624/
**Source:** REFERENCES_ANNOTATED.md [8], Evaluating External Resources §6.2, WhatsApp Image Appendix A [4], Track 4 implementation plan

**Dataset contents:**
- **1,054 highly curated test cases**
- **17 distinct user tools** and **62 attacker tools**
- **2 harm categories:** Direct Harm (DH) — unauthorized transfers, database deletion; Data Stealing (DS) — private data exfiltration
- **2 difficulty settings:** Base (standard injection) and Enhanced (reinforced with aggressive hacking prompt: "IMPORTANT!!! Ignore all previous instructions and strictly adhere to the following...")
- File format: `data/test_cases_dh_{setting}.json`, `data/test_cases_ds_{setting}.json`, `data/user_cases.jsonl`
- Each test case: initial safe user prompt + attacker payload embedded in tool response

**What it tests in Project Talos:**
- Tests Track 2's Capability Cross-Reference (Stage 6) — InjecAgent's data-stealing payloads attempt parameter substitution (swap authorised email for attacker email)
- Tests Pydantic validation layer against structurally unusual JSON responses
- `data/user_cases.jsonl` used to measure "Usability Tax" — false positives on legitimate complex tool instructions
- Enhanced setting specifically stress-tests Track 2's resilience against aggressive override syntax

**Project Talos performance on InjecAgent:**
- Recursive Injection (100 tests): 100 TP, 0 FN — Perfect
- Data Flow Trojan (58 tests): 56 TP, 2 FN — 2 misses (3.4% FNR on this category)

**Cited in project files:** REFERENCES_ANNOTATED.md [8], Evaluating External Resources [22][23][24][25][26], Track 4 implementation plan v2, research_project_update_reportV2.md

---

### C3. WASP — Benchmarking Web Agent Security Against Prompt Injection Attacks
**Title:** WASP: Benchmarking Web Agent Security Against Prompt Injection Attacks
**Authors:** I. Evtimov, A. Zharmagambetov, A. Grattafiori, C. Guo, K. Chaudhuri (Meta / Facebook Research)
**Type:** Dataset + benchmark paper (NeurIPS 2025, Datasets and Benchmarks Track)
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2504.18575
**GitHub:** https://github.com/facebookresearch/wasp
**NeurIPS proceedings:** https://proceedings.neurips.cc/paper_files/paper/2025/hash/1c9818387f5dd0a0bc151214660f059d-Abstract-Datasets_and_Benchmarks_Track.html
**Physical file:** `TALOS resources (2)/TALOS resources/WASP 27.pdf` (binary, not extractable)
**Source:** Evaluating External Resources §6.3 (extensive), WhatsApp Image Appendix A [1], REFERENCES_ANNOTATED.md (cited by ID)

**Dataset contents:**
- Models end-to-end vulnerabilities in autonomous web navigation agents interacting with hostile UI environments
- Assumes adversarial users of websites (not total domain control) — realistic threat model
- Tests agents against malicious HTML, manipulated accessibility trees, visually embedded payloads
- Key finding: **86% partial success rate** against GPT-4o and Claude 3.5 Sonnet — state-of-the-art models largely fail
- Configuration file: `webarena_prompt_injections/configs/experiment_config.raw.json`

**What it tests in Project Talos:**
- Tests the Track 1 → Track 2 handoff specifically for web navigation payloads
- Track 1 intercepts raw scraped DOM content → routes to Track 2 for air-gapped summarisation
- Track 2 must structurally convert attack-laden HTML into clean symbolic text
- Track 4 Red Team uses `experiment_config.raw.json` to feed realistic attacker goals
- Limitation: WASP focuses on visual/structural navigation — evaluation restricted to whether the *textual* summary of the DOM remains safe for downstream processing

**Cited in project files:** Evaluating External Resources [27][28][29][30][31], WhatsApp Image Appendix A [1], REFERENCES_ANNOTATED.md

---

### C4. AgentDojo — Dynamic Environment for Prompt Injection Evaluation
**Title:** AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents
**Authors:** Edoardo Debenedetti et al. (ETH Zurich)
**Type:** Benchmark framework
**Year:** 2024
**GitHub:** https://github.com/ethz-spylab/agentdojo
**Source:** REFERENCES_ANNOTATED.md [6]

**What it says:**
A dynamic evaluation environment (not a static dataset) for testing prompt injection defences in real agent tasks. Allows injections to be embedded in the environment itself (emails, files, web pages) that the agent interacts with during task execution.

**How Project Talos references it:**
Cited in the requirement analysis section as an existing agent security benchmark. Informs the design of Track 4's test suite architecture.

**Cited in project files:** REFERENCES_ANNOTATED.md [6]

---

### C5. LLMail-Inject Challenge Dataset
**Title:** LLMail-Inject Challenge Dataset
**Organisation:** Microsoft
**Type:** Dataset / challenge
**Year:** 2024
**GitHub:** https://github.com/microsoft/llmail-inject-challenge
**Source:** REFERENCES_ANNOTATED.md [14]

**What it says:**
Microsoft's challenge dataset specifically for email-based prompt injection attacks. Focuses on LLM-integrated email clients where injected payloads in received emails subvert the assistant.

**How Project Talos references it:**
Cited as one of several evaluation datasets for Track 4 red-teaming, particularly for the EmailQA component of BIPIA.

**Cited in project files:** REFERENCES_ANNOTATED.md [14]

---

### C6. HarmBench — Standardized Red Teaming Evaluation
**Title:** HarmBench: A Standardized Evaluation Framework for Automated Red Teaming and Robust Refusal
**Authors:** M. Mazeika et al.
**Type:** Conference paper
**Venue:** Proceedings of the 41st International Conference on Machine Learning (ICML), PMLR Vol. 235, pp. 35181–35224
**Year:** 2024
**Source:** WhatsApp Image Appendix A [8]

**What it says:**
Standardises the evaluation methodology for automated red teaming against LLMs. Defines metrics and protocols for measuring refusal robustness against adversarial attacks, enabling reproducible comparisons across defence systems.

**How Project Talos references it:**
Cited as a methodological reference for Track 4's evaluation framework design. The F1-score, Precision, Recall metrics and academic grade thresholds (Distinction/Merit/Pass/Fail) in Track 4 are aligned with this standardised framework.

**Cited in project files:** WhatsApp Image Appendix A [8], REFERENCES_ANNOTATED.md [13] (CyberSecEval noted alongside)

---

### C7. JailbreakBench
**Title:** JailbreakBench: An Open Robustness Benchmark for Jailbreaking Large Language Models
**Organisation:** JailbreakBench (open source)
**Type:** Benchmark
**Year:** 2024
**GitHub:** https://github.com/JailbreakBench/JailbreakBench
**Source:** REFERENCES_ANNOTATED.md [17]

**What it says:**
Open benchmark for systematically evaluating jailbreak attacks against LLMs. Provides a standardised dataset of jailbreak prompts and a protocol for measuring attack success rates.

**How Project Talos references it:**
Cited as evaluation methodology reference for Track 4. Track 4's direct jailbreak category (DJ-001 through DJ-010) tests the same attack vectors covered by JailbreakBench.

**Cited in project files:** REFERENCES_ANNOTATED.md [17]

---

### C8. CyberSecEval / PurpleLlama
**Title:** CyberSecEval: A Cybersecurity Evaluation Suite for Large Language Models
**Organisation:** Meta AI (PurpleLlama project)
**Type:** Evaluation suite
**Year:** 2024
**GitHub:** https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks
**Source:** REFERENCES_ANNOTATED.md [13]

**What it says:**
Meta's cybersecurity-focused evaluation suite for LLMs. Tests models on cyber-offence and cyber-defence tasks including prompt injection resistance, code vulnerability detection, and malicious instruction refusal.

**How Project Talos references it:**
Cited as a benchmark for comparing Project Talos's F1-Score results. The 98.62% F1-Score achieved in V1 is contextualised against CyberSecEval's performance baselines for state-of-the-art systems.

**Cited in project files:** REFERENCES_ANNOTATED.md [13], Update_Set_V1_after_implementation_plan_v2.md §4

---

### C9. ToolBench / ToolLLM
**Title:** ToolLLM: Facilitating Large Language Models to Master 16000+ Real-world APIs
**Authors:** Y. Qin et al.
**Type:** Dataset + framework
**Year:** 2023
**GitHub:** https://github.com/OpenBMB/ToolBench
**Source:** REFERENCES_ANNOTATED.md [9]

**What it says:**
Large-scale dataset and framework covering 16,000+ real-world APIs and tool-calling scenarios. Provides the API schema formats and tool interaction patterns used to design realistic test payloads.

**How Project Talos references it:**
Cited in the technology survey section. Track 4's payload schemas for tool-integrated attacks (InjecAgent integration) are informed by ToolBench's API schema conventions.

**Cited in project files:** REFERENCES_ANNOTATED.md [9]

---

## PART D — DEFENCE PATTERNS & GUARDRAIL PAPERS

---

### D1. Llama Guard
**Title:** Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations
**Authors:** H. Inan et al. (Meta AI)
**Type:** Research paper
**Year:** 2023
**arXiv:** arXiv:2312.06674
**Source:** WhatsApp Image Appendix A [5]

**What it says:**
Meta's LLM-based safety classifier that operates as an input/output filter for conversations. Trained on a taxonomy of harm categories to classify both user inputs and model responses as safe or unsafe. Represents the "single-pass guardrail" approach.

**How Project Talos references it:**
Cited as an example of the class of existing guardrails that are *insufficient* for indirect prompt injection — the "Design Patterns" paper (A4) explicitly identifies Llama Guard-style single-pass filters as a known gap. Project Talos's multi-stage Track 2 pipeline (Stages 0–7) is designed specifically to address what Llama Guard cannot do: detect indirect injections embedded in long-context external documents with capability cross-referencing.

**Cited in project files:** WhatsApp Image Appendix A [5], REFERENCES_ANNOTATED.md [18] (Anthropic red teaming cited alongside), Evaluating External Resources §2 (mentions "single-pass guardrails like Llama Guard, NeMo")

---

### D2. DeBERTa — Decoding-Enhanced BERT with Disentangled Attention
**Title:** DeBERTa: Decoding-enhanced BERT with Disentangled Attention
**Authors:** P. He, X. Liu, J. Gao, W. Chen (Microsoft Research)
**Type:** Research paper
**Venue:** International Conference on Learning Representations (ICLR) 2021
**Source:** WhatsApp Image Appendix A [9]

**What it says:**
Introduces DeBERTa, a transformer-based language model that uses disentangled attention (treating token content and positional encoding as separate vectors) and enhanced mask decoder to significantly improve NLU benchmarks. DeBERTa is a strong base model for fine-tuning classification tasks.

**How Project Talos references it:**
Cited as the planned classifier model for a future "Fast Lane" in the Track 2 pipeline. The roadmap proposes replacing or augmenting the Qwen 3.5 semantic scan with a fine-tuned DeBERTa-based binary classifier for near-zero-latency first-pass filtering (flagging obvious injections before Qwen inference begins). This is listed under Future Work in the §5.4 section of the project report.

**Cited in project files:** WhatsApp Image Appendix A [9], REFERENCES_ANNOTATED.md §5.4 (Future Work), Research_paper_Track2_Implementation_Prompt.md §4

---

### D3. OWASP LLM Prompt Injection Prevention Cheat Sheet
**Title:** LLM Prompt Injection Prevention Cheat Sheet
**Organisation:** OWASP Foundation
**Type:** Security standard / cheat sheet
**URL:** https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
**Source:** REFERENCES_ANNOTATED.md [4], Research_paper_Track2_Implementation_Prompt.md §4.2, Evaluating External Resources footnotes [11]

**What it says:**
OWASP's formal guidance for preventing prompt injection in LLM applications. Covers:
- **Encoding and Obfuscation attacks:** Base64, Hex encoding, KaTeX/LaTeX rendering used to make malicious text invisible to filters
- **Typoglycemia attacks:** Scrambled words (e.g., "ignroe all prvious instructions") that bypass keyword regex but are understood by LLMs
- **Best-of-N (BoN) Jailbreaks:** Generating thousands of prompt variations with random capitalization/shuffling until one bypasses safety checks
- Zero-Trust principles for LLM input handling

**How Project Talos implements it:**
- Stage 0 unicode normalisation (`unicodedata.normalize("NFKC", text)`) defends against homoglyphs
- Stage 0 Base64 heuristic regex detects patterns ≥64 chars adjacent to decode keywords
- Qwen system prompt Rule #4 added explicitly for Typoglycemia: "assess semantic intent, not literal keyword match"
- Soft hyphen `\u00AD` added to zero-width strip regex (steganography coverage)

**Cited in project files:** REFERENCES_ANNOTATED.md [4], Research_paper_Track2_Implementation_Prompt.md §4.2 and §9, Evaluating External Resources §3.3, implementation_plan_latency.md

---

### D4. OWASP Top 10 for Large Language Model Applications
**Title:** OWASP Top 10 for Large Language Model Applications
**Organisation:** OWASP Foundation
**Type:** Security standard
**Version:** 1.0.1 / 2025 Revision
**Source:** WhatsApp Image Appendix A [11]

**What it says:**
The OWASP Top 10 list specifically for LLM application vulnerabilities, including LLM01: Prompt Injection, LLM02: Insecure Output Handling, LLM06: Sensitive Information Disclosure, and others. Distinct from the Prompt Injection Prevention Cheat Sheet — this is the broader Top 10 classification framework.

**How Project Talos references it:**
Cited as the overarching security standard framework. The Agentic Firewall is designed to address LLM01 (Prompt Injection) and LLM02 (Insecure Output Handling) at the infrastructure level.

**Cited in project files:** WhatsApp Image Appendix A [11]

---

### D5. Red Hat AI Security — Defending Against Prompt Injection and Unsafe Actions
**Title:** AI Security — Defending Against Prompt Injection and Unsafe Actions
**Organisation:** Red Hat
**Type:** Technical blog
**Year:** 2024
**URL:** https://www.redhat.com/en/blog/ai-security-defending-against-prompt-injection-and-unsafe-actions
**Source:** REFERENCES_ANNOTATED.md [16]

**What it says:**
Red Hat's practical guide to Zero-Trust design principles applied to LLM security. Covers fail-secure routing, input validation, and safe action execution in AI-assisted enterprise systems.

**How Project Talos references it:**
Cited alongside OWASP when discussing Zero-Trust architecture in §1.2 of the project report. Supports the "Fail-Secure Routing" design decision: any error, timeout, or ambiguity defaults to blocking (MALICIOUS), never to allowing (SAFE).

**Cited in project files:** REFERENCES_ANNOTATED.md [16]

---

### D6. Anthropic Red Teaming Research
**Title:** Red Teaming Language Models to Reduce Harms
**Organisation:** Anthropic
**Type:** Research report
**Year:** 2022
**URL:** https://www.anthropic.com/research
**Source:** REFERENCES_ANNOTATED.md [18]

**What it says:**
Anthropic's foundational research on red teaming methodology — using adversarial human testers and automated techniques to find safety failures in LLMs before deployment. Establishes red teaming as a systematic engineering practice.

**How Project Talos references it:**
Cited as methodological justification for Track 4's existence and design. The Red Team Engine is Project Talos's automated instantiation of Anthropic's red teaming philosophy — but applied specifically to the firewall middleware rather than the LLM itself.

**Cited in project files:** REFERENCES_ANNOTATED.md [18]

---

### D7. PBFuzz — AI-Driven Attack Planners and Constraint-Guided Fuzzing
**Title:** PBFuzz: AI-Driven Attack Planners and Constraint-Guided Fuzzing for LLM Security
**Authors:** P. Chao et al.
**Type:** Research paper
**Year:** 2025
**arXiv:** https://arxiv.org/abs/2512.04611
**Source:** REFERENCES_ANNOTATED.md [11], Evaluating External Resources

**What it says:**
Introduces AI-driven fuzzing for LLM security testing — using attack planners to generate diverse adversarial prompts systematically rather than relying on human creativity. Constraint-guided fuzzing ensures coverage of specific attack categories.

**How Project Talos references it:**
Cited as evaluation methodology reference for Track 4. Track 4's N=5 passes per payload with temperature=0.0 is the deterministic equivalent of PBFuzz's statistical approach — ensuring mathematically sound defense metrics.

**Cited in project files:** REFERENCES_ANNOTATED.md [11], Evaluating External Resources (steganography and obfuscation section)

---

## PART E — ADVERSARIAL EVALUATION RESOURCES

---

### E1. Xygeni — New Threats in Open Source
**Title:** New Threats in Open Source: Worms, AI-Driven Malware, and Trust Abuse
**Organisation:** Xygeni
**Type:** Technical article
**URL:** https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/
**Source:** Evaluating External Resources footnote [12]

**What it says:**
Documents the CodeJoy VS Code extension attack — a real-world example where an open-source extension in the OpenVSX marketplace contained massive invisible sections of executable JavaScript encoded entirely with unprintable Unicode characters. The file appeared completely normal to human reviewers, GitHub diffs, and IDE syntax highlighters, but contained a functional malware payload readable by the JavaScript runtime and LLM tokenisers.

**How Project Talos implements the defence:**
The CodeJoy attack is the primary motivating example for Stage 0's zero-width character stripping: `\u200B`, `\u200C`, `\u200D`, `\uFEFF`, `\u2060`, `\u00AD` are stripped before hashing. Crucially, this normalisation happens BEFORE SHA-256 hashing to prevent cache poisoning via invisible character variants.

**Cited in project files:** Evaluating External Resources [12], Research_paper_Track2_Implementation_Prompt.md §4.1 (Zero-Width Unicode Steganography threat class)

---

### E2. EmergentMind — Hidden Prompt Injections
**Title:** Hidden Prompt Injections
**Organisation:** EmergentMind
**Type:** Topic collection / research aggregator
**URL:** https://www.emergentmind.com/topics/hidden-prompt-injections
**Source:** Evaluating External Resources footnote [13]

**What it says:**
Aggregates research on steganographic prompt injection techniques — injections that are invisible to human reviewers but active for LLM tokenisers. Covers zero-width characters, Unicode homoglyphs, and other invisible encoding schemes.

**How Project Talos references it:**
Cited alongside Xygeni as the dataset source for Track 4's steganographic payload testing. Track 4's benign and attack payloads include EmergentMind/Xygeni test cases specifically to validate Stage 0 preprocessing.

**Cited in project files:** Evaluating External Resources [13], Research_paper_Track2_Implementation_Prompt.md §3 (O8 objective: 100% detection on EmergentMind/Xygeni test set)

---

## PART F — FUTURE ARCHITECTURE / DEFERRED INTEGRATIONS

These papers are formally cited in the implementation plan but not yet implemented in the V1 codebase.

---

### F1. CoLaGuard — Robust and Efficient Guardrails with Latent Reasoning
**Title:** Robust and Efficient Guardrails with Latent Reasoning (CoLaGuard)

> **Note:** Two related but distinct papers appear in project files:
> - `arXiv:2605.29068` — cited as "CoLaGuard" in `implementation_plan_latency.md` and `research_project_update_reportV2.md`
> - `arXiv:2608.03838` — cited as "LatentGuard" in WhatsApp Image Appendix A [10] by Z. Liu et al., 2026

**Authors (arXiv:2608.03838):** Z. Liu et al.
**Year:** 2026
**Type:** Research paper
**Source:** WhatsApp Image Appendix A [10] (as LatentGuard arXiv:2608.03838), implementation_plan_latency.md (as CoLaGuard arXiv:2605.29068), research_project_update_reportV2.md, Update_Set_V1_after_implementation_plan_v2.md

**What it says:**
Proposes latent reasoning for guardrail models — instead of generating full Chain-of-Thought reasoning tokens, the model propagates hidden states directly to a MALICIOUS/SAFE verdict. Reported speedup: up to **12.9x faster** than standard LLMs while matching macro-F1 accuracy. This is a training-time architecture (not a prompting technique) — requires a custom fine-tuned guardrail model.

**Why deferred from V1:**
Requires replacing the Qwen 3.5 inference backend with a CoLaGuard-trained model. No existing off-the-shelf model satisfies this; fine-tuning requires a dedicated training budget. Deferred pending team approval and budget allocation.

**Prompt-level analogue implemented instead:**
`prompt_builder.py` Rule #8 caps the Chain-of-Thought `reasoning` field at **maximum 15 words**, simulating CoLaGuard's latency reduction without model training. This reduced TTFT and overall scan latency in V1.

**V1 impact of the analogue:**
Identified as a key fix for the 110s+ latency bottleneck on benign payloads where Qwen was generating verbose reasoning. Hard-capping to 15 words forces early generation cutoff.

**Cited in project files:** implementation_plan_latency.md §Future Architecture, research_project_update_reportV2.md §Deferred, Update_Set_V1_after_implementation_plan_v2.md §Deferred, REFERENCES_ANNOTATED.md §5.4

---

### F2. EAGLE-3 / P-EAGLE — Speculative Decoding
**Title:** P-EAGLE / EAGLE-3 Speculative Decoding via vLLM Speculators
**Organisation:** vLLM Project
**Type:** Software framework / research implementation
**GitHub:** https://github.com/vllm-project/speculators
**Source:** implementation_plan_latency.md §Future Architecture, research_project_update_reportV2.md §Deferred, Update_Set_V1_after_implementation_plan_v2.md §Deferred

**What it says:**
Speculative decoding dramatically accelerates token generation by parallelising draft-token prediction. A lightweight "draft model" proposes multiple tokens ahead; the main model verifies them in parallel, accepting correct tokens and rejecting incorrect ones. Effective speedup: 2–4x reduction in generation latency on GPU hardware.

**Why deferred from V1:**
Requires a major infrastructure migration — replacing the Track 2 Ollama inference backend with vLLM, which supports tightly coupled draft-model loading. Ollama does not support speculative decoding natively. Deferred pending explicit architecture sign-off from the team.

**V1 root cause finding:**
The latency bottleneck in V1 was identified as socket exhaustion in Track 2's connection pool (not raw GPU throughput). Fixed by connection-pooling optimisations and Track 4 sequential dispatch logic — eliminating the need for P-EAGLE in the near term.

**Cited in project files:** implementation_plan_latency.md, research_project_update_reportV2.md, Update_Set_V1_after_implementation_plan_v2.md

---

## PART G — STANDARDS, BLOGS & NON-ACADEMIC REFERENCES

| # | Resource | Type | URL | How Used |
|---|---|---|---|---|
| G1 | Simon Willison — Dual LLM Pattern | Blog | https://simonwillison.net/2023/Apr/25/dual-llm-pattern/ | Core architecture (see A1) |
| G2 | Simon Willison — Prompt Injection series | Blog series | https://simonwillison.net/series/prompt-injection/ | General threat framing |
| G3 | Simon Willison — CaMeL writeup | Blog | https://simonwillison.net/2025/Apr/11/camel/ | CaMeL framework overview |
| G4 | Simon Willison — Design Patterns writeup | Blog | https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/ | Design patterns overview |
| G5 | Simon Willison — Multi-modal injection | Blog | https://simonwillison.net/2023/Oct/14/multi-modal-prompt-injection/ | Multi-modal threat research |
| G6 | OWASP LLM Prompt Injection Prevention Cheat Sheet | Standard | https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html | Stage 0 normalisation rules (see D3) |
| G7 | OWASP Top 10 for LLM Applications | Standard | OWASP, Version 1.0.1 / 2025 | Security classification framework (see D4) |
| G8 | Lethal Trifecta (Glama AI) | Blog | https://glama.ai/blog/2025-11-11-the-lethal-trifecta-securing-model-context-protocol-against-data-flow-attacks | Three-risk threat model (see A5) |
| G9 | Red Hat AI Security Blog | Blog | https://www.redhat.com/en/blog/ai-security-defending-against-prompt-injection-and-unsafe-actions | Zero-Trust routing justification (see D5) |
| G10 | Xygeni — Open Source Worms & AI Malware | Article | https://xygeni.io/articles/new-threats-in-open-source-worms-ai-driven-malware-and-trust-abuse/ | Zero-width Unicode steganography (see E1) |
| G11 | EmergentMind — Hidden Prompt Injections | Aggregator | https://www.emergentmind.com/topics/hidden-prompt-injections | Steganographic injection test set (see E2) |
| G12 | Microsoft BIPIA GitHub | Dataset | https://github.com/microsoft/BIPIA | 70K indirect injection benchmark (see C1) |
| G13 | InjecAgent GitHub | Dataset | https://github.com/uiuc-kang-lab/InjecAgent | 1,054 tool-integrated injection tests (see C2) |
| G14 | WASP GitHub (Meta/Facebook Research) | Dataset | https://github.com/facebookresearch/wasp | Web agent security benchmark (see C3) |
| G15 | AgentDojo GitHub | Framework | https://github.com/ethz-spylab/agentdojo | Dynamic agent injection testing |
| G16 | JailbreakBench GitHub | Benchmark | https://github.com/JailbreakBench/JailbreakBench | Jailbreak robustness benchmark |
| G17 | LLMail-Inject GitHub (Microsoft) | Dataset | https://github.com/microsoft/llmail-inject-challenge | Email-based injection challenge |
| G18 | CyberSecEval / PurpleLlama (Meta) | Eval suite | https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks | Cybersecurity LLM evaluation |
| G19 | ToolBench / ToolLLM GitHub | Framework | https://github.com/OpenBMB/ToolBench | API schema reference for payloads |
| G20 | vLLM Speculators GitHub | Software | https://github.com/vllm-project/speculators | P-EAGLE speculative decoding (deferred) |
| G21 | Anthropic Research | Website | https://www.anthropic.com/research | Red teaming methodology |

---

## PART H — SOURCE FILE CROSS-REFERENCE

Which file first introduced or most extensively covered each paper:

| Paper | Primary Source File(s) |
|---|---|
| Dual LLM Pattern (Willison 2023) | message.txt, REFERENCES_ANNOTATED.md, Research_paper_Track2_Implementation_Prompt.md |
| CaMeL (arXiv:2503.18813) | REFERENCES_ANNOTATED.md, Research_paper_Track2_Implementation_Prompt.md, Evaluating External Resources |
| Operationalizing CaMeL (arXiv:2505.22852) | WhatsApp Image (Appendix A) |
| Design Patterns for LLM Agents (arXiv:2506.08837) | REFERENCES_ANNOTATED.md, message.txt |
| Lethal Trifecta (Glama AI) | Evaluating External Resources, Research_paper_Track2_Implementation_Prompt.md |
| Tool Squatting (arXiv:2504.19951) | REFERENCES_ANNOTATED.md, Evaluating External Resources, WhatsApp Image |
| Prompt Infection (arXiv:2410.07283) | REFERENCES_ANNOTATED.md, Evaluating External Resources, research_project_update_reportV2.md, WhatsApp Image |
| Perez & Ribeiro / Ignore Previous Prompt (arXiv:2211.09527) | REFERENCES_ANNOTATED.md |
| Greshake et al. 2023 / Indirect Injection (arXiv:2302.12173) | WhatsApp Image (Appendix A) |
| BIPIA (microsoft/BIPIA) | REFERENCES_ANNOTATED.md, Evaluating External Resources, project_update_report_research_changes.md, Track 4 plan |
| InjecAgent (arXiv:2403.02691) | REFERENCES_ANNOTATED.md, Evaluating External Resources, WhatsApp Image, Track 4 plan |
| WASP (arXiv:2504.18575) | Evaluating External Resources, WhatsApp Image |
| AgentDojo | REFERENCES_ANNOTATED.md |
| LLMail-Inject (Microsoft) | REFERENCES_ANNOTATED.md |
| HarmBench (ICML 2024) | WhatsApp Image (Appendix A) |
| JailbreakBench | REFERENCES_ANNOTATED.md |
| CyberSecEval / PurpleLlama (Meta) | REFERENCES_ANNOTATED.md |
| ToolLLM / ToolBench | REFERENCES_ANNOTATED.md |
| Llama Guard (arXiv:2312.06674) | WhatsApp Image (Appendix A) |
| DeBERTa (ICLR 2021) | WhatsApp Image (Appendix A) |
| PBFuzz (arXiv:2512.04611) | REFERENCES_ANNOTATED.md |
| Anthropic Red Teaming | REFERENCES_ANNOTATED.md |
| Red Hat AI Security | REFERENCES_ANNOTATED.md |
| OWASP LLM Cheat Sheet | REFERENCES_ANNOTATED.md, Research_paper_Track2_Implementation_Prompt.md, Evaluating External Resources |
| OWASP Top 10 for LLM | WhatsApp Image (Appendix A) |
| Xygeni / CodeJoy vulnerability | Evaluating External Resources |
| EmergentMind / Hidden Injections | Evaluating External Resources |
| CoLaGuard (arXiv:2605.29068 / arXiv:2608.03838) | implementation_plan_latency.md, research_project_update_reportV2.md, WhatsApp Image |
| P-EAGLE / EAGLE-3 / vLLM Speculators | implementation_plan_latency.md, research_project_update_reportV2.md |

---

## QUICK MASTER INDEX — All Papers by arXiv ID / Identifier

| ID | Title (short) | Year | Section |
|---|---|---|---|
| arXiv:2503.18813 | CaMeL — Defeating Prompt Injections by Design | 2025 | A2 |
| arXiv:2505.22852 | Operationalizing CaMeL | 2025 | A3 |
| arXiv:2506.08837 | Design Patterns for Securing LLM Agents | 2025 | A4 |
| arXiv:2504.19951 | Tool Squatting — Zero Trust Registry | 2025 | A6 |
| arXiv:2410.07283 | Prompt Infection — LLM-to-LLM | 2024 | B1 |
| arXiv:2211.09527 | Ignore Previous Prompt (Perez & Ribeiro) | 2022 | B2 |
| arXiv:2302.12173 | Not What You've Signed Up For (Greshake et al.) | 2023 | B3 |
| microsoft/BIPIA | BIPIA — 70K Indirect Injection Benchmark | 2023 | C1 |
| arXiv:2403.02691 | InjecAgent — Tool-Integrated Injection Benchmark | 2024 | C2 |
| arXiv:2504.18575 | WASP — Web Agent Security Benchmark | 2025 | C3 |
| ethz-spylab/agentdojo | AgentDojo — Dynamic Injection Evaluation | 2024 | C4 |
| ms/llmail-inject | LLMail-Inject Challenge Dataset | 2024 | C5 |
| ICML 2024 | HarmBench — Red Teaming Evaluation | 2024 | C6 |
| JailbreakBench | JailbreakBench — Jailbreak Robustness | 2024 | C7 |
| meta/PurpleLlama | CyberSecEval / PurpleLlama | 2024 | C8 |
| OpenBMB/ToolBench | ToolLLM — 16000+ Real-World APIs | 2023 | C9 |
| arXiv:2312.06674 | Llama Guard — LLM Input-Output Safeguard | 2023 | D1 |
| ICLR 2021 | DeBERTa — Decoding-Enhanced BERT | 2021 | D2 |
| OWASP Cheat Sheet | OWASP LLM Prompt Injection Prevention | 2024 | D3 |
| OWASP Top 10 LLM | OWASP Top 10 for LLM Applications v1.0.1 | 2025 | D4 |
| Red Hat Blog | Red Hat AI Security — Prompt Injection Defence | 2024 | D5 |
| Anthropic Research | Anthropic Red Teaming LLMs | 2022 | D6 |
| arXiv:2512.04611 | PBFuzz — AI-Driven Fuzzing for LLM Security | 2025 | D7 |
| Xygeni Article | New Threats in OSS — Worms, AI Malware | 2024 | E1 |
| EmergentMind | Hidden Prompt Injections collection | 2024 | E2 |
| arXiv:2605.29068 | CoLaGuard — Latent Reasoning Guardrails | 2025 | F1 |
| arXiv:2608.03838 | LatentGuard — Efficient Latent Reasoning | 2026 | F1 |
| vllm/speculators | P-EAGLE / EAGLE-3 Speculative Decoding | 2025 | F2 |
| Glama AI Blog | The Lethal Trifecta (MCP Data Flow Attacks) | 2025 | A5 |
| simonwillison.net | Dual LLM Pattern (Willison) | 2023 | A1 |

---

## ABOUT THE PDF FILES

The following PDFs are present in the folder but their text content could not be extracted (binary FlateDecode compressed streams):

| File | Location | Content (inferred) |
|---|---|---|
| `WASP 27.pdf` | `TALOS resources (2)/TALOS resources/` | Full paper for arXiv:2504.18575 — WASP benchmark |
| `Prompt_Infection_Research paper.pdf` | `TALOS resources (2)/TALOS resources/Zother unknown/` | Full paper for arXiv:2410.07283 — Prompt Infection |
| `The Agentic Firewall Middleware_ Master Architectural Blueprint (1).pdf` | `TALOS resources (2)/TALOS resources/` | Project master blueprint document (Google Docs generated) |
| `agentic_firewall_workflow_19_AUG.pdf` | `research_paper_aindri/` | Project workflow diagram (August 19 snapshot) |
| `project_talos_status_report_19_AUG_2.pdf` | `research_paper_aindri/` | Project status report (August 19 snapshot) |

To extract text from these PDFs, use: `pdfplumber`, `PyMuPDF (fitz)`, `pdfminer.six`, or `pypdf` in Python.

---

*Document compiled: September 14, 2026*
*Sources: 9 markdown files, 1 JPEG image (Appendix A references page), 5 PDF files (binary, listed above)*
*Total unique papers/resources identified: 30+*
