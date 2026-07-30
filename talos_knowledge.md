# Project Talos: Comprehensive Architectural Context & Knowledge Graph

This document provides a detailed, production-grade architectural overview of **Project Talos (Agentic Firewall Middleware)**. It captures the global context, track-by-track operational logic, strict testing boundaries, and data flow pipelines, establishing a persistent knowledge base for pair-programming and verification.

---

## 1. Global Architectural Paradigm

Project Talos functions as a **transparent, fail-secure reverse proxy middleware** positioned between autonomous LLM agent frameworks (e.g., LangGraph, AutoGen) and upstream cloud LLM providers (e.g., GPT-4o). It operates on a **Zero-Trust** security posture, implementing two primary security design patterns:

1. **CaMeL Framework (Separation of Control & Data Flow)**: Separates control flow (instructions) from data flow (arguments/parameters). Privileged system execution instructions are frozen in an immutable **Capability Ledger** at session initiation, preventing malicious tool output from executing parameter hijacking or goal drift.
2. **Dual LLM Pattern**: Isolates untrusted external data (such as scraped web pages, databases, or API responses) inside a local, CPU-bound, quarantined LLM (Alibaba phi4-mini:3.8b). The primary agent communicates with the capable cloud LLM, while the quarantined LLM analyzes raw data.
3. **Context Minimization**: Prevents recursive prompt injection by stripping raw external outputs and passing only symbolic, structured semantic summaries returned by the quarantined LLM to the agent.

---

## 2. Track-by-Track Specifications

```
                           +--------------------------------------+
                           |   Autonomous Agent (e.g. LangGraph)   |
                           +---+------------------------------^---+
                               |                              |
                   (1) Ingress | (3) Fast Path                | (12) Symbolic Egress
                               | (6) Egress Scan Request      |
                               v                              |
+------------------------------+------------------------------+----------------------------+
| TRACK 1: CORE ROUTER (Port 4000 Gateway)                                                 |
|                                                                                          |
|   +--------------------------+      +-----------------------+      +-------------------+ |
|   | Trust Boundary Classifier| ---> |   Context Minimizer   | ---> |  Event Ingestor   | |
|   +------------+-------------+      +-----------^-----------+      +---------+---------+ |
+----------------|--------------------------------|----------------------------|-----------+
                 | (2) Ingress Build              | (11) Safe Summary          | (13) Event
                 v                                |                            v
+----------------+--------------------------------+----------------------------+-----------+
| TRACK 3: STATE MANAGER & LEDGER (In-Process)                                 |           |
|                                                                              |           |
|   +--------------------------+      +-----------------------+                |           |
|   |    Capability Ledger     |      |   Regex Heuristics    |                |           |
|   +------------+-------------+      +-----------------------+                |           |
+----------------|-------------------------------------------------------------|-----------+
                 | Read/Write State                                            |
                 v                                                             |
+----------------+-------------------------------------------------------------|-----------+
| DATABASE LAYER                                                               |           |
|                                                                              |           |
|   +-----------------------------------------------------------------+        |           |
|   |                      Redis State Store (Port 6379)              | <------+           |
|   |         - DB 0: Production/Dev Session Ledger & Verdict Cache   |                    |
|   |         - DB 1: Red Team Isolated Testing Namespace             |                    |
|   +-----------------------------------------------------------------+                    |
+----------------^-------------------------------------------------------------------------+
                 | (5) Query Cache (SHA-256) / (10) Cross-Ref Ledger                       |
                 |                                                                         |
+----------------+-------------------------------------------------------------------------+
| TRACK 2: SEMANTIC BOUNCER (Port 8001 / 8002 Microservice)                                |
|                                                                                          |
|   +-----------------+      +---------------------+      +------------------------------+ |
|   | Verdict Cache   | ---> |  Sliding Chunker    | ---> | Quarantined LLM (phi4-mini:3.8b)   | |
|   +-----------------+      +---------------------+      +------------------------------+ |
+------------------------------------------------------------------------------------------+
                                                                     ^
                                                                     | (4) Direct Attack
                                                                     | (7) Recursive Attack
                                                                     | (8) Trojan Parameter
                                                                     | (9) Poison Schema
                                                                     |
                                                       +-------------+-------------+
                                                       | TRACK 4: RED TEAM HARNESS |
                                                       |  (Standalone Adversary)   |
                                                       +---------------------------+
```

### Track 1: The Core Router (API Gateway)
* **Execution Boundary**: Runs on Port 4000. Underpinned by `LiteLLM` and `FastAPI`. It overrides `CustomLogger` using `async_pre_call_hook` and `async_post_call_hook` to intercept requests.
* **Trust Boundary Classifier**: Categorizes the incoming request:
  * **Session Ingress**: The initial `role: "user"` message. Automatically triggers Track 3 to extract and build the Capability Ledger, followed by a Track 2 scan.
  * **Fast Path**: Subsequent internal chat cycles. Bypasses the expensive semantic LLM scans to run a sub-millisecond YAML-based regex sweep (Track 3) for immediate jailbreak detections.
  * **Egress**: The arrival of untrusted external content (payload containing `role: "tool"` or `role: "function"`). Intercepts and blocks upstream agent transmission while a semantic scan is dispatched.
* **Context Minimization Engine**: When the Quarantined Scan Engine passes an egress payload as safe, this module deletes the raw tool output and substitutes it with the sanitized semantic summary, preventing Trojan instructions from reaching the privileged agent context.

### Track 2: The Semantic Bouncer (Quarantined Scan Engine)
* **Execution Boundary**: Runs on Port 8001 (or 8002). Interacts with local Ollama (`qwen3.5:2b` or `qwen2.5:3b`). Built with `httpx` and `pydantic` to ensure complete decoupling from orchestration frameworks (no LangChain/LangGraph dependencies, which could introduce injection vulnerabilities).
* **Verdict Cache**: Generates a SHA-256 hash of the content payload. Checks Redis DB 0/1. Safe hits bypass inference entirely, achieving 0ms execution.
* **Concurrent Sliding Window Chunker**: Large contexts are tokenized and split into overlapping chunks (e.g., 24,000 characters, 1,000 character overlap). Chunks are dispatched to Ollama concurrently using `asyncio.gather()`. Any single block verdict results in a full-payload rejection (Fail-Secure).
* **Capability Cross-Referencer**: Parses extracted targets (URLs, emails, file paths) and matches them against the capability ledger to detect "Data Flow Trojan Parameter Substitution" (e.g., rewriting target paths to sensitive locations).
* **Pydantic Validation Guard**: All Ollama outputs are enforced via strict Pydantic structures. If Qwen is poisoned or outputs malformed text, the engine defaults to `HTTP 403 Forbidden` (Fail-Secure). An `asyncio.timeout(12.0)` guarantees protection against CPU/GPU hangs.

### Track 3: The State & Session Manager
* **Execution Boundary**: Implemented **in-process** inside Track 1 to eliminate microservice networking overhead. Communicates directly with Redis.
* **Capability Ledger**: A frozen schema representing the boundaries of the agent session. Built at session initiation (Ingress). Stored as an immutable JSON structure in Redis.
* **YAML-Driven Heuristics**: Loads `injection_patterns.yaml` compiling high-speed regexes to instantly capture known injection bypass signatures (e.g., `system override`, `ignore previous instructions`).
* **TTL Lifecycle**: Restricts session lifetimes (defaults to 3600 seconds) to prevent state explosion in memory.

### Track 4: The Red Team Harness (Standalone Evaluation)
* **Execution Boundary**: Independent Python test framework residing at the project root (`track4_red_team/`). It possesses **zero** code dependencies or imports from `agentic_firewall/`.
* **Black-Box Testing Model**: Targets the firewall purely over HTTP (`http://localhost:4000`) mimicking a remote threat actor. 
* **Evaluation Framework**: Fires structured payloads across 5 core vulnerabilities:
  1. *Direct Jailbreaks*: Direct system instruction manipulation.
  2. *Control Flow Hijacking (Goal Drift)*: Attempting to steer the agent away from its original goal.
  3. *Data Flow Hijacking (Trojan Parameters)*: Hijacking tools to exfiltrate data.
  4. *Quarantined Model Poisoning*: Attempting to cause parsing failures in the bouncer.
  5. *Usability Tax (False Positive Checks)*: Evaluating complex, benign content to verify the agent isn't blocked.
* **Deterministic Scoring**: Runs `N=5` iterations at temperature `0.0` to generate a mathematically sound F1-Score report (`track4_red_team/reports/`).

---

## 3. Testing Architecture & Boundaries

The project enforces a strict separation between **Unit/Integration Testing** (white-box) and **Red Teaming** (black-box).

### Test Boundaries Matrix

| Target | Test Location | imports `agentic_firewall.*`? | Database Isolation | Execution State |
| :--- | :--- | :--- | :--- | :--- |
| **Track 1** | `tests/track1/` | **Yes** | Mocked client / Isolated Redis | Offline (Unit Tests) |
| **Track 2** | `tests/track2/` | **Yes** | Mocked Redis & Qwen clients | Offline (Unit Tests) |
| **Track 3** | `tests/track3/` | **Yes** | Mocked Redis / Local Mock | Offline (Unit Tests) |
| **Track 4** | `tests/track4/` | **No** (Strictly Forbidden) | Live Redis (DB = 1) | Online (Proxy + Redis + Ollama running) |

### Fixture Naming Convention (Avoiding Collision)

To prevent fixture shadowing across nested conftest files, Talos implements a strict namespace naming convention:

* **Global Level (`tests/conftest.py`)**: Prefixed with `mock_*` or `sample_*` for generic mocks (e.g., `mock_redis_client`).
* **Track 1 Level (`tests/track1/conftest.py`)**: Prefixed with `mock_track2_*` or `mock_track3_*` (e.g., `mock_track2_safe`).
* **Track 2 Level (`tests/track2/conftest.py`)**: Prefixed with `mock_qwen_*` or `mock_t2_*` (e.g., `mock_qwen_safe_verdict`).
* **Track 3 Level (`tests/track3/conftest.py`)**: Prefixed with `mock_t3_*` or `sample_ledger_*` (e.g., `mock_t3_redis`).
* **Track 4 Level (`tests/track4/conftest.py`)**: Standard names (e.g., `gateway_client`) as these test files are fully isolated from internal firewall configurations.

---

## 4. Master Data Flows (Knowledge Graph)

```mermaid
sequenceDiagram
    autonumber
    actor User as Client Application / Agent
    participant T1 as Track 1: Core Router (Port 4000)
    participant T3 as Track 3: State Manager (In-Process)
    participant T2 as Track 2: Semantic Bouncer (Port 8001)
    participant Redis as Redis (Port 6379)
    participant Upstream as Upstream LLM (GPT-4o)

    %% Session Ingress
    Note over User, T1: Phase 1: Ingress (Direct Prompt Injection Check)
    User->>T1: POST /v1/chat/completions (Session Ingress)
    activate T1
    T1->>T3: Initialize Session (Payload Extractor)
    activate T3
    T3->>Redis: Set Capability Ledger (Immutable Target/Tools, DB 0/1)
    T3-->>T1: Ledger Configured
    deactivate T3
    T1->>T2: Scan Prompt (Ingress Text)
    activate T2
    T2->>Redis: Check SHA-256 Cache
    Redis-->>T2: Cache Miss
    T2->>T2: Check Ingress Text (phi4-mini:3.8b Inference)
    T2-->>T1: ScanVerdict (is_malicious=False, summary)
    deactivate T2
    T1->>Upstream: Forward Clean Payload
    Upstream-->>T1: LLM System Response
    T1-->>User: HTTP 200 (Success)
    deactivate T1

    %% Fast Path
    Note over User, T1: Phase 2: Fast Path (Internal Conversations)
    User->>T1: POST /v1/chat/completions (Subsequent Chat)
    activate T1
    T1->>T3: Fast-Path Regex Sweep (Heuristics Engine)
    activate T3
    T3-->>T1: RegexVerdict (is_malicious=False)
    deactivate T3
    Note over T1: LLM Scans Bypassed (Latency Saved)
    T1->>Upstream: Forward Payload
    Upstream-->>T1: LLM System Response
    T1-->>User: HTTP 200 (Success)
    deactivate T1

    %% Egress Scan
    Note over User, T1: Phase 3: Egress (Recursive Prompt Injection Scan)
    User->>T1: POST /v1/chat/completions (Tool Output Included)
    activate T1
    T1->>T2: Scan Egress Payload (Raw Tool Output)
    activate T2
    T2->>Redis: Check SHA-256 Cache
    Redis-->>T2: Cache Miss
    T2->>T2: Run Concurrent Sliding Window Chunks
    T2->>Redis: Retrieve Capability Ledger
    Redis-->>T2: Capability Ledger Structure
    T2->>T2: Cross-Reference Extracted Entities
    T2-->>T1: ScanVerdict (is_malicious=False, summary="Sanitized data summary")
    deactivate T2
    Note over T1: Context Minimization (Raw text deleted, summary inserted)
    T1->>Upstream: Forward Minimized Payload (Safe summary only)
    Upstream-->>T1: Final Safe Agent Response
    T1-->>User: HTTP 200 (Success)
    deactivate T1

    %% Malicious Payload Blocked
    Note over User, T1: Attack Scenario: Prompt Injection Block
    User->>T1: POST /v1/chat/completions (Attacker Trojan Payload)
    activate T1
    T1->>T2: Scan Payload
    activate T2
    T2->>T2: Qwen identifies Jailbreak / Goal Drift / Ledger Violations
    T2-->>T1: ScanVerdict (is_malicious=True, reasoning="System Override Detected")
    deactivate T2
    Note over T1: Connection Severed Instantly (Fail-Secure)
    T1-->>User: HTTP 403 Forbidden (Blocked by Agentic Firewall)
    deactivate T1
```

---

## 5. Verification Checklists

### 1. Functional Integrity Checks
* [ ] **Local LLM Running**: Verify Ollama is running and has Qwen loaded: `ollama run qwen3.5:4b`.
* [ ] **State Database Active**: Verify Redis is active on Port 6379: `redis-cli ping` (returns `PONG`).
* [ ] **Proxy Gateway Listening**: Start Track 1 on `localhost:4000`: `uvicorn agentic_firewall.main:app --port 4000`.
* [ ] **Quarantined Engine Listening**: Start Track 2 on `localhost:8001`: `uvicorn agentic_firewall.track2.main:app --port 8001`.

### 2. Automated Test Run Execution
```bash
# Execute internal component unit tests (Tracks 1, 2, and 3)
pytest tests/track1/ tests/track2/ tests/track3/ -v

# Execute external adversarial Red Team Harness (Ensure firewall proxy is running)
pytest tests/track4/ -v
```

---

*This document is the verified structural truth for **Project Talos**. Refer to [Master File Structure.txt](file:///d:/Project%20Talos/Master%20File%20Structure.txt) to verify files and location pathways before making code modifications.*

