# Track 1: Core Router — Technical Specification & Documentation

## 1. Project Purpose and Role of Track 1
The **Agentic Firewall Middleware** is an enterprise-grade Zero-Trust reverse proxy designed to protect autonomous AI agents (such as AutoGen and LangGraph) from sophisticated direct and recursive prompt injections. 

Within this architecture, **Track 1 (The Core Router)** acts as the physical perimeter and trust boundary. It intercepts all incoming payloads before they reach the upstream Large Language Model (LLM) and all tool responses before they are returned to the agent loop. 

### Key Objectives:
*   **Physical Interception Point**: Intercepts requests using a LiteLLM `CustomLogger` pre-call hook.
*   **Stateless Gatekeeper**: Delegates state management entirely to Redis (Track 3) and semantic verification to Ollama/phi4-mini:3.8b (Track 2) to remain highly available and performant.
*   **Fail-Secure Design**: Guarantees that any unexpected errors, timeouts, or policy violations default to blocking the payload (HTTP 403) rather than allowing unsafe content to leak.
*   **Context Minimization**: Ensures that raw, unfiltered tool outputs never reach the upstream LLM, surgically substituting them with sanitized symbolic summaries.

---

## 2. Chronological Request Lifecycle (How It Works)

The flowchart below demonstrates the chronological execution order of a payload as it passes through Track 1:

```mermaid
graph TD
    A[Incoming Request Payload] --> B[lifespan / configure Injection]
    B --> C[LiteLLM async_pre_call_hook]
    C --> D[Session ID Derivation]
    D --> E[Redis EXISTS Query: Is New Session?]
    E --> F[Trust Boundary Classifier]
    
    F -- SESSION_INGRESS --> G[Bootstrap Ledger & Semantic Scan]
    F -- FAST_PATH --> H[Regex Scan message content]
    F -- EGRESS_SCAN --> I[Sequential Fail-Fast Scan on Tools]
    
    G --> J{Verdict Check}
    H --> J
    I --> J
    
    J -- Malicious / Error --> K[Raise HTTP 403 Blocked / 503 Service Unavailable]
    J -- Safe --> L[Apply Context Minimization]
    
    L --> M[Pass Request to Upstream LLM]
    M --> N[async_log_success_event]
```

### Detailed Chronological Walkthrough:

### Phase 1: Lifecycle Bootstrapping & Dependency Injection
Before any request is processed, the system lifespan hook triggers the `configure()` function. 
*   **Reasoning**: This injects global settings, the shared Redis client pool, the shared `httpx.AsyncClient` pool, scan functions, and the event emitter closure.
*   **Socket Protection**: Injecting a single, shared HTTP client avoids socket exhaustion when under heavy request load.

### Phase 2: Ingress Hook & Payload Validation
1.  **LiteLLM Interception**: An incoming request from the application agent invokes `AgenticFirewall.async_pre_call_hook(data)`.
2.  **Malformed Payload Guard**: The router validates the structure of `data["messages"]`. If it is absent or null, it falls back to an empty list `[]` to prevent denial-of-service (DoS) validation crashes.
3.  **Session ID Extraction**:
    *   **Level 1**: Reads the `X-Session-ID` header.
    *   **Level 2**: If the header is missing, it computes the SHA-256 hash of the content of the first `user` message.
    *   **Level 3**: As a final fallback, it generates a random `UUID4`.

### Phase 3: Trust Boundary Classification
The router checks Redis to see if a Capability Ledger key (`afw:session:{session_id}:ledger`) exists. Based on this status, the `classify_trust_boundary()` pure function determines the path:
*   **SESSION_INGRESS**: Exactly one user message (excluding system messages) in a new session.
*   **EGRESS_SCAN**: If *any* message in the payload has the role `"tool"`.
*   **FAST_PATH**: The default path for standard multi-turn conversation messages (user/assistant/system).

### Phase 4: Path Execution & Scanning
*   **SESSION_INGRESS Pathway**:
    1.  Extracts the user's raw prompt content.
    2.  Verifies if a ledger exists (guarding against replay attacks). If none exists, it calls Track 3 to build the immutable Capability Ledger.
    3.  Runs a full semantic scan (Track 2) against the user prompt with a 12-second timeout.
*   **FAST_PATH Pathway**:
    1.  Scans the content of the latest message using Track 3's pre-compiled regex engine.
    2.  Resolves in under 1ms to satisfy performance SLAs.
    3.  Degrades gracefully to "allow" if Redis is offline (since user inputs have already passed ingress).
*   **EGRESS_SCAN Pathway**:
    1.  Collects all tool responses.
    2.  Truncates any responses exceeding the configuration limits (default 500,000 characters) to prevent memory exhaust exploits.
    3.  Performs **Sequential Fail-Fast scanning** under a global semaphore limit (`asyncio.Semaphore(4)`). If any single tool response is flagged as malicious, scanning stops immediately and a block is raised.

### Phase 5: Context Minimization & Upstream Dispatch
For safe payloads on the `EGRESS_SCAN` path:
1.  The `apply_context_minimization` function replaces the raw tool output in the request array with the sanitized summary in-place.
2.  The original fields (including `tool_call_id`) are preserved intact so the upstream LLM can match the tool response to its function call.
3.  The request is dispatched to the upstream provider.

### Phase 6: Post-Call Observability
Depending on whether the upstream call succeeds or fails, the router fires `async_log_success_event` or `async_log_failure_event` to emit Prometheus metrics and audit logs.

---

## 3. Structural File Organization

```
agentic_firewall/track1/
│
├── __init__.py      # Public API exports (AgenticFirewall, configure, data models)
├── classifier.py    # Pure boundary classification & Session ID extraction
├── exceptions.py    # Unified exception definitions (FirewallBaseException & subclasses)
├── minimizer.py     # In-place tool output sanitization & context truncation
├── models.py        # Pydantic v2 schemas (CapabilityLedger, ScanVerdict, FirewallEvent)
└── router.py        # LiteLLM CustomLogger orchestrator (async_pre_call_hook)
```

---

## 4. Key Architectural Safeguards & Unified Exception Handling

Track 1 enforces a strict boundary for error propagation. All exceptions are captured under a parent `FirewallBaseException`, which automatically translates them to standard HTTP status codes:

| Exception Class | Root Cause | Action / Status Code |
| :--- | :--- | :--- |
| `FirewallBlockException` | Injection or policy violation detected in payload | **403 Forbidden** (Payload Blocked) |
| `ScanTimeoutException` | Track 2 Ollama/phi4-mini:3.8b model scan exceeded 12s timeout | **403 Forbidden** (Fail-Secure Block) |
| `SchemaViolationException` | Track 2 returned invalid JSON or invalid Pydantic model | **403 Forbidden** (Fail-Secure Block) |
| `StateServiceUnavailableException` | Redis or Track 3 was unreachable at session startup | **503 Service Unavailable** |

---

## 5. Recent Improvements & Hardening Tasks

*   **Mock Verification Fix**: Fixed test fixtures where mock Redis checks returned truthy `AsyncMock` instances instead of boolean values.
*   **Guard for Malformed Payloads**: Handled edge cases where the `messages` array was set to `None`, mapping it to `[]` to prevent system crashes.
*   **LEDGER Key Normalization**: Synchronized ledger Redis keys (`afw:session:{session_id}:ledger`) across all tracks.
*   **Shared Client Configuration**: Modified client configuration to dynamically pass FastAPI's lifespan `http_client` to the Track 2 client module to prevent socket exhaustion.
*   **Inference Throttling**: Added a concurrency semaphore (`asyncio.Semaphore(4)`) to the semantic scan loop to protect the local Ollama instance from CPU/GPU exhaustion under heavy egress tool loads.
*   **Observability Updates**: Replaced Python's standard `logging` library with `structlog` to provide structured JSON logs for Track 4 log-ingestor analysis.

---

## 6. Future Integration Strategy with Other Tracks

### Track 2 (Quarantined Engine)
*   **Model Response Caching**: Enhance the Redis cache schema in Track 2 to support wildcard queries, avoiding full phi4-mini:3.8b scans when identical tool headers or schemas are recognized.
*   **Adaptive Chunking**: Implement dynamic overlap and token thresholds in the sliding window logic based on the user's capability ledger scope (e.g., smaller chunks for strict scopes).

### Track 3 (State Manager)
*   **YAML-Driven Hot Reload**: Enable Track 3's heuristics engine to reload regex definitions from `injection_patterns.yaml` dynamically without requiring a service reboot.
*   **Multi-Node Redis Sentinel**: Upgrade the `redis_client` connection pool configuration to support Redis Sentinels, preventing a single point of failure (SPOF) for the State Manager.

### Track 4 (Red Team Harness)
*   **Security Event Stream Ingestion**: Configure Track 4's `LogIngestor` to stream firewall event logs directly from the Redis event stream (`stream:firewall_events`) in real time rather than parsing raw container log files.

