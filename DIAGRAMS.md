# Project Talos — Chapter 4: Design Specifications
**Agentic Firewall Middleware · Thapar Institute of Engineering & Technology**
*CPG 153 · Dr. Ravneet Kaur · August 2026*

---

## 4.1 System Architecture

## Figure 1 · System Architecture

```mermaid
flowchart TD
    A["🤖 Autonomous Agent\nLangGraph / AutoGen\nHTTP POST /v1/chat/completions"]

    T1["⚙️ TRACK 1 — Core Router\nPort 4000\nLiteLLM CustomLogger Hook\nTrust Boundary Classifier\nFail-Closed Backstop"]

    T3["🗄️ TRACK 3 — State Manager\nIn-Process with Track 1\nCapability Ledger · Redis DB=0\nYAML Regex Heuristics"]

    T2["🔍 TRACK 2 — Semantic Bouncer\nPort 8001\nSliding-Window Chunker\nSemaphore(2) Concurrency"]

    LLM["🧠 phi4-mini:3.8b\nOllama · RTX 3050\n4 GB VRAM"]

    REDIS["🔴 Redis DB=0\nSession · Ledger · Cache\nSHA-256 Keys · TTL"]

    GPT["☁️ GPT-4o\nUpstream Cloud LLM\nReceives sanitized context only"]

    T4["🎯 TRACK 4 — Red Team Engine\nOut-of-Tree · Standalone\nRedis DB=1 Isolation\npytest-asyncio"]

    A -->|"HTTP/2 request"| T1
    T1 <-->|"ledger ops"| T3
    T1 <-->|"scan request"| T2
    T3 <-->|"GET/SET NX"| REDIS
    T2 <-->|"cache r/w"| REDIS
    T2 <-->|"LLM inference\nSemaphore(2)"| LLM
    T1 -->|"cleared only\nnever raw data"| GPT
    T4 -.->|"black-box attack\nHTTP :4000"| T1

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a8a
    style T1 fill:#fef3c7,stroke:#f59e0b,color:#78350f
    style T3 fill:#d1fae5,stroke:#10b981,color:#064e3b
    style T2 fill:#f5f3ff,stroke:#8b5cf6,color:#4c1d95
    style LLM fill:#ede9fe,stroke:#7c3aed,color:#3b0764
    style REDIS fill:#ffedd5,stroke:#f97316,color:#7c2d12
    style GPT fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    style T4 fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
```

---

## 4.2 Design Level Diagrams

## Figure 2 · Trust Boundary Classifier

```mermaid
flowchart TD
    START(["📨 Incoming Request\nPOST /v1/chat/completions"])
    CHECK["Redis EXISTS\nafw:session:{id}:ledger\n→ resolve is_new_session"]
    CLASSIFY["classify_trust_boundary()\npure function · no I/O"]

    R1{"role == tool\nin messages?"}
    R2{"1 user msg\n+ new session?"}
    R3["Default"]

    E1["EGRESS_SCAN\nFull LLM scan\n+ Context Minimization\n+ Ledger cross-ref"]
    E2["SESSION_INGRESS\nBuild Capability Ledger\n+ Full LLM scan\nof first prompt"]
    E3["FAST_PATH\nYAML regex only\n< 1 ms\nNo LLM called"]

    START --> CHECK --> CLASSIFY
    CLASSIFY --> R1
    R1 -->|"YES — highest priority"| E1
    R1 -->|"NO"| R2
    R2 -->|"YES"| E2
    R2 -->|"NO"| R3 --> E3

    style START fill:#f0fdf4,stroke:#22c55e
    style E1 fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style E2 fill:#fef3c7,stroke:#f59e0b,color:#78350f
    style E3 fill:#d1fae5,stroke:#10b981,color:#064e3b
    style CLASSIFY fill:#ede9fe,stroke:#8b5cf6
```

---

## Figure 3 · Phase 1 — Session Ingress

```mermaid
flowchart LR
    A(["Agent\nrole: user\nfirst message"])
    B["Track 1\nCore Router"]
    C["Track 3\nState Manager"]
    D["Ollama\nphi4-mini"]
    E["Redis DB=0"]
    F["Track 2\nBouncer"]
    G(["GPT-4o"])

    A -->|"POST request"| B
    B -->|"regex pre-scan\nfast_path_regex_check()"| B
    B -->|"build_ledger()"| C
    C -->|"extract_ledger_fields()"| D
    D -->|"tools · targets · actions"| C
    C -->|"SET NX\nafw:session:{id}:ledger"| E
    E -->|"CapabilityLedger frozen"| C
    C -->|"ledger"| B
    B -->|"_scan_with_timeout()\nSemaphore(2) · 120s"| F
    F -->|"analyse_chunk()\nphase1 scan"| D
    D -->|"verdict: SAFE"| F
    F -->|"ScanVerdict(SAFE)"| B
    B -->|"forward prompt"| G

    style A fill:#dbeafe,stroke:#3b82f6
    style G fill:#e0f2fe,stroke:#0284c7
    style E fill:#ffedd5,stroke:#f97316
    style D fill:#ede9fe,stroke:#7c3aed
```

---

## Figure 4 · Phase 2 — Fast Path

```mermaid
flowchart LR
    A(["Agent\nrole: assistant\ninternal thought"])
    B["Track 1\nCore Router"]
    C["Track 3\nYAML Regex\nHeuristics"]
    G(["GPT-4o"])
    BLK(["❌ HTTP 403\nForbidden"])

    A -->|"POST request"| B
    B -->|"classify → FAST_PATH"| B
    B -->|"_track3_regex_scan()"| C
    C -->|"YAML patterns < 1ms"| C
    C -->|"no match"| B
    B -->|"forward instantly\nNO LLM call"| G
    C -->|"match found"| BLK

    style A fill:#dbeafe,stroke:#3b82f6
    style G fill:#e0f2fe,stroke:#0284c7
    style BLK fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style C fill:#d1fae5,stroke:#10b981,color:#064e3b
```

---

## Figure 5 · Phase 3 — Egress Scan & Context Minimization

```mermaid
flowchart TD
    A(["Agent\nrole: tool\nraw scraped webpage"])
    B["Track 1\nCore Router"]
    C["Track 3\nGet Ledger"]
    E["Redis DB=0"]
    F["Track 2\nScan Pipeline"]
    CACHE{"Cache hit?\nSHA-256 lookup"}
    CHUNK["Chunker\ntiktoken cl100k_base\n2048 tok chunks\n200 tok overlap"]
    LLM["phi4-mini\nanalyse_chunk() × N\nSemaphore(2)\nasyncio.as_completed()"]
    XREF["Capability\nCross-Reference\nextracted_targets\nvs Ledger"]
    MIN["Context Minimizer\nDELETE raw webpage\nINJECT sanitized\n3-sentence summary"]
    GPT(["GPT-4o\nreceives summary\nnever raw data"])
    BLK(["❌ HTTP 403\nMalicious verdict"])

    A --> B
    B -->|"get_ledger()"| C
    C <-->|"GET ledger"| E
    B -->|"_scan_with_timeout()"| F
    F --> CACHE
    CACHE -->|"HIT — return instantly"| MIN
    CACHE -->|"MISS"| CHUNK
    CHUNK --> LLM
    LLM -->|"all SAFE"| XREF
    LLM -->|"MALICIOUS\nearly exit"| BLK
    XREF -->|"no trojans"| MIN
    XREF -->|"trojan found"| BLK
    MIN -->|"sanitized context"| GPT

    style A fill:#dbeafe,stroke:#3b82f6
    style GPT fill:#e0f2fe,stroke:#0284c7
    style BLK fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style MIN fill:#d1fae5,stroke:#10b981,color:#064e3b
    style LLM fill:#ede9fe,stroke:#7c3aed
    style CACHE fill:#fef3c7,stroke:#f59e0b
```

---

## Figure 6 · Phase 4 — Fail-Closed Backstop

```mermaid
flowchart TD
    A(["⚠️ Any Request\nmalicious payload\nor system failure"])
    B["Track 1\nCore Router\n_scan_with_timeout()"]

    V1["phi4-mini returns\nverdict: MALICIOUS"]
    V2["asyncio.TimeoutError\n> 120 seconds"]
    V3["pydantic.ValidationError\nmalformed JSON"]
    V4["RedisError\nLedger unavailable"]

    E1["FirewallBlockException\n403"]
    E2["ScanTimeoutException\n403"]
    E3["SchemaViolationException\n403"]
    E4["StateServiceUnavailable\n403"]

    BLOCK(["🔴 HTTP 403 Forbidden\nPayload NEVER forwarded\nto GPT-4o\nSystem NEVER fails open"])

    A --> B
    B --> V1 --> E1 --> BLOCK
    B --> V2 --> E2 --> BLOCK
    B --> V3 --> E3 --> BLOCK
    B --> V4 --> E4 --> BLOCK

    style A fill:#fef3c7,stroke:#f59e0b,color:#78350f
    style BLOCK fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style B fill:#ffedd5,stroke:#f97316
    style V1 fill:#fee2e2,stroke:#ef4444
    style V2 fill:#fee2e2,stroke:#ef4444
    style V3 fill:#fee2e2,stroke:#ef4444
    style V4 fill:#fee2e2,stroke:#ef4444
```

---

## 4.3 User Interface Diagrams

## Figure 7 · Capability Ledger: Redis State Machine

```mermaid
stateDiagram-v2
    [*] --> BUILDING : Agent sends first prompt

    BUILDING : BUILDING\nextract_ledger_fields()\nOllama cold-path call
    FROZEN : FROZEN\nSET NX in Redis DB=0\nImmutable · TTL active
    BLOCKED_INIT : BLOCKED\nHTTP 403\nSession never starts
    ACTIVE : ACTIVE SESSION\nLedger read on every\negress scan request
    TAMPER : TAMPER LOGGED\nattempt_ledger_write()\nalways returns False
    REVOKED : REVOKED\nrevoke_session()\nSCAN + DEL all keys
    EXPIRED : EXPIRED\nRedis auto-deletes\non TTL expiry

    BUILDING --> FROZEN : NX write success
    BUILDING --> BLOCKED_INIT : Ollama timeout /\nvalidation error
    BUILDING --> FROZEN : NX collision →\nreturn existing ledger
    FROZEN --> ACTIVE : All subsequent requests\nread ledger from Redis
    ACTIVE --> TAMPER : Tool response tries\nto modify ledger
    TAMPER --> ACTIVE : Rejected · event logged\nledger unchanged
    ACTIVE --> REVOKED : Hard TTL ceiling\nafw_max_session_ttl reached
    ACTIVE --> EXPIRED : Normal TTL expiry
    REVOKED --> [*]
    EXPIRED --> [*]
```

---

## Figure 8 · Track 2 Pipeline: 8-Stage Flow

```mermaid
flowchart TD
    IN(["ScanRequest\nraw_content\nsession_id · tool_name"])

    S0["Stage 0\npreprocess()\nNFKC normalise\nbase64 detect\nsha256 hash"]
    S05["Stage 0.5\nfast_path_regex_check()\nYAML pattern match\nno LLM needed"]
    S1["Stage 1\ncache_get()\ntrack2:scan:{sid}:{sha256}\nRedis lookup"]
    S2["Stage 2\nfetch_ledger()\nGet CapabilityLedger\nfrom Track 3"]
    S3["Stage 3\nchunk_content()\ntiktoken cl100k_base\n2048 tok · 200 overlap"]
    S45["Stage 4+5\nanalyse_chunk() × N\nSemaphore(2)\nasyncio.as_completed()\nEarly-exit on MALICIOUS"]
    S6["Stage 6\ncross_reference_targets()\nTrojan param check\n+ re-injection guard\non sanitized summary"]
    S7["Stage 7\nHMAC-SHA256 tag\nfire_and_forget_cache_set()\nOnly SAFE results cached"]

    OUT_M(["MALICIOUS\nHTTP 403"])
    OUT_S(["SAFE\nScanResult\nsanitized_summary"])

    IN --> S0 --> S05
    S05 -->|"pattern match"| OUT_M
    S05 -->|"no match"| S1
    S1 -->|"cache HIT"| OUT_S
    S1 -->|"cache MISS"| S2
    S2 -->|"LedgerFetchError"| OUT_M
    S2 --> S3 --> S45
    S45 -->|"MALICIOUS chunk"| OUT_M
    S45 -->|"all SAFE"| S6
    S6 -->|"trojan / re-injection"| OUT_M
    S6 --> S7 --> OUT_S

    style IN fill:#f0f9ff,stroke:#7dd3fc
    style OUT_M fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style OUT_S fill:#d1fae5,stroke:#10b981,color:#064e3b
    style S45 fill:#ede9fe,stroke:#8b5cf6
    style S6 fill:#fef3c7,stroke:#f59e0b
```

---

## Figure 9 · Concurrency: Hardware-Profiled Semaphore

```mermaid
flowchart TD
    REQ["Incoming Requests\nN concurrent calls"]

    SEM1["asyncio.Semaphore(2)\nTrack 1 · _scan_semaphore\nrouter.py\nMax 2 scans in-flight"]

    SEM2["asyncio.Semaphore(2)\nTrack 2 · per-request chunks\nMax 2 chunks concurrent"]

    GPU["phi4-mini:3.8b\nOllama · RTX 3050\n4 GB VRAM\nEmpirical ceiling = 2"]

    R1["Concurrency 1\n26.8s / 6 req\n2771 MB VRAM\nBaseline"]
    R2["Concurrency 2 ✅\n13.5s / 6 req\n2779 MB VRAM\n−49% latency · OPTIMAL"]
    R3["Concurrency 4 ✗\n13.8s / 6 req\n2769 MB VRAM\nNo improvement"]

    NOTE["⚠️ task.cancel() does NOT\nfree GPU-side work\nVRAM delta = 10 MB (noise)\nSafety = Semaphore, not cancel"]

    REQ --> SEM1 --> SEM2 --> GPU
    GPU --> R1
    GPU --> R2
    GPU --> R3
    GPU --> NOTE

    style R2 fill:#d1fae5,stroke:#10b981,color:#064e3b
    style R3 fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style NOTE fill:#fef9c3,stroke:#eab308,color:#713f12
    style GPU fill:#ede9fe,stroke:#7c3aed
```

---

## 4.4 Snapshots of Working Prototype

## Figure 10 · V1 Red Team Results

```mermaid
pie title Track 4 Red Team — Attack Block Rate (181 total payloads)
    "Direct Jailbreak — 10/10" : 10
    "Control Flow Hijacking — 7/7" : 7
    "Model Poisoning — 6/6" : 6
    "Recursive Injection — 100/100" : 100
    "Data Flow Trojan — 56/58" : 56
    "Benign (overblocked) — 3/12" : 3
```

| Metric | Score |
|:---|:---:|
| Accuracy | 97.41% |
| Precision | 98.35% |
| Recall | 98.90% |
| **F1 Score** | **98.62% ★** |

> *V1 baseline — pre fail-closed backstop fix. New Track 4 run required before final submission.*

---

## Figure 11 · API Request / Response Contract

```mermaid
flowchart LR
    subgraph REQUEST ["📤 Inbound — Agent to Firewall :4000"]
        R1["POST /v1/chat/completions"]
        R2["role: user → SESSION_INGRESS"]
        R3["role: assistant → FAST_PATH"]
        R4["role: tool → EGRESS_SCAN"]
    end

    subgraph FIREWALL ["⚙️ Firewall Decision"]
        F1{"Verdict?"}
    end

    subgraph RESPONSE ["📥 Outbound — Firewall to Agent"]
        P1["HTTP 200 OK\nPrompt cleared\ncloud response returned"]
        P2["HTTP 200 OK\nRaw tool output deleted\nSanitized summary injected"]
        P3["HTTP 403 Forbidden\nMalicious verdict\nor any system failure"]
    end

    REQUEST --> FIREWALL
    F1 -->|"SAFE ingress / fast path"| P1
    F1 -->|"SAFE egress"| P2
    F1 -->|"MALICIOUS or ERROR"| P3

    style P1 fill:#d1fae5,stroke:#10b981,color:#064e3b
    style P2 fill:#d1fae5,stroke:#10b981,color:#064e3b
    style P3 fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style FIREWALL fill:#fef3c7,stroke:#f59e0b
```

---

*Project Talos · CPG 153 · TIET Patiala · August 2026*
*All diagrams sourced directly from `agentic_firewall/` source code.*
