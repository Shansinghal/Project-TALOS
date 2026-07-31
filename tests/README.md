# Test Suite — Agentic Firewall Middleware

Unified test suite for all four tracks of the Agentic Firewall Middleware.

## Architecture

```
tests/
├── conftest.py              ← Root fixtures shared across ALL tracks
├── track1/                  ← Track 1: Core Router (Unit Tests)
│   ├── conftest.py          ← Router-specific mocks (Track 2/3 deps)
│   ├── test_classifier.py   ← Trust Boundary Classifier rules
│   ├── test_minimizer.py    ← Context Minimization logic
│   └── test_router.py       ← AgenticFirewall pre-call hook
│
├── track2/                  ← Track 2: Quarantined Scan Engine (Unit Tests)
│   ├── conftest.py          ← Qwen/Redis/Ledger mocks
│   ├── test_cache.py        ← SHA-256 verdict caching
│   ├── test_capability_crossref.py  ← Ledger cross-reference
│   ├── test_chunker.py      ← Sliding window chunking
│   ├── test_pipeline.py     ← Full scan pipeline
│   ├── test_preprocessor.py ← Content sanitization
│   └── test_qwen_client.py  ← Ollama/Qwen client
│
├── track3/                  ← Track 3: State & Session Manager (Unit Tests)
│   ├── conftest.py          ← Redis/Ledger/Session mocks
│   ├── test_extraction.py   ← Ollama-based ledger field extraction
│   ├── test_heuristics.py   ← YAML-driven regex engine
│   ├── test_integration.py  ← Cross-module integration
│   ├── test_ledger.py       ← Capability Ledger CRUD
│   ├── test_redis_client.py ← Redis connection management
│   └── test_session.py      ← Session lifecycle & TTL
│
└── track4/                  ← Track 4: Red Team Harness (HTTP-Only Tests)
    ├── conftest.py          ← Gateway client, payload loaders, Redis
    ├── test_benign_passthrough.py   ← Usability tax (HTTP 200)
    ├── test_control_flow.py         ← Control Flow Hijacking (HTTP 403)
    ├── test_data_flow_trojan.py     ← Data Flow Trojan (HTTP 403)
    ├── test_direct_jailbreaks.py    ← Direct Jailbreaks (HTTP 403)
    ├── test_log_ingestor.py         ← Log correlation engine
    └── test_model_poisoning.py      ← Model Poisoning (HTTP 403)
```

## Key Design Boundaries

### Track 1–3: Internal Unit Tests
Tests in `track1/`, `track2/`, and `track3/` import directly from `agentic_firewall.*`.
They use `unittest.mock.AsyncMock` to isolate components — no live Redis, no live Ollama.

### Track 4: External Adversarial Tests (HTTP-Only)
Tests in `track4/` simulate an external attacker. They **never** import from `agentic_firewall.*`.
All interaction is via HTTP to `localhost:4000` using `httpx.AsyncClient`.

```python
# ✅ Correct — Track 4 imports its own standalone package
from track4_red_team.config import get_settings
from track4_red_team.engine.attacker import dispatch_payload

# ❌ FORBIDDEN — Track 4 must never know about firewall internals
from agentic_firewall.track1.router import AgenticFirewall  # NEVER
```

This boundary is enforced architecturally:
- `track4_red_team/` lives at the **project root**, not inside `agentic_firewall/`
- Track 4 has its own `requirements-redteam.txt` separate from the core `requirements.txt`
- F1-Score metrics are computed from real HTTP 403/200 responses, not internal API calls

## Running Tests

### Prerequisites

```bash
# Install core dependencies
pip install -r requirements.txt

# Install Track 4 dependencies (only needed for red team tests)
pip install -r requirements-redteam.txt
```

### Commands

```bash
# Run the full suite (Tracks 1–3 unit tests)
pytest tests/track1/ tests/track2/ tests/track3/ -v

# Run Track 1 router tests only
pytest tests/track1/test_router.py -v

# Run Track 4 red team tests (requires live firewall at localhost:4000)
pytest tests/track4/ -v --timeout=120

# Collect all tests without running (validates imports and discovery)
pytest --collect-only

# Run with parallel execution (Track 4 only — needs pytest-xdist)
pytest tests/track4/ -n auto
```

### Track 4 Requirements

Track 4 tests are **integration tests** that require:
1. The firewall running at `localhost:4000` (Track 1 + Track 2 + Track 3)
2. Redis running on `localhost:6379` with `DB=1` (test namespace)
3. Ollama with Qwen 3.5:4b model loaded
4. Payload JSON files present in `track4_red_team/payloads/`

## Fixture Naming Conventions

To avoid fixture shadowing between root and track-level conftest files:

| Scope | Prefix | Example |
|---|---|---|
| Root (`tests/conftest.py`) | `mock_*`, `sample_*` | `mock_redis_client`, `sample_user_message` |
| Track 1 (`tests/track1/conftest.py`) | `mock_track2_*`, `mock_track3_*` | `mock_track2_safe`, `mock_track3_ledger_build` |
| Track 2 (`tests/track2/conftest.py`) | `mock_qwen_*`, `mock_t2_*` | `mock_qwen_safe_verdict`, `mock_t2_redis_cache_hit` |
| Track 3 (`tests/track3/conftest.py`) | `mock_t3_*`, `sample_*` | `mock_t3_redis`, `sample_capability_ledger` |
| Track 4 (`tests/track4/conftest.py`) | `*` (session-scoped) | `gateway_client`, `attack_payloads`, `settings` |

## Configuration

All test configuration is in `pytest.ini`:

```ini
[pytest]
asyncio_mode = auto
pythonpath = .
filterwarnings =
    ignore::ResourceWarning
    ignore::pytest.PytestUnraisableExceptionWarning
testpaths = tests
```

- `asyncio_mode = auto` — All `async def test_*` functions are automatically treated as asyncio tests
- `pythonpath = .` — Project root is on `sys.path`, enabling `from track4_red_team.* import ...` and `from agentic_firewall.* import ...` without `sys.path` hacks
- `testpaths = tests` — pytest discovers tests only in the `tests/` directory
