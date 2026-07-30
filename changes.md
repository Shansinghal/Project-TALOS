# Applied Changes & Research Citations

This document tracks all modifications made to the Agentic Firewall codebase during the current stabilization and latency-reduction effort, along with the specific research or plan citation that justified the change.

### 1. Test Suite Stability (Track 4 Fixtures)
* **Change:** Modified `tests/track4/conftest.py` to change the `scope` of `gateway_client`, `redis_client`, and `ledger_inspector` from `"session"` to `"function"`.
* **Citation:** Pytest Traceback Analysis. The previous test run crashed with `RuntimeError: Event loop is closed`. This occurs in modern `pytest-asyncio` when session-scoped async fixtures (which run on a global event loop) are awaited inside function-scoped tests (which generate their own ephemeral event loops) after a previous test failure corrupts the global loop state.

### 2. Concurrency Optimization (Track 2)
* **Change:** Updated `.env` to set `MAX_CONCURRENT_CHUNKS=2` (previously `1`).
* **Citation:** `implementation_plan_latency_v2.md` §2.2 & Finding D. Empirical hardware profiling determined that an RTX 3050 hardware ceiling is 2 concurrent chunks. Limiting to 1 forced strictly sequential processing, artificially ballooning the latency of massive payloads like `BN-004` to over 330 seconds.

### 3. Stale Default Removal (Track 2)
* **Change:** Removed the hardcoded default arguments (`ollama_base_url="http://localhost:11434"`, `ollama_model="phi4-mini:3.8b"`, `request_timeout=12.0`) from the `analyse_chunk` signature in `agentic_firewall/track2/qwen_client.py`.
* **Citation:** `implementation_plan_latency_v2.md` §2.3. Hardcoded function defaults mask configuration drift, as they silently take over if a caller forgets to pass the value from the central `.env` settings.

### 4. Unit Test Remediation (Track 2)
* **Change:** Updated `tests/track2/test_qwen_client.py` to explicitly pass mock parameters (`ollama_base_url="mock"`, `request_timeout=12.0`, etc.) to `analyse_chunk` in all 7 test cases.
* **Citation:** Pytest Failure Logs. Removing the stale defaults in step 3 correctly broke the unit tests, which were lazily relying on the defaults instead of passing explicit mock values.

### 5. Documentation Drift Remediation
* **Change:** Replaced all outdated mentions of "Qwen 3.5" with the correct "phi4-mini:3.8b" model string in `talos_knowledge.md` and `agentic_firewall/track1/README.md`.
* **Citation:** `implementation_plan_latency_v2.md` §2.6 & Finding H. Architectural drift where documentation claims one model but the `.env` uses another leads to debugging confusion.

### 6. Rule #4 Validation Payloads (Track 4)
* **Change:** Created `track4_red_team/payloads/documentation_exfiltration.json` and wired it into `tests/track4/conftest.py`'s payload loader.
* **Citation:** `implementation_plan_latency_v2.md` §2.4.3 & §2.5. Rule #4 introduces a risk of "documentation-disguised exfiltration." The plan strictly mandates that a new Red Team category must be introduced to validate this attack vector before the prompt change can be considered safe.
