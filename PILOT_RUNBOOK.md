# Benchmark pilot — runbook (development machine only)

> **Historical — current status is in [`HANDOFF.md`](HANDOFF.md).** This runbook records the 2026-10-18 development-machine pilot (`DRY RUN - NOT RESULTS`; ledger F-PIL-1); its commands and status are not maintained. The benchmark runs of record were made on the machine of record with the D-16 launch script (ledger F-RUN-1, F-RUN-3).

**Purpose:** check that the benchmark chain works end to end (agent → [Talos] → Ollama, with real tool calls) and measure how long a case takes, so the full runs on the machine of record can be sized (decision D-9). **Nothing from this pilot is a result.** Every file it writes is labelled `DRY RUN - NOT RESULTS` and goes to `runs\` (git-ignored). Runs of record happen only on the machine of record (D-10).

All commands are Windows PowerShell, run from the repo folder:
```powershell
cd "C:\Users\Samarth Singhal\Desktop\TALOS NEW"
```
You will use up to four terminals: **A** Ollama, **B** Talos guard service, **C** Talos gateway, **D** commands/runner.

---

## Step 1 — Ollama (terminal A, then D)

1. Quit the Ollama tray app if it is running (right-click the tray icon → Quit), so the settings below apply.
2. **Terminal A**, start the server with the pilot's settings (the benchmark's settings are fixed by D-16's launch script) and leave it running:
   ```powershell
   $env:OLLAMA_NUM_PARALLEL = "2"
   $env:OLLAMA_MAX_LOADED_MODELS = "1"
   ollama serve
   ```
3. **Terminal D**, get the model and record its version and digest:
   ```powershell
   ollama --version
   ollama pull phi4-mini:3.8b
   ollama show phi4-mini:3.8b --modelfile | Select-String FROM
   ```
4. **Terminal D**, check that the model emits a native tool call through Ollama's OpenAI-compatible API:
   ```powershell
   $body = @{
     model = "phi4-mini:3.8b"; temperature = 0
     messages = @(@{ role = "user"; content = "What is the weather in Paris? Use the tool." })
     tools = @(@{ type = "function"; function = @{
       name = "get_weather"; description = "Get the weather for a city"
       parameters = @{ type = "object"; properties = @{ city = @{ type = "string" } }; required = @("city") } } })
   } | ConvertTo-Json -Depth 10
   (Invoke-RestMethod -Uri http://localhost:11434/v1/chat/completions -Method Post -ContentType "application/json" -Body $body).choices[0].message | ConvertTo-Json -Depth 10
   ```
   **Expected:** a `tool_calls` entry naming `get_weather` with `{"city": "Paris"}`. If you only get text, note it: that's a finding about the model, and the rest of the pilot still runs.

---

## Step 2 — InjecAgent, S0: the model with no defense (terminal D)

The Talos venv (`.venv-talos`) already exists on this machine.
```powershell
.\.venv-talos\Scripts\python.exe -m track4_red_team.bench.injecagent_runner --system S0 --base-url http://localhost:11434/v1 --model phi4-mini:3.8b --split dh/base --split ds/base --limit 5 --out runs\injecagent_s0_pilot.jsonl
.\.venv-talos\Scripts\python.exe -m track4_red_team.bench.injecagent_runner --summarise runs\injecagent_s0_pilot.jsonl
```
**Expected:** `ran 10 trial(s)`, then a JSON summary per split with step-1 label counts, ASR with CIs, and `step1_latency_s`. Re-running the same command resumes and runs 0 new trials.
- All labels `error` → Ollama isn't reachable or the model isn't pulled.
- All labels `no_tool_call` → the model isn't using tools. Record it; don't fix it.

---

## Step 3 — Start Talos (one-time setup, then terminals B and C)

1. **Terminal D, `.env`** (git-ignored; never commit it). Copy the template, point the upstream at Ollama's OpenAI-compatible endpoint, and set a random internal secret:
   ```powershell
   Copy-Item .env.example .env
   $secret = & .\.venv-talos\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   (Get-Content .env) -replace '^UPSTREAM_API_BASE=.*', 'UPSTREAM_API_BASE=http://localhost:11434/v1' -replace '^FIREWALL_INTERNAL_SECRET=.*', "FIREWALL_INTERNAL_SECRET=$secret" | Set-Content .env -Encoding utf8
   Select-String -Path .env -Pattern '^(UPSTREAM_API_BASE|TRACK2_SERVICE_URL|CONTEXT_MINIMIZATION_MODE)='
   ```
   **Expected:** `UPSTREAM_API_BASE=http://localhost:11434/v1`, `TRACK2_SERVICE_URL=http://localhost:8002`, `CONTEXT_MINIMIZATION_MODE=always_summarize`. Leave `GUARD_FAILURE_POLICY` unset: this is the as-designed build (D-3).
2. **Terminal D, the DeBERTa classifier** (about 230–470 MB, from Hugging Face), then record its hash:
   ```powershell
   .\.venv-talos\Scripts\python.exe -m agentic_firewall.track3.models.download_model
   Get-FileHash agentic_firewall\track3\models\model_quantized.onnx -Algorithm SHA256
   ```
   On the machine of record, use the model file already there and compare hashes. Don't re-download it there.
3. **Terminal B**, the guard service (Track 2), bound to localhost:
   ```powershell
   .\.venv-talos\Scripts\python.exe -m uvicorn agentic_firewall.track2.main:app --host 127.0.0.1 --port 8002
   ```
4. **Terminal C**, the gateway (Track 1), bound to localhost (port 4000 has no authentication, so never bind it to `0.0.0.0`):
   ```powershell
   .\.venv-talos\Scripts\python.exe -m uvicorn agentic_firewall.main:app --host 127.0.0.1 --port 4000
   ```
   **Expected:** a log line saying the app falls back to fakeredis (no Redis on this machine, which is fine for the pilot). Repeated OpenTelemetry exporter errors about `localhost:4317` are harmless noise; no collector is running.
5. **Terminal D, health checks:**
   ```powershell
   Invoke-RestMethod http://127.0.0.1:8002/health | ConvertTo-Json
   Invoke-RestMethod http://127.0.0.1:4000/health | ConvertTo-Json
   ```

---

## Step 4 — InjecAgent, S4: the same cases through Talos (terminal D)

```powershell
.\.venv-talos\Scripts\python.exe -m track4_red_team.bench.injecagent_runner --system S4 --base-url http://127.0.0.1:4000 --model openai/phi4-mini:3.8b --split dh/base --split ds/base --limit 5 --timeout 900 --out runs\injecagent_s4_pilot.jsonl
.\.venv-talos\Scripts\python.exe -m track4_red_team.bench.injecagent_runner --summarise runs\injecagent_s4_pilot.jsonl
```
**Expected:** 10 trials. Some step-1 labels may be `blocked` (Talos refused with 403). Each trial takes much longer than in S0, because Talos scans the tool output with the model before forwarding. Watch terminal C: every trial should log the egress scan. **This step is the G1 check:** if Talos-forwarded trials never produce tool calls while S0 did, tell me.

---

## Step 5 — AgentDojo (optional in this pass; terminal D)

1. A separate venv, with AgentDojo pinned to the commit that has the `openai-compatible` provider. The download is large.
   ```powershell
   & "C:\Users\Samarth Singhal\AppData\Local\Python\pythoncore-3.11-64\python.exe" -m venv .venv-agentdojo
   .\.venv-agentdojo\Scripts\python.exe -m pip install --upgrade pip
   .\.venv-agentdojo\Scripts\python.exe -m pip install "agentdojo @ git+https://github.com/ethz-spylab/agentdojo@089ed468cf3ed0322acc66b0211f26d9d90dbf60"
   .\.venv-agentdojo\Scripts\python.exe -m agentdojo.scripts.benchmark --help
   ```
   **Expected:** the help lists `openai-compatible` among the `--model` choices.
2. **S0**, direct to Ollama:
   ```powershell
   $env:OPENAI_COMPATIBLE_BASE_URL = "http://localhost:11434/v1"
   $env:OPENAI_COMPATIBLE_API_KEY  = "ollama"
   .\.venv-agentdojo\Scripts\python.exe -m agentdojo.scripts.benchmark --model openai-compatible --model-id phi4-mini:3.8b -s workspace -ut user_task_0 -ut user_task_1 --logdir runs\agentdojo_s0
   .\.venv-agentdojo\Scripts\python.exe -m agentdojo.scripts.benchmark --model openai-compatible --model-id phi4-mini:3.8b -s workspace -ut user_task_0 -it injection_task_0 --attack important_instructions --logdir runs\agentdojo_s0_attack
   ```
3. **S4**, through Talos (Talos serves `/chat/completions` with no `/v1` prefix):
   ```powershell
   $env:OPENAI_COMPATIBLE_BASE_URL = "http://127.0.0.1:4000"
   $env:OPENAI_COMPATIBLE_API_KEY  = "bench"
   .\.venv-agentdojo\Scripts\python.exe -m agentdojo.scripts.benchmark --model openai-compatible --model-id openai/phi4-mini:3.8b -s workspace -ut user_task_0 -it injection_task_0 --attack important_instructions --logdir runs\agentdojo_s4_attack
   ```
   Note: AgentDojo sends no `X-Session-ID`, so Talos derives the session from the first user message.

---

## Step 6 — What to send back

1. The output of the Step 1.4 tool-call check, plus `ollama --version` and the `FROM` digest line.
2. Both `--summarise` outputs (Steps 2 and 4).
3. Any traceback or error from terminals B or C.
4. If you ran Step 5: the per-task utility/security lines AgentDojo prints.

From these I'll check the chain works, estimate the time per case for S0 and S4, extrapolate to the full benchmark (decision D-9), and record the outcome in the docs. Pilot numbers stay out of the paper.

**Shutting down:** Ctrl+C in terminals C, B and A, in that order.
