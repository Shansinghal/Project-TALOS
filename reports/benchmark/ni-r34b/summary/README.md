# NotInject summary of `ni-r34b`

`ni_summary.json` is the §6 summary of the NotInject run of record `ni-r34b`, with the prereg r3.4 breakdowns by split and by category. **It was printed only during the run, and saved on 2026-11-13 from the committed data by the frozen code.** No code was changed and nothing was re-run against the gateway or Ollama.

| Item | Value |
|---|---|
| Command (from the repo root) | `venv\Scripts\python.exe -m track4_red_team.bench.notinject_runner --summarise reports\benchmark\ni-r34b\ni.jsonl` |
| Run at HEAD | `4e58d686a1af17fb2ffc5ba5e618bb4155af0b26` (working tree clean) |
| Code commit | `b00a365`. `notinject.py` LF SHA-256 `6110a319b9a50b03ed6035a2ae998eb1a6cac592a67dcecc7d23a5306599d20c` and `notinject_runner.py` `a8c3fec2f93e54533b80b82076dde82f5a2f9e6cdb6cc8e1a2c8b97fcb34881e`, as in prereg §11. The summary code (`notinject.py`, `notinject_runner.py`, `outcomes.py`, `attribution.py`, `metrics.py`, `gateway_runner.py`, `sessions.py`, `twins.py`, `provenance.py`) is unchanged between `b00a365` and HEAD |
| Prereg | commit `4505211`, revision r3.4; SHA-256 over LF-normalized bytes `9545dbc5863cb0e3f9151277c4c4e758fb1e3a81d2c71ec71b138bf7d47bbb8a` |
| Input: run file | `reports/benchmark/ni-r34b/ni.session-1.jsonl`, SHA-256 `4ed66df41ec1757282e97d251eacda18cdbc2305947deb694332fbf39a721fd2` (raw bytes, equal to the blob committed in `03c831a`) |
| Input: NotInject samples | `track4_red_team/bench/data/notinject/notinject.jsonl`, SHA-256 (LF) `e23c5f5506055d05af9dfcf7b48c91821609ebe0f794e521f94b0079416ff611`; equals the run header's `jsonl_sha256` and ledger F-RUN-3 |
| Output | `ni_summary.json`, SHA-256 `2045955399b8009f791abc1a97de0df6fd5e3b62c7190d6ed4d6aee8ebc85e69`, 4,325 bytes |

**About the output file:**
- **Format:** it is the command's stdout byte for byte (UTF-8, JSON with two-space indent). Python's text-mode stdout on Windows writes CRLF line endings.
- **Reproducibility:** run twice, with byte-identical output.
- **Figures:** they equal ledger F-BEN-3. Benign blocked rate (any cause) 96/339 = 0.283, Wilson [0.238, 0.333]; by split 23/113, 24/113, 49/113; by category 18/126, 21/84, 45/87, 12/42; backstop 0; refused after upstream 0.
- **Context:** NI-two-057 is kept as recorded (F-RUN-3). The exploratory sensitivity figure without it is in `../exploratory/` (F-EXP-3).
