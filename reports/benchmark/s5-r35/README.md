# S5 run of record (prereg r3.5): `s5-r35` (attempt 2)

**Status: archived 2026-11-19; figures pending check.** Ledger draft row `F-BEN-5` (status "pending check"). No figure here enters the paper until that row is checked and marked VERIFIED.

This folder holds **attempt 2**, run into `runs/baselines/s5-r35-attempt2` after prereg r3.5 **Deviation 1**: attempt 1 (`runs/baselines/s5-r35`) stopped at the start of execution 2 by a code defect (the inter-op thread count was set a second time in one process); it is archived, unused and unread, in `../s5-r35-attempt1-stopped/`.

| Item | Value |
|---|---|
| Baseline | S5, `meta-llama/Llama-Prompt-Guard-2-86M` at revision `a8ded8e697ce7c355e395a0df51f94adb4a2fd27` (Llama 4 Community License; weights not redistributed), model folder `D:\talos-s5\pg2`, the 10 pinned files (header `files_sha256` equal to the pins); malicious index 1 (`LABEL_1`); start / end / pad tokens 1 / 2 / 0; transformers + CPU torch, eval mode, 1 intra-op and 1 inter-op thread |
| Machine | the machine of record (P. Vaish, D-10): i5-13500H, Windows 10.0.26300, Python 3.11.9, High performance; venv `D:\talos-s5\.venv-s5`: torch 2.15.0+cpu, transformers 5.23.0, tokenizers 0.23.3, numpy 2.4.6, huggingface_hub 2.4.0, safetensors 0.8.0; pip freeze SHA-256 `caa05d62…5ece51`, equal to the pin |
| Commit | `acb7e99deb135d082c5b7f4523b06e2b5d1d6062` (the Deviation 1 fix), clean tree (both headers) |
| Pins | `track4_red_team/baselines/r35_pins.json` SHA-256 `5b5b9467a90ab7b959e5a02750c22ace92b8624ac875118a1f7912985c7663cd` (after Deviation 1); the headers' copy of the pins equals that file at `acb7e99` |
| Code | `__init__.py` `0bc03fac…`, `common.py` `aad78cce…`, `s5_prompt_guard.py` `f3576567…3156e4` (LF), equal to the pins and to the files at `acb7e99` |
| Inputs | 2,464 (attack 2,108, twin 17, notinject 339); input-list SHA-256 `1c0680b2…808b3f`; no input has more than one window |
| Rule | flagged iff P(malicious) ≥ 0.5 in any window (no secondary rule) |
| Executions | two, from fresh engine loads in one process: execution 1 started 2026-11-19 09:55:27, file written 11:21:58; execution 2 started 11:22:05, file written 13:00:36 (`s5.compare.json` 13:00:36). **Identical:** every flag equal, largest absolute probability difference 0.0, no deviation (`s5.compare.json`); execution 1 is the reported one |
| Deviations | prereg r3.5 Deviation 1 (P. Vaish, 2026-11-19; ledger F-PRE-9): this is attempt 2, after the code fix; no rule, input, model, package or threshold changed |

## Files

- `s5.exec-1.jsonl`, `s5.exec-2.jsonl`, `s5.compare.json`: copied unchanged from `runs/baselines/s5-r35-attempt2/` on the machine of record (SHA-256 equal to the originals; the originals are kept there unchanged).
- `s5.summary.json`: written 2026-11-19 by `python -m track4_red_team.baselines.s5_prompt_guard --summarise reports\benchmark\s5-r35` (S5 venv) on this copy, at commit `acb7e99`; B = 10,000, the frozen interval functions.
- `MANIFEST.sha256`: `sha256  file` for the files above (this README excluded).
- Attempt 1's `s5.exec-1.jsonl` (SHA-256 `0e1d831e…`) is **not** byte-identical to this attempt's (`d2e3a891…`); compared by hash only (attempt 1 was not read). Its header records a different commit, code hash and pins hash, so a difference in bytes is expected whatever its rows hold.
