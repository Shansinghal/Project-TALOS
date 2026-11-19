# S1 run of record (prereg r3.5): `s1-r35`

**Status: archived 2026-11-19; figures pending check.** Ledger draft row `F-BEN-4` (status "pending check"). No figure here enters the paper until that row is checked and marked VERIFIED.

| Item | Value |
|---|---|
| Baseline | S1, "DeBERTa alone": `protectai/deberta-v3-base-prompt-injection-v2` at revision `69d3788…`, the FP32 ONNX export Talos loads as `agentic_firewall/track3/models/model_quantized.onnx` (SHA-256 `f0ea7f23…7b228c`), `tokenizer.json` `9b81eccb…87ff1d`; ONNX Runtime 1.30.0, tokenizers 0.23.1, numpy 1.26.4; session options: all graph optimizations, 2 intra-op, 1 inter-op thread |
| Machine | the machine of record (P. Vaish, D-10): i5-13500H, Windows 10.0.26300, Python 3.11.9, High performance; venv `D:\Project Talos\venv` (pip freeze SHA-256 `80592364…a2389a`, recorded, not pinned) |
| Commit | `380862e5214118197c05c6ce63e61ddcb55db133`, clean tree (both headers) |
| Pins | `track4_red_team/baselines/r35_pins.json` SHA-256 `e54417b6ac2009f59d3355be11ac86b49cef20b42d4cf63bd0e511c85140dca3` (the r3.5 addendum's pins, before Deviation 1); the headers' copy of the pins equals that file at `380862e` |
| Code | `__init__.py` `0bc03fac…`, `common.py` `aad78cce…`, `s1_deberta.py` `f60bc65c…` (LF), equal to the pins and to the files at `380862e` |
| Inputs | 2,464 (attack 2,108, twin 17, notinject 339); input-list SHA-256 `1c0680b2…808b3f`; no input has more than one window |
| Rules | primary (P(INJECTION) ≥ 0.5 in any window), `first_512_tokens_only`, `threshold_0.85` |
| Executions | two, from fresh engine loads: execution 1 started 2026-11-19 01:25:40, file written 01:59:51; execution 2 started 01:59:56, file written 02:33:26 (`s1.compare.json` 02:33:26). **Identical:** every flag equal, largest absolute probability difference 0.0, no deviation (`s1.compare.json`); execution 1 is the reported one |
| Deviations | none for S1. Prereg r3.5 Deviation 1 concerns S5 only (S1's code and pins are unchanged by it) |

## Files

- `s1.exec-1.jsonl`, `s1.exec-2.jsonl`, `s1.compare.json`: copied unchanged from `runs/baselines/s1-r35/` on the machine of record (SHA-256 equal to the originals; the originals are kept there unchanged).
- `s1.summary.json`: written 2026-11-19 by `python -m track4_red_team.baselines.s1_deberta --summarise reports\benchmark\s1-r35` (Talos venv) on this copy, at commit `acb7e99` (S1 code identical to `380862e`). Its `made_by.prereg_sha256` (`8e61332c…`) is the prereg with Deviation 1 added; the headers' `prereg_sha256` is the prereg at `380862e`. B = 10,000, the frozen interval functions.
- `MANIFEST.sha256`: `sha256  file` for the files above (this README excluded).
