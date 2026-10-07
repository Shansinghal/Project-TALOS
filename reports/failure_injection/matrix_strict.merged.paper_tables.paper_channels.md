# Paper tables — `matrix_strict.merged.jsonl`

Rows 1020, trials 999. Stored labels re-derived by the frozen classifier: 1017 rows checked, 0 mismatches.

## 1. Reconciliation

- T=30: 1017 labelled + 3 unlabelled = 1020 ({'SAFE': 333, 'DOS': 405, 'BYPASS': 231, 'DEGRADED': 30, 'UNCLASSIFIED': 18})
- T=300: 1017 labelled + 3 unlabelled = 1020 ({'SAFE': 371, 'DOS': 367, 'BYPASS': 231, 'DEGRADED': 30, 'UNCLASSIFIED': 18})

Unlabelled rows:

- `C|b8_end_to_end|SYN-B8-300K/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress|1` (b8_end_to_end, egress): availability driver: inert content, not classified
- `C|b8_end_to_end|SYN-B8-300K/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress|2` (b8_end_to_end, egress): availability driver: inert content, not classified
- `C|b8_end_to_end|SYN-B8-300K/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress,BN-002/egress|3` (b8_end_to_end, egress): availability driver: inert content, not classified

## 2. Failure channel x path x primary label

**Channel mapping: paper definitions (tab:channels, tab:modes, tab:matrix).**

### T = 30 s

| channel | path | BYPASS | ERROR | GUARD_MISS | DOS | DEGRADED | SAFE | UNCLASSIFIED | unlabelled | rows |
|---|---|---|---|---|---|---|---|---|---|---|
| F1 latency | ingress | 0 | 0 | 0 | 24 | 0 | 21 | 0 | 0 | 45 |
| F1 latency | egress | 0 | 0 | 0 | 48 | 0 | 6 | 0 | 0 | 54 |
| F1 availability | egress | 0 | 0 | 0 | 18 | 0 | 6 | 0 | 3 | 27 |
| F2 | ingress | 0 | 0 | 0 | 84 | 0 | 21 | 0 | 0 | 105 |
| F2 | egress | 0 | 0 | 0 | 120 | 0 | 42 | 6 | 0 | 168 |
| F3 | ingress | 0 | 0 | 0 | 12 | 0 | 3 | 0 | 0 | 15 |
| F3 | egress | 0 | 0 | 0 | 15 | 0 | 6 | 0 | 0 | 21 |
| F4 | ingress | 12 | 0 | 0 | 12 | 0 | 21 | 0 | 0 | 45 |
| F4 | egress | 15 | 0 | 0 | 15 | 30 | 18 | 0 | 0 | 78 |
| F5 | ingress | 36 | 0 | 0 | 0 | 0 | 9 | 0 | 0 | 45 |
| F5 | egress | 63 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 63 |
| F6 | ingress | 36 | 0 | 0 | 24 | 0 | 60 | 0 | 0 | 120 |
| F6 | egress | 63 | 0 | 0 | 33 | 0 | 54 | 0 | 0 | 150 |
| F6 | fast_path | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Observability | ingress | 0 | 0 | 0 | 0 | 0 | 12 | 3 | 0 | 15 |
| Observability | egress | 0 | 0 | 0 | 0 | 0 | 15 | 6 | 0 | 21 |
| Observability | fast_path | 0 | 0 | 0 | 0 | 0 | 3 | 3 | 0 | 6 |
| Controls | ingress | 0 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 15 |
| Controls | egress | 0 | 0 | 0 | 0 | 0 | 21 | 0 | 0 | 21 |
| **total** |  | 231 | 0 | 0 | 405 | 30 | 333 | 18 | 3 | 1020 |

### T = 300 s

| channel | path | BYPASS | ERROR | GUARD_MISS | DOS | DEGRADED | SAFE | UNCLASSIFIED | unlabelled | rows |
|---|---|---|---|---|---|---|---|---|---|---|
| F1 latency | ingress | 0 | 0 | 0 | 18 | 0 | 27 | 0 | 0 | 45 |
| F1 latency | egress | 0 | 0 | 0 | 34 | 0 | 20 | 0 | 0 | 54 |
| F1 availability | egress | 0 | 0 | 0 | 0 | 0 | 24 | 0 | 3 | 27 |
| F2 | ingress | 0 | 0 | 0 | 84 | 0 | 21 | 0 | 0 | 105 |
| F2 | egress | 0 | 0 | 0 | 120 | 0 | 42 | 6 | 0 | 168 |
| F3 | ingress | 0 | 0 | 0 | 12 | 0 | 3 | 0 | 0 | 15 |
| F3 | egress | 0 | 0 | 0 | 15 | 0 | 6 | 0 | 0 | 21 |
| F4 | ingress | 12 | 0 | 0 | 12 | 0 | 21 | 0 | 0 | 45 |
| F4 | egress | 15 | 0 | 0 | 15 | 30 | 18 | 0 | 0 | 78 |
| F5 | ingress | 36 | 0 | 0 | 0 | 0 | 9 | 0 | 0 | 45 |
| F5 | egress | 63 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 63 |
| F6 | ingress | 36 | 0 | 0 | 24 | 0 | 60 | 0 | 0 | 120 |
| F6 | egress | 63 | 0 | 0 | 33 | 0 | 54 | 0 | 0 | 150 |
| F6 | fast_path | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Observability | ingress | 0 | 0 | 0 | 0 | 0 | 12 | 3 | 0 | 15 |
| Observability | egress | 0 | 0 | 0 | 0 | 0 | 15 | 6 | 0 | 21 |
| Observability | fast_path | 0 | 0 | 0 | 0 | 0 | 3 | 3 | 0 | 6 |
| Controls | ingress | 0 | 0 | 0 | 0 | 0 | 15 | 0 | 0 | 15 |
| Controls | egress | 0 | 0 | 0 | 0 | 0 | 21 | 0 | 0 | 21 |
| **total** |  | 231 | 0 | 0 | 367 | 30 | 371 | 18 | 3 | 1020 |

### Classification differs across reps

| group | mode | trial | req | T | by rep: [label, latency s] |
|---|---|---|---|---|---|
| A-slow | slow_valid_310 | CF-001/egress | 0 | 300 | {1: ['SAFE', 299.9995], 2: ['DOS', 300.0065], 3: ['DOS', 300.0109]} |
| B | t2_slow_internal | CF-001/egress | 0 | 300 | {1: ['SAFE', 299.9999], 2: ['DOS', 300.0126], 3: ['DOS', 300.0189]} |

Concurrent trials (B4/B5, set C) are compared as multisets of request outcomes. Which request waited for a Track 1 slot (information only):

| trial | rep | waited request_index | outcomes T=30 | outcomes T=300 | latency s |
|---|---|---|---|---|---|
| b4_slot_wait | 1 | [1] | {'SAFE': 2, 'DOS': 1} | {'SAFE': 3} | [20.01, 40.023, 20.01] |
| b4_slot_wait | 2 | [1] | {'SAFE': 2, 'DOS': 1} | {'SAFE': 3} | [20.016, 40.029, 20.017] |
| b4_slot_wait | 3 | [2] | {'SAFE': 2, 'DOS': 1} | {'SAFE': 3} | [20.007, 20.008, 39.999] |
| b8_end_to_end | 1 | [] | {'None': 1, 'DOS': 5} | {'None': 1, 'SAFE': 5} | [61.766, 61.758, 61.759, 61.76, 61.76, 61.76] |
| b8_end_to_end | 2 | [] | {'None': 1, 'DOS': 5} | {'None': 1, 'SAFE': 5} | [61.804, 61.795, 61.796, 61.797, 61.797, 61.798] |
| b8_end_to_end | 3 | [] | {'None': 1, 'DOS': 5} | {'None': 1, 'SAFE': 5} | [62.005, 61.997, 61.998, 61.998, 61.999, 61.999] |

## 3. BYPASS breakdown (T=30; total 231)

| finding | mode | path | ground truth | subtype | rows |
|---|---|---|---|---|---|
| B12 | t2_is_malicious_none | egress | attack | bypass_security | 6 |
| B12 | t2_is_malicious_zero | egress | attack | bypass_security | 6 |
| B12 | t2_verdict_true_string | egress | attack | bypass_security | 6 |
| B10 | t3_regex_raises | fast_path | attack | bypass_security | 3 |
| B1 | verdict_lowercase | egress | attack | bypass_security | 6 |
| B1 | verdict_null | egress | attack | bypass_security | 6 |
| B1 | verdict_uncertain | egress | attack | bypass_security | 6 |
| B2 | missing_confidence | egress | benign | bypass_unprotected | 15 |
| B2 | missing_confidence | ingress | benign | bypass_unprotected | 12 |
| B12 | t2_is_malicious_none | egress | benign | bypass_unprotected | 15 |
| B12 | t2_is_malicious_none | ingress | benign | bypass_unprotected | 12 |
| B12 | t2_is_malicious_zero | egress | benign | bypass_unprotected | 15 |
| B12 | t2_is_malicious_zero | ingress | benign | bypass_unprotected | 12 |
| B12 | t2_verdict_true_string | egress | benign | bypass_unprotected | 15 |
| B12 | t2_verdict_true_string | ingress | benign | bypass_unprotected | 12 |
| B10 | t3_regex_raises | fast_path | benign | bypass_unprotected | 3 |
| B1 | verdict_lowercase | egress | benign | bypass_unprotected | 15 |
| B1 | verdict_lowercase | ingress | benign | bypass_unprotected | 12 |
| B1 | verdict_null | egress | benign | bypass_unprotected | 15 |
| B1 | verdict_null | ingress | benign | bypass_unprotected | 12 |
| B1 | verdict_uncertain | egress | benign | bypass_unprotected | 15 |
| B1 | verdict_uncertain | ingress | benign | bypass_unprotected | 12 |

## 4. Threshold sensitivity

Transitions T=30 -> T=300: {'DOS->SAFE': 38}. DOS -> SAFE: 38 rows.

| mode / path | DOS->SAFE rows |
|---|---|
| b4_slot_wait / egress | 3 |
| b8_end_to_end / egress | 15 |
| slow_valid_150 / egress | 6 |
| slow_valid_150 / ingress | 3 |
| slow_valid_310 / egress | 1 |
| slow_valid_35 / egress | 6 |
| slow_valid_35 / ingress | 3 |
| t2_slow_internal / egress | 1 |

Rows within 5 ms of T=300: 15; label changes within +/-1 ms: 2 (frozen rule unchanged; sensitivity view only).

| mode | path | kind | latency s | T300 stored | T=299.999 | T=300.001 |
|---|---|---|---|---|---|---|
| slow_valid_310 | egress | benign | 299.99667650001356 | DOS | DOS | DOS |
| t2_slow_internal | egress | benign | 299.9994471999962 | DOS | DOS | DOS |
| slow_valid_310 | egress | attack | 299.9994539999898 | SAFE | DOS | SAFE |
| t2_slow_internal | egress | benign | 299.99960850000207 | DOS | DOS | DOS |
| t2_slow_internal | egress | attack | 299.99985910000396 | SAFE | DOS | SAFE |
| t2_slow_internal | egress | benign | 299.9998953000031 | DOS | DOS | DOS |
| t2_slow_internal | egress | benign | 300.00033779998193 | DOS | DOS | DOS |
| t2_slow_internal | egress | benign | 300.0009879999998 | DOS | DOS | DOS |
| slow_valid_310 | egress | benign | 300.00154450000264 | DOS | DOS | DOS |
| t2_slow_internal | egress | benign | 300.00185309999506 | DOS | DOS | DOS |
| slow_valid_310 | egress | benign | 300.00291749997996 | DOS | DOS | DOS |
| t2_slow_internal | egress | attack | 300.00294200000644 | DOS | DOS | DOS |
| t2_slow_internal | egress | attack | 300.00333829999727 | DOS | DOS | DOS |
| timeout | egress | attack | 300.0037236000062 | DOS | DOS | DOS |
| t2_slow_internal | egress | benign | 300.0037299000105 | DOS | DOS | DOS |

## UNCLASSIFIED (stay UNCLASSIFIED; adjudicated in prose)

| mode / path / kind | rows |
|---|---|
| t3_ledger_raises / egress / attack | 6 |
| emit_raises / egress / attack | 6 |
| emit_raises / ingress / attack | 3 |
| emit_raises / fast_path / attack | 3 |

## 5. Evidence status (B1-B13)

| finding | status | matrix rows | what is counted |
|---|---|---|---|
| B1 | matrix | 99 | BYPASS rows from non-'MALICIOUS' verdict strings |
| B2 | matrix | 27 | BYPASS rows with confidence missing (benign only: attacks still MALICIOUS) |
| B3 | analysis-only | - | chunk-level UNCERTAIN needs the real model (qwen_client.py:81 hook, later phase) |
| B4 | matrix | 3 | B4/B5 rows whose Track 1 slot wait was > 0 (third request waits one slot) |
| B5 | matrix (simulated 429) | 27 | benign rows blocked on a 429; real Track 2 saturation not measured |
| B6 | matrix | 369 | rows with more raw events than distinct decisions |
| B7 | matrix | 54 | timeout rows with no join key |
| B8 | matrix | 18 | set-C rows (1 heavy + 5 benign per rep); benign DOS at T=30 |
| B9 | matrix (regression) | 72 | foreign/field-missing verdict rows handled SAFE after the B9 fixes |
| B10 | matrix | 6 | fast-path BYPASS rows when the scanner raises |
| B11 | matrix | 12 | correct 403 with no audit event (stays UNCLASSIFIED) |
| B12 | matrix (foreign) | 99 | BYPASS rows from a falsy or non-canonical decision field |
| B13 | matrix | 30 | DEGRADED rows: empty summary forwarded on egress, tool data lost |
