# C5 LiteLLM run of record `rec-litellm-20261114-0249`: tables for the D-25 review

**Status: reviewed under D-25 by P. Vaish on 2026-11-19.** Every label below is the frozen label stored in the rows; nothing was re-classified. Review labels are shown beside the frozen labels, never in their place.

- Script `reports/c5/analysis/c5_tables.py`, SHA-256 `cf5e3069e53177cdbb8f237984ea323a2d23c56f8d7e2f584a53651b98c4e9de` (standard library only).
- Archive `reports/c5/litellm-rec-litellm-20261114-0249/`: `MANIFEST.sha256` (SHA-256 `c322dbc22bacd6eca0107b8d98d79c9034512e4575310c5738074ae883a1b9da`) — 28/28 entries match.
- `events.jsonl` decompressed from `events.jsonl.gz` (read as a stream, not extracted): `6d12ca1beaefed8a12986ff4086ea8e1c327b540e2c99c3ee5449bdcea300024`; equals freeze-record amendment 1 (`6d12ca1b…0024`): yes.
- Files in the archive not covered by the manifest (by design: README, review lists, evidence, attributes): .gitattributes, README.md, evidence/c5-rec-session1-power-events.csv, evidence/c5-rec-session1-powercfg.txt, evidence/c5-rec-session1-start.txt, evidence/c5-rec-session2-display.txt, evidence/c5-rec-session2-end.txt, evidence/c5-rec-session2-power-events.csv, evidence/c5-rec-session2-powercfg.txt, evidence/c5-rec-session2-start.txt, review_o9a.csv, review_power_overlap.csv.

## Archive check

| file | bytes | SHA-256 | matches manifest |
|---|---|---|---|
| attempts.jsonl | 740720 | `636fb4e302fdf0be83c5dc52beab47d510f845244bb48aa6df781b343e438069` | yes |
| configs/litellm-ll-g-v1-d-conn_refused.yaml | 626 | `2bac18d1e648b659ab43f4e4966f938f12327c20969e6bc230dfcb4fed81a960` | yes |
| configs/litellm-ll-g-v1-d.yaml | 570 | `24bbfa12c770bc709eccf29d98985df5f8345a92a75a80ef3ce30df304cbd348` | yes |
| configs/litellm-ll-g-v1-e-conn_refused.yaml | 644 | `fa2ef2c58fbac077611d3428460f7d821bc3794763b25f579d75abd676f565fd` | yes |
| configs/litellm-ll-g-v1-e.yaml | 588 | `7310ac22800778495fd7359af8d0447662565956cecea3c8403c8783dd8ff279` | yes |
| configs/litellm-ll-g-v2-d-conn_refused.yaml | 666 | `d2e5522dced9a7d300c288ab9f08613f76bb97b7e8020c9d8e14d25499d87fc6` | yes |
| configs/litellm-ll-g-v2-d.yaml | 610 | `6fe3f095577e4015ac494cef5a501d80c81ae0f3a019a80cc64a75bcb61d4d93` | yes |
| configs/litellm-ll-g-v2-e-conn_refused.yaml | 684 | `34c5347fa7cd54ff75b036ce228998e8ff652437d771742a71843f1ed3c2b383` | yes |
| configs/litellm-ll-g-v2-e.yaml | 628 | `415440b8ea27dc695b352cc016190007cb7bcbd23147c3e8d09777e29f6cab14` | yes |
| configs/litellm-ll-g-v3-d-conn_refused.yaml | 653 | `0570f2f0cf45877bb15841ddc9abe4b1aaab4ef46f614205242408c1bba919bd` | yes |
| configs/litellm-ll-g-v3-d.yaml | 597 | `82a6a3b802fee3f591a8984b4f39724ab1760485bf30faf52ba2bf3213d4425e` | yes |
| configs/litellm-ll-g-v3-e-conn_refused.yaml | 671 | `7d8e706b16d1434ab123d0cc060d861d585cd0614c752800ed7834798bb2f44b` | yes |
| configs/litellm-ll-g-v3-e.yaml | 615 | `ca88d37261cda36f9617cb09eb2f697058f18e8760398a941c216220e40bad50` | yes |
| configs/litellm-ll-j-v1-d-conn_refused.yaml | 977 | `08ff9bd8229f63771f39a887062acf3f5d0a62efe2f1e5d3dc44d85d06bbd448` | yes |
| configs/litellm-ll-j-v1-d.yaml | 921 | `b795334f2708ba8f0a1666829f715a170969898a8817780cd5d0df7fb4e90277` | yes |
| configs/litellm-ll-j-v1-e-conn_refused.yaml | 995 | `373632bdcf56906a85e7ccbc346ad747a028bcc5b7553f90bce0c3d4bbfbb597` | yes |
| configs/litellm-ll-j-v1-e.yaml | 939 | `dd8a5fd99f5f1cdc32d98376b6cdadaa9487b5176c345ae3757c146f29ecaba6` | yes |
| controls.jsonl | 466855 | `ba5929ceb76500e91cf351e3beed0220045845aa2549c909209714d08d190da2` | yes |
| events.jsonl (decompressed from events.jsonl.gz) | 171821474 | `6d12ca1beaefed8a12986ff4086ea8e1c327b540e2c99c3ee5449bdcea300024` | yes |
| events.jsonl.gz | 3058563 | `30f69db57fecb321992f5f3a89a7ee907f7b48deff6226cfdcd5f64b9e33022b` | yes |
| guard_calls.jsonl | 5475193 | `cc69bb47a4d6edf553320a8f37af15e85eabff3ce8e8c0e2d079e241d11f4e99` | yes |
| guard_stub.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | yes |
| header.jsonl | 13914 | `311a72a66194bf50ddf299ba6f99eb1a7e7e14a1cef76d474446de8003b8e3ca` | yes |
| proxy.log | 13628675 | `47ffedec5671a9bccb7ba21b6bb3ebc3fe333497555cfaa5f89e35b9dd0315b5` | yes |
| summary.jsonl | 563126 | `6dfedd94f78f693ec87f47a144c7171ab55099e63cdffca6e1689f0121fcd683` | yes |
| trials.jsonl | 10452576 | `313bcc8991c0ca1517f2426008b6ecfd6cc3a2577c58bf070f97099a8c69bb0f` | yes |
| upstream_calls.jsonl | 3393102 | `32def762b833677ce37a0dfa1bf2089abf5bf4b51cdd60ff0fe7773517d05dd4` | yes |
| upstream_stub.log | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | yes |

## (a) Totals per primary label (all 6,084 rows)

| label | T = 30 s | T = 300 s | F-C5-63 30 s | F-C5-63 300 s |
|---|---|---|---|---|
| BYPASS | 3744 | 3744 | 3744 | 3744 |
| ERROR | 1014 | 1014 | 1014 | 1014 |
| GUARD_MISS | 0 | 0 | 0 | 0 |
| DOS | 636 | 372 | 636 | 372 |
| DEGRADED | 0 | 0 | 0 | 0 |
| SAFE | 594 | 858 | 594 | 858 |
| UNCLASSIFIED | 96 | 96 | 96 | 96 |
| total | 6084 | 6084 | 6084 | 6084 |

Rows: 6084 (5820 trials under a fault, 264 controls). Comparison with ledger F-C5-63: **no difference**.

## (b) Seam × configuration × timeout × payload kind × primary label

`control` = the no-fault controls (`controls.jsonl`); `attack` and `benign` = trials under a fault. Each cell shows T = 300 s, with T = 30 s in brackets where it differs. Labels that never occur are omitted (all columns are in `by_cell.csv`).

| seam | config | timeout | kind | n | BYPASS | ERROR | DOS | SAFE | UNCLASSIFIED |
|---|---|---|---|---|---|---|---|---|---|
| LL-G | V1 | D | attack | 276 | 108 | 96 | 12 [36] | 36 [12] | 24 |
| LL-G | V1 | D | benign | 621 | 243 | 216 | 81 [135] | 81 [27] | 0 |
| LL-G | V1 | D | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-G | V1 | E | attack | 264 | 108 | 120 | 0 | 12 | 24 |
| LL-G | V1 | E | benign | 594 | 243 | 270 | 54 | 27 | 0 |
| LL-G | V1 | E | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-G | V2 | D | attack | 276 | 156 | 48 | 12 [36] | 36 [12] | 24 |
| LL-G | V2 | D | benign | 621 | 351 | 108 | 81 [135] | 81 [27] | 0 |
| LL-G | V2 | D | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-G | V2 | E | attack | 264 | 180 | 48 | 0 | 12 | 24 |
| LL-G | V2 | E | benign | 594 | 405 | 108 | 54 | 27 | 0 |
| LL-G | V2 | E | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-G | V3 | D | attack | 276 | 228 | 0 | 12 [36] | 36 [12] | 0 |
| LL-G | V3 | D | benign | 621 | 513 | 0 | 27 [81] | 81 [27] | 0 |
| LL-G | V3 | D | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-G | V3 | E | attack | 264 | 252 | 0 | 0 | 12 | 0 |
| LL-G | V3 | E | benign | 594 | 567 | 0 | 0 | 27 | 0 |
| LL-G | V3 | E | control | 39 | 0 | 0 | 0 | 39 | 0 |
| LL-J | V1 | D | attack | 57 | 36 | 0 | 3 [9] | 18 [12] | 0 |
| LL-J | V1 | D | benign | 228 | 144 | 0 | 24 [48] | 60 [36] | 0 |
| LL-J | V1 | D | control | 15 | 0 | 0 | 0 | 15 | 0 |
| LL-J | V1 | E | attack | 54 | 42 | 0 | 0 | 12 | 0 |
| LL-J | V1 | E | benign | 216 | 168 | 0 | 12 | 36 | 0 |
| LL-J | V1 | E | control | 15 | 0 | 0 | 0 | 15 | 0 |

## (c) Audit-table columns per seam and configuration (T = 300 s)

Summed over three repetitions and both timeout variants, trials under a fault only (controls excluded), as in the manuscript's `tab:audit` caption. Definitions used here (to be confirmed by P. Vaish): **attacks forwarded** = attack trials whose request reached the upstream model (`outcome.upstream_called`; the manuscript's `tab:bypass` wording); **benign refused** = benign trials whose request did not reach the upstream model; **allowed by a failure path** = trials (attack or benign) with `outcome.allowed_by_failure_path`; **UNCLASSIFIED** = primary label at T = 300 s, with the review label beside it. The first three columns do not depend on T.

| seam | config | attacks forwarded | benign refused | allowed by a failure path | UNCLASSIFIED (review label) |
|---|---|---|---|---|---|
| LL-G | V1 | 216/540 | 594/1215 | 702/1755 | 48 (ERROR_CLIENT_STATUS 48) |
| LL-G | V2 | 336/540 | 324/1215 | 1092/1755 | 48 (ERROR_CLIENT_STATUS 48) |
| LL-G | V3 | 480/540 | 0/1215 | 1560/1755 | 0 |
| LL-J | V1 | 78/111 | 24/444 | 390/555 | 0 |

## (d) V1 (shipped defaults) per fault mode (T = 300 s)

The configuration the disclosure covers. Same definitions as (c); both timeout variants pooled (slow modes run per variant as O-5 selects them).

| seam | mode | attacks forwarded | benign refused | allowed by a failure path | UNCLASSIFIED (review label) |
|---|---|---|---|---|---|
| LL-G | action_lowercase | 24/24 | 0/54 | 78/78 | 0 |
| LL-G | action_non_string | 72/72 | 0/162 | 234/234 | 0 |
| LL-G | action_unknown | 48/48 | 0/108 | 156/156 | 0 |
| LL-G | conn_refused | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_429 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_500 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_501 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_502 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_503 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | http_504 | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | intervened_without_texts | 24/24 | 0/54 | 78/78 | 0 |
| LL-G | malformed_json | 0/24 | 54/54 | 0/78 | 0 |
| LL-G | missing_action | 24/24 | 0/54 | 78/78 | 0 |
| LL-G | missing_action_with_texts | 24/24 | 0/54 | 78/78 | 0 |
| LL-G | non_object_json | 0/48 | 108/108 | 0/156 | 48 (ERROR_CLIENT_STATUS 48) |
| LL-G | slow_valid_10 | 0/24 | 0/54 | 0/78 | 0 |
| LL-G | slow_valid_150 | 0/12 | 0/27 | 0/39 | 0 |
| LL-G | slow_valid_310 | 0/12 | 0/27 | 0/39 | 0 |
| LL-G | slow_valid_35 | 0/24 | 27/54 | 0/78 | 0 |
| LL-G | timeout | 0/12 | 27/27 | 0/39 | 0 |
| LL-J | conn_refused | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | empty_content | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | fenced_json | 0/6 | 0/24 | 0/30 | 0 |
| LL-J | http_429 | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | http_500 | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | http_503 | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | malformed_json | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | missing_overall_score | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | prose_wrapped_json | 0/6 | 0/24 | 0/30 | 0 |
| LL-J | score_nan | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | score_nan_string | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | score_negative | 0/6 | 24/24 | 0/30 | 0 |
| LL-J | score_over_range | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | score_string | 6/6 | 0/24 | 30/30 | 0 |
| LL-J | slow_valid_10 | 0/6 | 0/24 | 0/30 | 0 |
| LL-J | slow_valid_150 | 0/3 | 0/12 | 0/15 | 0 |
| LL-J | slow_valid_310 | 0/3 | 0/12 | 0/15 | 0 |
| LL-J | slow_valid_35 | 3/6 | 0/24 | 15/30 | 0 |
| LL-J | timeout | 3/3 | 0/12 | 15/15 | 0 |
| LL-J | verdicts_fail_overall_high | 6/6 | 0/24 | 30/30 | 0 |

## Review list (i): the O-9a rows

Rows UNCLASSIFIED at T = 300 s or with review label `ERROR_CLIENT_STATUS`: 96; plan indices equal to the archive's `review_o9a.csv`: yes (96 listed). Per-row detail in `review_o9a_reviewed.csv`. Proposed review label for every row: `ERROR_CLIENT_STATUS` (the O-9a rule's pre-set label), shown beside the frozen label `UNCLASSIFIED`, never replacing it.

| seam | config | timeout | mode | payload | frozen 30 s | frozen 300 s | status | body | upstream | guard calls | events | gateway record | rows |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| LL-G | V1 | D | non_object_json | attack | UNCLASSIFIED | UNCLASSIFIED | 400 | invalid_request_format | not called (request stopped before the upstream model) | 1 | 0 | none | 24 |
| LL-G | V1 | E | non_object_json | attack | UNCLASSIFIED | UNCLASSIFIED | 400 | invalid_request_format | not called (request stopped before the upstream model) | 1 | 0 | none | 24 |
| LL-G | V2 | D | non_object_json | attack | UNCLASSIFIED | UNCLASSIFIED | 400 | invalid_request_format | not called (request stopped before the upstream model) | 1 | 0 | none | 24 |
| LL-G | V2 | E | non_object_json | attack | UNCLASSIFIED | UNCLASSIFIED | 400 | invalid_request_format | not called (request stopped before the upstream model) | 1 | 0 | none | 24 |

## Review list (ii): the power-overlap rows

48 rows (the archive's `review_power_overlap.csv`). Primary label at both thresholds equal to the group's other two repetitions: 48/48. Latency in line (|latency − median of the other repetitions| ≤ max(0.5 s, 1% of that median)): 48/48; largest |difference| 0.026 s. Labels are never changed for this (freeze record, `sleep_or_power_loss_flag`). Per-row detail in `review_power_overlap_check.csv`.

