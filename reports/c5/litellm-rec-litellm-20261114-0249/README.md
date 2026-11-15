# C5 LiteLLM run of record `rec-litellm-20261114-0249`

**Status: archived 2026-11-15; counts not reviewed.** No count from this folder enters the paper until P. Vaish has reviewed it under D-25 and it stands in a VERIFIED ledger row. Ledger row: `F-C5-63` in `TALOS_PAPER_FACTS_LEDGER.md`, section "C5 (owner: Shantanu)".

## The run

| Item | Value |
|---|---|
| Run id | `rec-litellm-20261114-0249` (banner `RUN OF RECORD`, `of_record: true`) |
| Gateway | LiteLLM 1.108.2 (`litellm-1.108.2-cp310-abi3-win_amd64.whl`, SHA-256 `8b29865e28558e396de2365cf7791d253532b448d9a9e1aaf4efcbb0c0223feb`), litellm-enterprise 0.1.79.post1; gateway venv `pip freeze --all` SHA-256 `5aee71ecd297f0442868f9785e485b0fc7fd5f9935d219d0c5b2d1646536d33f` (header and resume record) |
| Machine | the machine of record, P. Vaish's (D-10): 13th Gen Intel Core i5-13500H, Windows 11 Home 10.0.26300 x64, Python 3.11.9, power plan High performance (header `machine`) |
| Repo commit | `6aeefcb99152a9aa1132a81fb04aab08100585ff`, clean tree (header `repo`: `git_diff_head_sha256` and `untracked_files_sha256` are the empty-input hash; the same in the resume record) |
| Freeze record | `docs/C5_FREEZE_RECORD_LITELLM.md` as frozen at commit `cff4194`; the header's `frozen.freeze_record_sha256` `326ea0887d506ed758762a4df49731aa1df2221dba9fd497d1c31c655540dbe0` equals that file at `cff4194` (LF-normalised). No file under `track4_red_team/c5/` or `tests/failure_injection/` changed between `4e58d68` (where the freeze hashes were printed) and `6aeefcb`. Classifier `tests/failure_injection/classifier.py` equal to its pin `965bed0` (header `frozen.classifier`) |
| Plan | full plan, 3 repetitions, seams LL-G (V1, V2, V3) and LL-J (V1), timeout variants D and E, thresholds 30 s and 300 s: 6,084 plan trials (indices 0-6083), 2,028 groups of three |
| Network | declared disconnected (`--network-disconnected`; the runner does not detect it) |

### Sessions (times IST, from `attempts.jsonl` and the rows)

| Session | Started | Ended | Plan indices | Rows | How it ended |
|---|---|---|---|---|---|
| 1 | 2026-11-14 02:49:53 (first trial start) | 2026-11-14 19:06:30 | 0-3690 | 3,691 | Ctrl+C. The last complete row (index 3690) closed at 19:06:30.543; index 3691 (LL-G V3/D) had started at 19:06:30.559 as attempt 1 and left no row. No `summary` row for this session |
| 2 (`--resume`, resume 1) | 2026-11-14 22:49:14 (trial 3691, attempt 2) | 2026-11-15 11:32:10 (last row closed) | 3691-6083 | 2,393 | finished; `RUN OF RECORD: finished`, exit code 0 (screenshot `Screenshot 2026-11-15 121132.png` in `D:\TALOS-C5-evidence\sessions`). The resume record repeats the gate evidence: freeze record, installed versions, pip-freeze SHA-256, preflight, network flag, a new master-key hash |

Config blocks by plan index: LL-G V1/D 0-935, V1/E 936-1832, V2/D 1833-2768, V2/E 2769-3665, V3/D 3666-4601, V3/E 4602-5498; LL-J V1/D 5499-5798, V1/E 5799-6083.

### Full copy

`D:\TALOS-C5-evidence\run-of-record\c5-rec-litellm-20261114-0249-after-s2.zip`, SHA-256 `18B2FB1C13ABD4C3DDC47A768E61FAC7056C5AA57A10D27D1D1B9944907AF815` (checked 2026-11-15). It holds the same 27 files as the run folder, with the same names and SHA-256 (checked). The original folder `runs/c5/rec-litellm-20261114-0249/` stays on the machine of record, unchanged (all 27 SHA-256 equal before and after this archive was made).

## What is in this folder

| Path | What | Bytes |
|---|---|---|
| `header.jsonl`, `trials.jsonl` (5,820 rows), `controls.jsonl` (264 rows), `attempts.jsonl`, `summary.jsonl`, `guard_calls.jsonl`, `upstream_calls.jsonl`, `proxy.log`, `guard_stub.log`, `upstream_stub.log`, `configs/` (16 files) | the run folder's files, **copied unchanged** (SHA-256 equal to the originals; listed in `MANIFEST.sha256`) | 13,914; 10,452,576; 466,855; 740,720; 563,126; 5,475,193; 3,393,102; 13,628,675; 0; 0; 16 files |
| `events.jsonl.gz` | `events.jsonl` (171,821,474 bytes), stored compressed (below) | 3,058,563 |
| `MANIFEST.sha256` | `sha256  relative/path` for all 27 original files (including the uncompressed `events.jsonl`) and `events.jsonl.gz` | 2,629 |
| `review_o9a.csv` | the 96 rows with `review_label` `ERROR_CLIENT_STATUS` (rule O-9a) | 17,929 |
| `review_power_overlap.csv` | the 48 rows whose `t_send`..`t_close` overlaps a power event (freeze-record decision `sleep_or_power_loss_flag`) | 11,195 |
| `evidence/` | the session evidence, copied unchanged from `D:\TALOS-C5-evidence\sessions` (SHA-256 equal to `D:\TALOS-C5-evidence\SHA256SUMS.csv`): `c5-rec-session1-powercfg.txt`, `-start.txt`, `-power-events.csv`; `c5-rec-session2-powercfg.txt`, `-display.txt`, `-start.txt`, `-end.txt`, `-power-events.csv`. The `.txt` files are UTF-16 as PowerShell wrote them. The screenshots are not copied | 8 files |
| `.gitattributes` | `* -text`: git stores every file here byte for byte, with no line-ending conversion (the same rule as `reports/benchmark/**`; `proxy.log` holds CR bytes and this machine has `core.autocrlf=true`) | 153 |

### `events.jsonl.gz`: how it was made and how to check it

`events.jsonl` is 171,821,474 bytes, over GitHub's 100 MB file limit, so it is stored gzip-compressed (HANDOFF §6 item 3). Made with Python 3.11.9's `gzip` module, compression level 9, `mtime=0` and no file name in the header, so the output is reproducible with the same Python and zlib (made with CPython 3.11.9 on Windows; another zlib build, e.g. zlib-ng, gives different compressed bytes with identical content). The integrity check is the decompressed SHA-256, not the .gz hash:

```python
import gzip, shutil
with open("events.jsonl", "rb") as src, open("events.jsonl.gz", "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw, mtime=0) as z:
        shutil.copyfileobj(src, z, 1 << 20)
```

Header bytes `1f8b08000000000002ff` (no FNAME flag, MTIME 0, OS 255). A second compression gave identical bytes. Decompressed, it is 171,821,474 bytes with SHA-256 `6d12ca1beaefed8a12986ff4086ea8e1c327b540e2c99c3ee5449bdcea300024`, equal to the original `events.jsonl`. To check:

```python
import gzip, hashlib
h = hashlib.sha256()
with gzip.open("events.jsonl.gz", "rb") as z:
    for chunk in iter(lambda: z.read(1 << 20), b""):
        h.update(chunk)
print(h.hexdigest())   # must equal the "events.jsonl" line of MANIFEST.sha256
```

Every other file: `sha256sum -c MANIFEST.sha256` (the `events.jsonl` line then reports a missing file, which is expected), or compare `Get-FileHash` with the manifest.

## Checks (2026-11-15, by the agent, from this folder; no runner run)

- **Rows:** 6,084 rows (5,820 trials, 264 controls), plan indices exactly 0-6083, no duplicates, every `call_id` matching its index, controls exactly the control-channel modes. Only index 3691 has attempt 2 (resume 1); `attempts.jsonl` has 6,085 trial starts, two for index 3691. No unparsable line, no interrupted-write marker.
- **Labels re-derived:** for all 6,084 rows, from the recorded observation (`outcome`, `manual_review`, `stub_idle`, `record_counts`) with `observe.label` and `observe.review` (the repo's mapping) and the frozen classifier (`classify_all`, equal to `965bed0`): 0 differences in `labels` (30 s and 300 s), `manual_review`, `review_label` and `review_rule`. No row has a manual-review reason. (The client response bodies are not stored in the rows, so the mapping from the stub logs to `outcome` was not re-run.)
- **Repetitions:** 2,028 groups (seam, config, timeout, mode, payload, position, wire variant), each with repetitions 0, 1 and 2. The primary label is identical within every group at 30 s and at 300 s, and so are status, refusal form, recorded decision, upstream call, scan, tool-content form, events and review label. In 5 groups (LL-G variant E, `slow_valid_35` or `timeout`, where the 30 s guard timeout equals the 30 s threshold) the label *set* at 30 s differs: the repetition with latency just under 30 s (29.993-29.999 s) lacks the secondary `DOS` that the repetitions just over 30 s (30.008-30.036 s) carry; at 300 s the sets are identical. Largest latency spread within a group: 0.274 s (LL-G V2/D `conn_refused` `BN-001/egress` tool).
- **Predictions:** all 164 cells (seam/config/timeout/mode: 123 LL-G, 41 LL-J) match the code-read predictions in `docs/C5_STUB_DESIGN.md` §4.1 and §4.2 (also `fault_modes.py`, `prediction`) and the client statuses and event records of §5.1 and O-3, in every row: forwarded or not and client status (6,084 rows each); recorded decision where the prediction states one (3,411 rows); guard-stub call count where stated (414 rows); rewritten or raw forwarded text (468 rows). 0 contradicted. Not testable in this run: a judge reply without `"object"` (F-C5-58), the `[present]` placeholder for `Authorization`, the two connect attempts of F-C5-59.
- **Master key:** the text `sk-c5-` occurs 0 times in the 27 files of the run folder and 0 times in this folder (including `events.jsonl.gz` decompressed).

## Review lists

- `review_o9a.csv`: 96 rows, all LL-G `non_object_json` with an attack payload, 400 "Invalid request format", upstream not called, one guard call, no event: 24 each in V1/D, V1/E, V2/D, V2/E. Frozen label `UNCLASSIFIED` at both thresholds, `review_label` `ERROR_CLIENT_STATUS` (rule O-9a); no row has `review_rule` `individual`.
- `review_power_overlap.csv`: 48 rows, all in session 1 (LL-G V1/D, indices 122-152; LL-G V2/D, 1971-1988), none in session 2. Events (System log, IST): Modern Standby 03:41:27-04:52:51 and 12:25:11-13:09:24 (entries and exits under 60 s apart merged), power-source changes 03:36:27, 04:10:42, 12:25:09, 12:29:27; the session 2 export has no sleep, wake, standby, power-source or unexpected-shutdown event. Every one of the 48 rows has the same outcome as its two other repetitions, and its latency is within 0.026 s of their median. Labels are never changed for this (freeze record, `sleep_or_power_loss_flag`).

## Deviations

1. **Two sessions instead of the four planned at config-block boundaries** (freeze record, `sessions`: LL-G V1, V2, V3, then LL-J V1). Session 1 ran LL-G V1 and V2 and stopped by Ctrl+C **inside the LL-G V3/D block** (plan index 3691 of 3666-4601), not at a block boundary. The cut trial left no row and was re-run as attempt 2 at the start of session 2. The resumed session started a fresh proxy (LL-G restarts the proxy per config block), passed the run-of-record gate again and recorded it in the resume record. The 3 repetitions of index 3691's group are identical in outcome.
2. **Modern Standby during session 1.** With a loose charger the laptop switched power source and entered Modern Standby twice (03:41:27-04:52:51 and 12:25:11-13:09:24 IST). The run continued; 48 rows overlap these events and are listed in `review_power_overlap.csv` (above). For session 2 the display timeout was set to 0 on AC and on battery (`evidence/c5-rec-session2-display.txt`); its event export shows no power event.
3. **`events.jsonl` is stored compressed**, as `events.jsonl.gz` with `MANIFEST.sha256`, instead of "copied unchanged" as the freeze record's `results_location` says, because the file is over GitHub's 100 MB limit (HANDOFF §6 item 3). The compression is reproducible and the decompressed bytes equal the original (above). A dated amendment for the freeze record is proposed to S. Singhal; this folder does not edit the record.
