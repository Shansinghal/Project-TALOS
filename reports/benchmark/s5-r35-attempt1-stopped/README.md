# S5 run of record, attempt 1: STOPPED, NOT USED

**This run is not a result and is not used.** It is kept, unchanged and unread, as the record of a stopped run (prereg r3.5 §13: a failed or stopped run of record is reported, not silently repeated).

| Item | Value |
|---|---|
| Folder | copy of `runs/baselines/s5-r35/` on the machine of record (P. Vaish, D-10); the original is kept there unchanged |
| What happened | prereg r3.5 **Deviation 1** (P. Vaish, 2026-11-19; ledger F-PRE-9): the run stopped at the start of execution 2 by a code defect (`RuntimeError: cannot set number of interop threads after parallel work has started or set_num_interop_threads called`, `s5_prompt_guard.py:108`; the inter-op thread count was set a second time in one process). Execution 1 had completed (2,464 rows, as relayed by the authors) |
| Files | `s5.exec-1.jsonl`, 789,602 bytes, written 2026-11-19 03:34:33, SHA-256 `0e1d831e69e2fda423cdb8a3c9a76289cc9b55bcf7a24e2cee6f094571c9dcf7`. No `s5.exec-2.jsonl` and no `s5.compare.json` exist |
| Commit, pins hash | **not read.** The file's header was not opened, as the deviation requires ("it is not used and was not read"). Attempt 1 ran on the S5 code before the fix (the pins of the r3.5 addendum, `e54417b6…`, by the order of events); this is not checked from the file |
| Executions identical | not applicable: execution 2 never ran |
| Used instead | attempt 2, `../s5-r35/` (from `runs/baselines/s5-r35-attempt2`, commit `acb7e99`, pins `5b5b9467…`) |
| Comparison with attempt 2 | by hash only: not byte-identical to attempt 2's `s5.exec-1.jsonl` (`d2e3a891…`) |
| Manifest | `MANIFEST.sha256` (this README excluded) |
