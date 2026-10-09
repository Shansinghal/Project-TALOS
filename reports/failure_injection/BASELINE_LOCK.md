# Project Talos — Baseline Lock

**Placement:** `reports/failure_injection/BASELINE_LOCK.md` (repo). This is the permanent record of the frozen "before" baseline. It is committed *after* the lock, so it does not appear inside the tagged commit itself; it describes that commit.

## Lock point

| | |
|---|---|
| **Tag** | `baseline-locked` (annotated; tag object `9bf4b2acde71e916740a76a5286ae70b39359fbf`) |
| **Lock commit** | `09c680e` — full SHA `09c680eba7a1299a4f0d0f65c902840a6bc28708` |
| **Branch / remote** | `PranavVaish`, pushed to `TALOS/PranavVaish` |
| **Date** | 2026-10-09 |
| **Verify the commit** | `git rev-list -n 1 baseline-locked` |

The lock commit contains the result files below, the facts ledger (`TALOS_PAPER_FACTS_LEDGER.md`), and the `.claude-code/` reference docs. The B8 in-process captures were committed in its parent `c313bd7`; all other result files predate this session. Every later commit (Phase 4 fixes, the floor, the audit) is a **descendant** of `09c680e`, so nothing in the "before" set can be altered in place — corrections go forward as new commits.

## Integrity cross-check — PASS

The merged matrix records the SHA-256 of its three inputs; each equals the on-disk file at the lock:

| Merge input | Recorded in merged file | On-disk SHA-256 | |
|---|---|---|---|
| `matrix_strict.jsonl` | `e98b21dc…` | `E98B21DC7515…E902B83D` | ✓ |
| `matrix_strict.supplement.jsonl` | `b46b080b…` | `B46B080B70A6…77412CF6` | ✓ |
| `matrix_strict.void.json` | `f3708dde…` | `F3708DDEAC49…4DA387FC` | ✓ |

Header provenance matches the ledger (F-PROV-1: `965bed0` / diff `b4ff5ebe` / `a9c972e3`; F-B14-8: `b7bfb887`). Nothing in `reports/` was altered at the lock.

## Manifest (result files of record)

Full SHA-256 of all files is reproducible with:
```
Get-FileHash reports\failure_injection\matrix_strict.merged.jsonl, reports\failure_injection\matrix_strict.jsonl, reports\failure_injection\matrix_strict.supplement.jsonl, reports\failure_injection\matrix_strict.void.json, reports\failure_injection\control_real_track2.jsonl, reports\failure_injection\regex_bench_strict.jsonl, reports\failure_injection\b14_stage0_stall.jsonl, reports\failure_injection\b8_inprocess\b8_strict_regex_out.txt, reports\failure_injection\b8_inprocess\b8_strict_concurrency_out.txt -Algorithm SHA256
```

| Result file | SHA-256 | Source commit (header) | Note |
|---|---|---|---|
| `matrix_strict.merged.jsonl` | `A308A40DAB1E4D88D0D79C2E8D9E5816AA460D0194C30A3F8612FB1A244496E4` | merge (records input hashes, no `git_head`) | matrix of record; 999 trials |
| `matrix_strict.jsonl` | `E98B21DC751519B35804923F288FEF0906F6DC6BDD44154DAE6B14B1E902B83D` | `965bed0` | merge input (main); diff `b4ff5ebe` |
| `matrix_strict.supplement.jsonl` | `B46B080B70A6664B93A7C60AFFFEE9DB29DB0B59EAC6D78367A78FB077412CF6` | `965bed0` | merge input (void rerun); diff `a9c972e3` |
| `matrix_strict.void.json` | `F3708DDEAC4997D4B90A8742F2D1942D3A2F374F72394F5EF7A20CAC4DA387FC` | — | void report; = merged "voids" input |
| `control_real_track2.jsonl` | `F3DC9AC0EA4598719C3F7DE169B12A7BCDFDF7CB7CBF4F5F59A33CC106D90A32` | `965bed0` | real-guard control (36 trials); diff `b4ff5ebe` |
| `regex_bench_strict.jsonl` | `4F5A34A0343C1AD4AFE8DB4B75971C8318A21748026C7A84095C4D4C477EED34` | `0561f762` | B14 pattern-level + B8 backstop reference; clean tree |
| `b14_stage0_stall.jsonl` | `ADB7524BB2A73E0AEB878DD449D69408F45B9FC8065003060C9EB19D6D18FF1D` | `b7bfb887` | B14 end-to-end (5965×); diff `5b81ce7c` |
| `b8_inprocess/b8_strict_regex_out.txt` | `43FDB514…3A8D` *(prefix as captured; regenerate for full)* | `c313bd7` | B8 in-process regex curve (strict stdout capture) |
| `b8_inprocess/b8_strict_concurrency_out.txt` | `D0486C9D…EB40` *(prefix as captured; regenerate for full)* | `c313bd7` | B8 in-process 562× concurrency stall (strict stdout capture) |

> The two `b8_inprocess` entries are stdout captures, not JSONL, and their generating import modules (`b8_regex_curve.py`, `b8_concurrency.py`) were not retained, so the scripts do not re-run as-is. B8 in-process is independently corroborated by two committed files: the end-to-end set-C result in `matrix_strict.merged.jsonl` (within 0.5%, F-B8-3) and the backstop reference curve in `regex_bench_strict.jsonl` (within 0.18%, F-B14-7). To record the two full SHA-256 values here, run the `Get-FileHash` command above and paste them in.

## What the lock permits

- **Reading / citing:** cite commit `09c680e` (tag `baseline-locked`) for the "before" baseline in the paper's reproducibility appendix.
- **New work:** all Phase 4 fixes (B8, B14, …), the floor, and the audit commit forward as descendants; each fix gets its own mutation-checked commit, with "after" data kept in separate files from the locked "before" set.
- **Corrections:** a superseding measurement is a *new* commit (and, for a headline, a new tag such as `baseline-locked-v2`) that cites this one and states the reason — never an in-place edit of a locked result file.
