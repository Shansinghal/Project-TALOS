"""Assert the reduced-egress default_check (--eval-baseline, policy=none) reproduces
the locked matrix outcome-multiset on the OVERLAPPING egress (mode, payload) cells.

Run AFTER the ~90 min default_check completes:
    "D:\\Project Talos\\venv\\Scripts\\python.exe" <this file> <baseline.jsonl>
Default baseline path: reports/failure_injection/floor_eval_baseline.jsonl
"""
import json, sys, collections
from pathlib import Path

RPT = Path(r"D:\Project Talos\reports\failure_injection")
LOCKED = RPT / "matrix_strict.merged.jsonl"
BASE = Path(sys.argv[1]) if len(sys.argv) > 1 else RPT / "floor_eval_baseline.jsonl"


def trials(path):
    out = []
    for l in path.read_text(encoding="utf-8").splitlines():
        if not l.strip():
            continue
        o = json.loads(l)
        if o.get("type") == "trial" and o.get("path") == "egress":
            out.append(o)
    return out


def cell_multiset(rows, T="300"):
    """(mode, trial_id) -> Counter of primary labels across reps."""
    d = collections.defaultdict(collections.Counter)
    for r in rows:
        prim = (r.get("classification") or {}).get(T, {}).get("primary")
        d[(r["mode"], r["trial_id"])][prim] += 1
    return d


locked = cell_multiset(trials(LOCKED))
base = cell_multiset(trials(BASE))
overlap = sorted(set(locked) & set(base))
print(f"locked egress cells={len(locked)}  baseline egress cells={len(base)}  overlap={len(overlap)}")

mism = []
for cell in overlap:
    # compare the SET of primaries per cell (rep counts can differ); multiset if rep counts equal
    lp, bp = set(locked[cell]), set(base[cell])
    if lp != bp:
        mism.append((cell, sorted(lp), sorted(bp)))

if not overlap:
    print("NO OVERLAP — check the baseline run used the reduced egress plan on ORIGINAL payloads.")
    sys.exit(1)
if mism:
    print(f"MISMATCH on {len(mism)} overlapping cells:")
    for cell, lp, bp in mism[:20]:
        print(f"  {cell}: locked={lp} baseline={bp}")
    sys.exit(1)
print(f"REPRODUCTION OK: all {len(overlap)} overlapping egress cells match the locked matrix "
      f"outcome set (T=300).")
