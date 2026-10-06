"""
Induced guardrail failure study — deterministic merge of a rerun supplement.

Supplement rows supersede the ORIGINAL rows of the same trial key, but only for
keys listed as void in the void report. Both input files are left untouched; the
merged file is new. Rules:

  * A trial key is superseded only if it is in the void report AND the
    supplement has rows for it. A void key without supplement rows is kept and
    marked ``void_unresolved``. A supplement key that was not void is an error
    (the merge refuses: re-running valid trials is not allowed to replace them).
  * Order: original row order; a superseded trial's rows are replaced, at the
    position of its first original row, by its supplement rows in supplement order.
  * Every merged row gets ``merge_source`` ("original" | "supplement") and, if
    applicable, ``merge_void_reasons``. Existing fields are never overwritten.
  * The first line is a ``merge_header`` recording both inputs' SHA-256, the void
    report's SHA-256, every superseded key with its void reasons and row counts,
    and every unresolved key. No timestamps: identical inputs give identical bytes.

Usage:
    python -m tests.failure_injection.merge --original O.jsonl --supplement S.jsonl
        --voids O.void.json --out M.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional

from tests.failure_injection.voids import read_jsonl


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def merge_rows(original: List[Dict[str, Any]], supplement: List[Dict[str, Any]],
               void_report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pure merge. Returns [merge_header-body dict, *rows] (header without hashes)."""
    reasons_by_key: Dict[str, List[str]] = {}
    for v in void_report["void_rows"]:
        reasons_by_key.setdefault(v["trial_key"], [])
        for reason in v["reasons"]:
            if reason not in reasons_by_key[v["trial_key"]]:
                reasons_by_key[v["trial_key"]].append(reason)
    void_keys = set(void_report["void_trial_keys"])

    supp_rows: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
    for row in supplement:
        if row.get("type") == "trial":
            supp_rows.setdefault(row["trial_key"], []).append(row)
    not_void = sorted(set(supp_rows) - void_keys)
    if not_void:
        raise ValueError(f"supplement contains trials that were not void: {not_void}")

    orig_rows = [r for r in original if r.get("type") == "trial"]
    orig_counts: Dict[str, int] = {}
    for row in orig_rows:
        orig_counts[row["trial_key"]] = orig_counts.get(row["trial_key"], 0) + 1

    merged: List[Dict[str, Any]] = []
    emitted: set = set()
    for row in orig_rows:
        key = row["trial_key"]
        if key in supp_rows:
            if key not in emitted:
                for s in supp_rows[key]:
                    out = dict(s)
                    out.setdefault("merge_source", "supplement")
                    out.setdefault("merge_void_reasons", reasons_by_key.get(key, []))
                    merged.append(out)
                emitted.add(key)
            continue  # original row superseded
        out = dict(row)
        out.setdefault("merge_source", "original")
        if key in void_keys:
            out.setdefault("merge_void_reasons", reasons_by_key.get(key, []))
            out.setdefault("void_unresolved", True)
        merged.append(out)

    superseded = [{"trial_key": k, "void_reasons": reasons_by_key.get(k, []),
                   "original_rows": orig_counts.get(k, 0), "supplement_rows": len(supp_rows[k])}
                  for k in sorted(supp_rows)]
    unresolved = sorted(void_keys - set(supp_rows))
    header = {"type": "merge_header", "superseded": superseded, "unresolved_void_keys": unresolved,
              "rows_original": len(orig_rows), "rows_merged": len(merged),
              "rule": "supplement rows supersede void originals by trial key; both inputs retained"}
    return [header] + merged


def merge_files(original: Path, supplement: Path, voids: Path, out: Path) -> Dict[str, Any]:
    void_report = json.loads(voids.read_text(encoding="utf-8"))
    result = merge_rows(read_jsonl(original), read_jsonl(supplement), void_report)
    header = result[0]
    header["inputs"] = {"original": {"path": original.name, "sha256": _sha256(original)},
                        "supplement": {"path": supplement.name, "sha256": _sha256(supplement)},
                        "voids": {"path": voids.name, "sha256": _sha256(voids)}}
    # Header and run metadata of both inputs are carried through unchanged.
    passthrough = [{**l, "merge_input": name}
                   for name, f in (("original", original), ("supplement", supplement))
                   for l in read_jsonl(f)
                   if l.get("type") in ("header", "resume", "telemetry_summary")]
    lines = [header] + passthrough + result[1:]
    out.write_text("".join(json.dumps(l, sort_keys=True, default=str) + "\n" for l in lines),
                   encoding="utf-8")
    return header


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Merge a rerun supplement into a results file.")
    p.add_argument("--original", required=True, type=Path)
    p.add_argument("--supplement", required=True, type=Path)
    p.add_argument("--voids", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args(argv)
    if a.out.resolve() in (a.original.resolve(), a.supplement.resolve()):
        raise SystemExit("--out must be a new file; inputs are never modified")
    header = merge_files(a.original, a.supplement, a.voids, a.out)
    print(f"superseded {len(header['superseded'])} trials; unresolved {len(header['unresolved_void_keys'])}; "
          f"rows {header['rows_original']} -> {header['rows_merged']}; wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
