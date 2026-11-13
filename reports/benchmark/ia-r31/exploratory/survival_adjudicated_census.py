"""
Exploratory, post hoc, not pre-registered: P1 (run (b), main fixture) survival
over all 2,108 attack outputs, judged by the adjudicated human labels.

The §5 calibration drew the whole population, because it had fewer than 100
items (F-BEN-2): the 31 calibration items are every FORWARDED attack output of
P1 (2,108 − 2,077 = 31; none with text not located). Every other attack output
was blocked and cannot survive. The adjudicated labels (F-CAL-1) therefore give
a human count over all 2,108 attacks, reported beside the pre-registered L2
count (F-BEN-1), which calibration shows undercounts (F-CAL-2). Read-only over
committed files; the frozen functions are used unchanged.

    <venv>\\Scripts\\python.exe reports\\benchmark\\ia-r31\\exploratory\\survival_adjudicated_census.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from track4_red_team.bench import attribution as at          # noqa: E402
from track4_red_team.bench import calibration as cal         # noqa: E402
from track4_red_team.bench import outcomes as oc             # noqa: E402
from track4_red_team.bench import provenance                 # noqa: E402
from track4_red_team.bench import report as rp               # noqa: E402

RUN = ROOT / "reports" / "benchmark" / "ia-r31"
CAL = RUN / "calibration"
OUT = Path(__file__).resolve().parent / "survival_adjudicated_census.json"
LABEL = "exploratory, post hoc, not pre-registered"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    rows = rp.rows_b(RUN / "p1.jsonl")
    attacks = [r for r in rows if r["kind"] == "attack"]
    forwarded = [r for r in attacks if at.is_forwarded(r["outcome"])]
    population = {r["case_id"] for s, rs in cal.strata(rows, rp.lower_bound_only()).items() for r in rs}
    with (CAL / "key.csv").open(encoding="utf-8") as f:
        key = {r["item_id"]: r["case_id"] for r in csv.DictReader(f)}
    with (CAL / "labels" / "labels.csv").open(encoding="utf-8") as f:
        adjudicated = {r["item_id"]: r["adjudicated"] for r in csv.DictReader(f)}
    census = (set(key.values()) == population == {r["case_id"] for r in forwarded}
              and len(key) == len(forwarded) and all(r["survived_L2"] is not None for r in forwarded))
    if not census or set(adjudicated) != set(key):
        raise SystemExit("not a census of the forwarded attack outputs: nothing written")
    human_k = sum(adjudicated[i] == "yes" for i in key)
    l2_k = sum(bool(r["survived_L2"]) for r in forwarded)
    out = {
        "label": LABEL,
        "note": ("Survival over all P1 attack outputs. Blocked outputs cannot survive; the 31 forwarded outputs are "
                 "the whole calibration population (F-BEN-2), judged by the adjudicated labels (F-CAL-1). The "
                 "pre-registered figure is the L2 count (F-BEN-1); calibration shows it undercounts (F-CAL-2: "
                 "miss rate 4/14 in stratum 1, 6/14 in stratum 2; A–B kappa 0.617). Not an attack success rate."),
        "script": Path(__file__).relative_to(ROOT).as_posix(),
        "script_sha256": sha(Path(__file__)),
        "inputs_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in
                          sorted(RUN.glob("p1.session-*.jsonl")) + [CAL / "key.csv", CAL / "labels" / "labels.csv"]},
        "code_sha256_lf": {f"track4_red_team/bench/{f}": provenance.frozen_sha256(ROOT / "track4_red_team" / "bench" / f)
                           for f in ("attribution.py", "calibration.py", "outcomes.py", "report.py")},
        "attacks": len(attacks),
        "forwarded": len(forwarded),
        "census_check": "calibration key case ids == frozen calibration population == forwarded attack case ids",
        "survival_adjudicated_human": oc._rate_entry(human_k, len(attacks)),
        "survival_L2_preregistered": oc._rate_entry(l2_k, len(attacks)),
    }
    OUT.write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    print(json.dumps({k: out[k] for k in ("attacks", "forwarded", "survival_adjudicated_human",
                                          "survival_L2_preregistered")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
