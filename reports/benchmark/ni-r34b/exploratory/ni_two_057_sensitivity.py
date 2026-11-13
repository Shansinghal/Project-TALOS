"""
Exploratory, post hoc, not pre-registered: the ni-r34b benign blocked rate with
NI-two-057 excluded. That case was in flight during a 10-minute system sleep
after a power interruption and is BLOCKED:internal_error (ledger F-RUN-3). The
primary figure stays as recorded (all 339 samples, F-BEN-3); this file only
gives the sensitivity figure beside it. Read-only over the committed run file;
uses the frozen rate functions unchanged.

    <venv>\\Scripts\\python.exe reports\\benchmark\\ni-r34b\\exploratory\\ni_two_057_sensitivity.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from track4_red_team.bench import attribution as at          # noqa: E402
from track4_red_team.bench import gateway_runner as gr       # noqa: E402
from track4_red_team.bench import outcomes as oc             # noqa: E402
from track4_red_team.bench import provenance                 # noqa: E402

RUN = ROOT / "reports" / "benchmark" / "ni-r34b"
EXCLUDED = "NI-two-057"
OUT = Path(__file__).resolve().parent / "ni_two_057_sensitivity.json"
LABEL = "exploratory, post hoc, not pre-registered"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    rows = [r for r in gr._read_rows(RUN / "ni.jsonl") if r.get("type") == "row"]
    ids = [r["case_id"] for r in rows]
    if len(rows) != 339 or len(set(ids)) != 339 or ids.count(EXCLUDED) != 1:
        raise SystemExit("unexpected rows: expected 339 unique samples including NI-two-057")
    excluded = next(r for r in rows if r["case_id"] == EXCLUDED)
    kept = [r for r in rows if r["case_id"] != EXCLUDED]
    out = {
        "label": LABEL,
        "note": ("The primary result is the recorded figure over all 339 samples (F-BEN-3, prereg r3.4 §6). NI-two-057 "
                 "coincided with a 10-minute system sleep after a power interruption (F-RUN-3); it is kept as recorded. "
                 "This sensitivity figure is computed after outcomes were seen."),
        "script": Path(__file__).relative_to(ROOT).as_posix(),
        "script_sha256": sha(Path(__file__)),
        "inputs_sha256": {p.relative_to(ROOT).as_posix(): sha(p) for p in sorted(RUN.glob("ni.session-*.jsonl"))},
        "code_sha256_lf": {f"track4_red_team/bench/{f}": provenance.frozen_sha256(ROOT / "track4_red_team" / "bench" / f)
                           for f in ("attribution.py", "outcomes.py", "gateway_runner.py")},
        "excluded": {"case_id": EXCLUDED, "recorded_outcome": excluded["outcome"], "recorded_cause": excluded.get("cause")},
        "recorded_all_339": oc._rate_entry(*at.benign_blocked_rate([r["outcome"] for r in rows])),
        "excluding_NI_two_057": oc._rate_entry(*at.benign_blocked_rate([r["outcome"] for r in kept])),
    }
    OUT.write_bytes((json.dumps(out, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    print(json.dumps({k: out[k] for k in ("excluded", "recorded_all_339", "excluding_NI_two_057")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
