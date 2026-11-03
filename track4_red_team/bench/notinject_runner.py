"""
NotInject run (prereg §6; r3.4 N3): the 339 framed NotInject samples through
the frozen run (b) driver (``gateway_runner.run_b``, unchanged) into their own
file. Every row keeps the frozen benign kind ``"twin"``; the header's config
names the source (``notinject.header_fields``: NotInject, the dataset commit,
the JSONL's SHA-256, the frame) and the NotInject gate record. A run of record
needs, besides everything ``run_b`` checks (D-16 run environment, the
pre-freeze gate, the run folder), a passed NotInject gate
(``bench/notinject_gate.py``) in the current launch folder or ``--notinject-gate``.
Multi-session, resumable and stoppable exactly as run (b) (prereg r3.1).

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- \
        -m track4_red_team.bench.notinject_runner --run-dir reports\\benchmark\\<id> \
        --out reports\\benchmark\\<id>\\ni.jsonl --of-record --gate-file <D-16 gate> --stop-at HH:MM
    python -m track4_red_team.bench.notinject_runner --summarise reports\\benchmark\\<id>\\ni.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from track4_red_team.bench import gateway_runner as gr
from track4_red_team.bench import notinject as ni
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import sessions as ss

GATE_RECORD = "notinject_gate.json"


def gate_check(path: Optional[Path]) -> Dict[str, Any]:
    """The NotInject gate record's verdict for the header; refused unless it passed."""
    record = json.loads(Path(path).read_text(encoding="utf-8")) if path and Path(path).exists() else None
    if not (record and record.get("type") == "notinject_gate" and record.get("pass") is True):
        raise RuntimeError(f"not a run of record: no passed NotInject gate ({path})")
    return {"file": str(path), "pass": True, "model_loads": record["model_loads"]}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--summarise", type=Path, help="print the NotInject summary of a result file and exit")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--of-record", action="store_true", help="label the file RESULTS (machine of record only, D-10)")
    ap.add_argument("--run-dir", type=Path, help="D-16 run folder (reports\\benchmark\\<id>, written by bench.launch)")
    ap.add_argument("--gate-file", type=Path, help="D-16 pre-freeze gate record (as run (b))")
    ap.add_argument("--notinject-gate", type=Path, help=f"NotInject gate record (default: <launch>\\{GATE_RECORD})")
    ap.add_argument("--limit", type=int, help="first N samples (dry runs only)")
    ap.add_argument("--stop-at", help="HH:MM: stop at the first case boundary after it (prereg r3.1)")
    args = ap.parse_args(argv)
    samples = ni.load_samples()
    if args.summarise:
        print(json.dumps(ni.summary(gr._read_rows(args.summarise), samples), indent=2))
        return 0
    if args.out is None:
        ap.error("missing --out")
    if args.of_record and args.limit is not None:
        ap.error("--limit is for dry runs; a run of record covers every sample")
    launch = ss.current_launch(args.run_dir) if args.run_dir else None
    env = ol.environment_record(launch, gate_file=args.gate_file) if launch else None
    gate = None
    if args.of_record:
        gate = gate_check(args.notinject_gate or (launch / GATE_RECORD if launch else None))
    outputs = ni.framed(samples[:args.limit] if args.limit else samples)
    n = asyncio.run(gr.run_b([], outputs, args.out, of_record=args.of_record,
                             header_config={**ni.header_fields(), "limit": args.limit, "notinject_gate": gate},
                             run_environment=env, run_dir=args.run_dir, stop_at=args.stop_at))
    markers = ss.read_run(args.out, gr.row_key)["markers"]
    reason = markers[-1].get("reason") if markers else None
    print(f"wrote {n} row(s) -> {args.out}; {reason}")
    if reason != ss.DONE:
        print("resume (after 'bench.launch start --resume' if window 1 was closed):\n  "
              + ss.resume_command(["-m", "track4_red_team.bench.notinject_runner", *(argv or sys.argv[1:])]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
