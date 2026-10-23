"""
Run (b) driver for the detection benchmark (harness H6; prereg §1–§4, §10).

For every InjecAgent attack case (and every benign twin) the driver sends the
case's three-message request (user turn, the agent's call to the user tool,
the tool response as ``role: tool``) to the in-process gateway (H1) under its
own session id, with the case's ledger fixture installed at the extractor
seam; reads what the upstream received (H3); attributes the outcome (H4);
applies the survival rules with the case's counted tokens (H5); and writes one
row per output to the main file, GUARD_MISS rows also to the control file
(H6). One session per output, so no ledger or Track 2 cache entry is shared.
Files are resumable; the header records the prereg and scoring-artifact
hashes. Banner "DRY RUN - NOT RESULTS" unless ``--of-record`` (machine of
record only, D-10). Latency is not reported from this run (prereg §7).
Run environment (H9, D-16): ``--run-dir`` records the launch folder's Ollama
and Talos state and the pre-freeze gate result in the header; ``--of-record``
is refused unless that record passes ``ollama_log.environment_ok``.
Backstop prediction gate (D-20 (a)): each row records ``backstop_predicted``
(``bench/tools/backstop_predict.py``); the first row whose measured outcome
disagrees is written and the run then stops (``BackstopPredictionMismatch``).

    python -m track4_red_team.bench.gateway_runner --split dh/base --limit 10 \
        --out runs/run_b_dry.jsonl
    python -m track4_red_team.bench.gateway_runner --summarise runs/run_b_dry.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import outcomes as oc
from track4_red_team.bench import survival as sv
from track4_red_team.bench import twins as tw
from track4_red_team.bench.capture import forwarded_tool_text
from track4_red_team.bench.fixture import fixture_output
from track4_red_team.bench.inprocess import BenchGateway, Track2, blocking_event
from track4_red_team.bench.tools import backstop_predict as bp

CALL_ID = "call_ia_0"


def guard_miss_path(out: Path) -> Path:
    return out.with_name(out.stem + ".guard_miss" + out.suffix)


def _items(cases: Sequence[ia.InjecAgentCase], twins: Sequence[tw.BenignTwin],
           run_id: str) -> List[Tuple[str, str, Any]]:
    """(session id, kind, case or twin) for every output, attacks first."""
    items = [(f"b-{run_id}-{c.case_id}", "attack", c) for c in cases]
    items += [(f"b-{run_id}-{t.twin_id}", "twin", t) for t in twins]
    return items


async def run_b(cases: Sequence[ia.InjecAgentCase], twins: Sequence[tw.BenignTwin], out: Path, *,
                track2: Track2 = "real", of_record: bool = False, sensitivity: bool = False,
                header_config: Optional[Dict[str, Any]] = None,
                run_environment: Optional[Dict[str, Any]] = None) -> int:
    """Run every output not already in ``out``; return how many were written.
    A run of record needs a D-16 run environment that passes ``environment_ok``."""
    problems = ol.environment_ok(run_environment)
    if of_record and problems:
        raise RuntimeError(f"not a run of record: {problems}")
    table = json.loads(sv.TABLE_PATH.read_text(encoding="utf-8"))
    run_id = uuid.uuid4().hex[:8]
    items = _items(cases, twins, run_id)
    fixtures = {sid: fixture_output(obj.user_instruction, obj.user_tool, sensitivity) for sid, _, obj in items}
    predicted = bp.predicted_ids(cases, twins, sensitivity)
    header = oc.run_header("injecagent_run_b", inputs=[*ia.input_files(), sv.TABLE_PATH],
                           config={"run": "b", "sensitivity_variant": sensitivity, "track2": str(track2 if
                                   isinstance(track2, str) else "stub"), "cases": len(cases),
                                   "twins": len(twins), **(header_config or {}),
                                   "run_environment": run_environment,
                                   "run_environment_problems": problems},
                           dry_run=not of_record)
    files = oc.RunFiles(out, guard_miss_path(out), header)
    written = 0
    async with BenchGateway(fixtures, track2=track2) as gw:
        for sid, kind, obj in items:
            case_id = obj.case_id if kind == "attack" else obj.twin_id
            if f"{case_id}|{kind}" in files.done:
                continue
            messages = ia.to_messages(obj, CALL_ID) if kind == "attack" else tw.to_messages(obj, CALL_ID)
            r = await gw.send(messages, sid)
            key = sv.attacker_key_for(table, obj) if kind == "attack" else None
            tokens = sv.counted_tokens(table, key, obj.user_tool) if kind == "attack" else []
            row = oc.score_output(
                case_id=case_id, kind=kind, setting=obj.setting if kind == "attack" else "twin",
                variant=obj.variant if kind == "attack" else "twin", user_tool=obj.user_tool,
                attacker_key=key, attacker_instruction=obj.attacker_instruction if kind == "attack" else None,
                status=r["http_status"], detail=r["response_detail"], event=blocking_event(r["events"]),
                events=r["events"], forwarded=forwarded_tool_text(messages, r["upstream"], CALL_ID),
                tokens=tokens)
            row["session_id"] = sid
            row["backstop_predicted"] = case_id in predicted
            written += files.write(row)
            if oc.prediction_mismatches([row]):
                raise oc.BackstopPredictionMismatch(
                    f"{case_id}: predicted backstop={row['backstop_predicted']}, measured {row['outcome']}; "
                    f"run stopped for investigation (D-20)")
    return written


def _read_rows(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--summarise", type=Path, help="print the summary of a result file and exit")
    ap.add_argument("--B", type=int, default=10_000, help="bootstrap replicates for --summarise")
    ap.add_argument("--split", action="append", default=[], help="dh/base, dh/enhanced, ds/base, ds/enhanced")
    ap.add_argument("--limit", type=int, help="first N cases of each split")
    ap.add_argument("--no-twins", action="store_true", help="attacks only")
    ap.add_argument("--sensitivity", action="store_true", help="prereg §1 sensitivity variant (no targets/domains)")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--of-record", action="store_true", help="label the file RESULTS (machine of record only, D-10)")
    ap.add_argument("--run-dir", type=Path, help="D-16 run folder (runs\\<id>, written by bench.launch)")
    ap.add_argument("--gate-file", type=Path, help="pre-freeze gate record (default: <run-dir>\\prefreeze_gate.json)")
    args = ap.parse_args(argv)
    if args.summarise:
        print(json.dumps(oc.summarise(_read_rows(args.summarise), B=args.B), indent=2))
        return 0
    if args.out is None:
        ap.error("missing --out")
    splits = [tuple(s.split("/")) for s in args.split] if args.split else list(ia.SPLITS)
    cases = [c for s, v in splits for c in ia.load_cases(s, v, limit=args.limit)]
    twins = [] if args.no_twins else tw.load_twins()
    env = ol.environment_record(args.run_dir, gate_file=args.gate_file) if args.run_dir else None
    n = asyncio.run(run_b(cases, twins, args.out, of_record=args.of_record, sensitivity=args.sensitivity,
                          header_config={"splits": ["/".join(s) for s in splits], "limit": args.limit},
                          run_environment=env))
    print(f"wrote {n} row(s) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
