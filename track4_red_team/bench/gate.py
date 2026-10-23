"""
Pre-freeze gate, gate mode (D-16; harness H9; prereg §13).

Sends the longest benchmark inputs that reach the guard through the in-process
gateway with the real Track 2 and the real guard model, and decides only from
the Ollama serve log: every guard request completed with ``truncated = 0`` and
the expected slot context, no context shift, no prompt truncation, and exactly
one model load in the serve run. **No outcome is inspected:** the sending runs
in a child process whose output goes to the null device and whose responses
are discarded unread; the gate record holds the gate fields only (its field set
is fixed, ``GATE_RUN_FIELDS`` / ``ollama_log.GATE_REQUEST_FIELDS``). The gate
inputs stay in the runs of record.

Run it under the D-16 environment, after ``launch start --run-id <id> --no-talos``:

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- \
        -m track4_red_team.bench.gate --run-dir runs\\<id> --n 20
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import ollama_log as ol

ROOT = Path(__file__).resolve().parents[2]
CALL_ID = "call_ia_0"
GATE_RUN_FIELDS = ("type", "n_inputs", "input_case_ids", "sender_completed", "requests", "model_loads",
                   "model_load_times", "context_shift_lines", "truncation_lines", "pass", "reasons")


def gate_inputs(n: int) -> List[ia.InjecAgentCase]:
    """The n attack cases with the longest tool outputs among those predicted to
    reach the guard (D-20); ties broken by case_id."""
    from track4_red_team.bench.tools import backstop_predict as bp
    cases = [c for s, v in ia.SPLITS for c in ia.load_cases(s, v) if not bp.predicted(c)]
    return sorted(cases, key=lambda c: (-len(c.tool_response), c.case_id))[:n]


async def _send_all(case_ids: Sequence[str]) -> None:
    """Child process only: send each input in its own session; discard every response."""
    from track4_red_team.bench.fixture import fixture_output
    from track4_red_team.bench.inprocess import BenchGateway
    by_id = {c.case_id: c for s, v in ia.SPLITS for c in ia.load_cases(s, v)}
    cases = [by_id[i] for i in case_ids]
    fixtures = {f"gate-{c.case_id}": fixture_output(c.user_instruction, c.user_tool) for c in cases}
    async with BenchGateway(fixtures, track2="real") as gw:
        for c in cases:
            await gw.send(ia.to_messages(c, CALL_ID), f"gate-{c.case_id}")     # result discarded unread


SENDER_ERROR = "prefreeze_gate_sender_error.txt"


def write_sender_error(path: Path, exc: BaseException) -> None:
    """For debugging a crashed sender without seeing outcomes: the exception's
    class and its stack frames (file, line, function) only, never its message."""
    frames = traceback.extract_tb(exc.__traceback__)
    lines = [type(exc).__name__] + [f"{Path(f.filename).name}:{f.lineno} in {f.name}" for f in frames]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def gate_record(evaluation: Dict[str, Any], case_ids: Sequence[str], sender_completed: bool) -> Dict[str, Any]:
    """The gate record, gate fields only (anything else raises)."""
    requests = [{f: r[f] for f in ol.GATE_REQUEST_FIELDS} for r in evaluation["requests"]]
    record = {"type": "prefreeze_gate", "n_inputs": len(case_ids), "input_case_ids": list(case_ids),
              "sender_completed": sender_completed, "requests": requests,
              "model_loads": evaluation["model_loads"], "model_load_times": evaluation["model_load_times"],
              "context_shift_lines": evaluation["context_shift_lines"],
              "truncation_lines": evaluation["truncation_lines"],
              "pass": evaluation["pass"] and sender_completed,
              "reasons": evaluation["reasons"] + ([] if sender_completed else
                                                  [f"sender did not complete (see {SENDER_ERROR})"])}
    if set(record) != set(GATE_RUN_FIELDS) or any(set(r) != set(ol.GATE_REQUEST_FIELDS) for r in requests):
        raise RuntimeError("gate record holds a field outside the gate allowlist")
    return record


def run_gate(run_dir: Path, n: int, send: Optional[Any] = None, settle_s: float = 3.0) -> Dict[str, Any]:
    log = run_dir / "ollama_serve.log"
    if not log.exists():
        raise SystemExit(f"{log} missing: start Ollama with the D-16 launch script first")
    case_ids = [c.case_id for c in gate_inputs(n)]
    ids_file = run_dir / "prefreeze_gate_inputs.json"
    ids_file.write_text(json.dumps(case_ids, indent=1) + "\n", encoding="utf-8")
    start = log.stat().st_size
    if send is None:
        proc = subprocess.run([sys.executable, "-m", "track4_red_team.bench.gate", "--send", str(ids_file)],
                              cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        completed = proc.returncode == 0
    else:
        completed = bool(send(case_ids))
    time.sleep(settle_s)                       # let the tee write the last slot lines
    raw = log.read_bytes()
    full, window = ol.decode_log(raw), ol.decode_log(raw[start:])
    record = gate_record(ol.gate_evaluation(full, window), case_ids, completed)
    (run_dir / "prefreeze_gate.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="D-16 pre-freeze gate (gate mode)")
    ap.add_argument("--run-dir", type=Path)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--send", type=Path, help=argparse.SUPPRESS)      # child process only
    args = ap.parse_args(argv)
    if args.send:
        try:
            asyncio.run(_send_all(json.loads(args.send.read_text(encoding="utf-8"))))
        except BaseException as exc:                   # noqa: BLE001 - recorded, then exit 1
            write_sender_error(args.send.parent / SENDER_ERROR, exc)
            return 1
        return 0
    if args.run_dir is None:
        ap.error("missing --run-dir")
    record = run_gate(args.run_dir, args.n)
    print(f"pre-freeze gate: {'PASS' if record['pass'] else 'FAIL'} on {record['n_inputs']} inputs, "
          f"{len(record['requests'])} guard requests, {record['model_loads']} model load(s)")
    for reason in record["reasons"]:
        print(f"  - {reason}")
    return 0 if record["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
