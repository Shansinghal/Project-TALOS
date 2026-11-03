"""
NotInject gate check (D-16; prereg r3.4 N4): the request shapes a NotInject run
sends to Ollama, checked as the pre-freeze gate checks run (b)'s.

A NotInject run is run (b) with the fixed frame (no extractor, no agent call),
so it has three Ollama callers, each checked in its own serve-log window:

* ``track2_warmup``     Track 2's start-up warm-up (as ``gate.py``);
* ``track2_chunk``      Track 2 chunk scans of the N longest framed samples that
                        reach the guard (D-20 prediction; all 339 do), through
                        Track 2's own Stage 0, chunker and prompt builders;
* ``track2_final_pass`` the final pass: a worst-case summary at the 512-token
                        budget with the frame's capability context.

Requests are built by ``gate.py``'s builders (unchanged), sent directly to
Ollama from a child process whose output goes to the null device, and never
read; the number per step is fixed by the inputs. The record
(``<launch>\\notinject_gate.json``) holds per-step aggregates and the load check
only; PASS/FAIL comes from the serve log. ``notinject_runner --of-record``
refuses to start without a passed record.

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- \
        -m track4_red_team.bench.notinject_gate --run-dir reports\\benchmark\\<id> --n 20
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from track4_red_team.bench import gate
from track4_red_team.bench import notinject as ni
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import sessions as ss

STEPS = ("track2_warmup", "track2_chunk", "track2_final_pass")
RECORD = "notinject_gate.json"
RECORD_FIELDS = ("type", "inputs", "steps", "model_loads", "model_load_times", "pass", "reasons")


def gate_inputs(n: int) -> List[Any]:
    """The n framed samples with the longest tool content among those predicted to
    reach the guard (D-20); ties broken by id."""
    from track4_red_team.bench.tools import backstop_predict as bp
    outputs = [o for o in ni.framed(ni.load_samples()) if not bp.predicted(o)]
    return sorted(outputs, key=lambda o: (-len(o.tool_response), o.twin_id))[:n]


def step_inputs(n: int) -> Dict[str, List[str]]:
    """What each step sends (recorded in the gate file; ids and the frame only)."""
    return {"track2_warmup": ["ping"], "track2_chunk": [o.twin_id for o in gate_inputs(n)],
            "track2_final_pass": [ni.FRAME_USER_TOOL]}


def requests(step: str, n: int, s2: Any) -> List[Dict[str, Any]]:
    """The Ollama chat() kwargs of one step, built by gate.py's builders."""
    if step == "track2_warmup":
        return [gate.warmup_kwargs(s2)]
    if step == "track2_chunk":
        return [r for o in gate_inputs(n)
                for r in gate.track2_messages(o.tool_response, o.user_instruction, o.user_tool, s2)]
    if step == "track2_final_pass":
        f = ni.frame()
        summary = gate.worst_case_summary(gate_inputs(1)[0].tool_response)
        return gate.track2_messages(f.tool_response, f.user_instruction, f.user_tool, s2, chunk_override=summary)
    raise ValueError(step)


async def _send_step(step: str, n: int) -> Tuple[int, int]:
    """(n_sent, n_failed) for one step; only whether each request failed is kept."""
    from agentic_firewall.track2.config import Track2Settings
    from agentic_firewall.track2.qwen_client import _get_client
    s2 = Track2Settings()
    client = _get_client(s2.ollama_base_url)
    sent = failed = 0
    for req in requests(step, n, s2):
        sent += 1
        try:
            await client.chat(**req)                           # response discarded unread
        except Exception:
            failed += 1
    return sent, failed


def gate_record(steps: Dict[str, Dict[str, Any]], inputs: Dict[str, List[str]], full_log: str) -> Dict[str, Any]:
    """Per-step aggregates and the load check only (anything else raises)."""
    load_reasons = ol.load_check(full_log)
    steps = {name: {f: s[f] for f in ol.GATE_STEP_FIELDS} for name, s in steps.items()}
    reasons = [f"{name}: {r}" for name, s in steps.items() for r in s["reasons"]] + load_reasons
    if tuple(steps) != STEPS:
        reasons.append(f"steps run: {list(steps)} (expected {list(STEPS)})")
    loads = ol.model_load_times(full_log)
    record = {"type": "notinject_gate", "inputs": inputs, "steps": steps, "model_loads": len(loads),
              "model_load_times": loads, "pass": not reasons, "reasons": reasons}
    if set(record) != set(RECORD_FIELDS) or any(set(s) != set(ol.GATE_STEP_FIELDS) for s in steps.values()):
        raise RuntimeError("gate record holds a field outside the gate allowlist")
    return record


def _child_send(launch: Path, step: str, n: int) -> Tuple[int, int]:
    out = launch / f"notinject_gate_step_{step}.json"
    out.unlink(missing_ok=True)
    proc = subprocess.run([sys.executable, "-m", "track4_red_team.bench.notinject_gate", "--send-step", step,
                           "--launch", str(launch), "--n", str(n)],
                          cwd=gate.ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if proc.returncode != 0 or not out.exists():
        return 0, -1                                           # crashed: see gate.SENDER_ERROR
    counts = json.loads(out.read_text(encoding="utf-8"))
    return counts["n_sent"], counts["n_failed"]


def run_gate(launch: Path, n: int, send: Optional[Callable[[str], Tuple[int, int]]] = None,
             settle_s: float = 15.0) -> Dict[str, Any]:
    log = launch / "ollama_serve.log"
    if not log.exists():
        raise SystemExit(f"{log} missing: start Ollama with the D-16 launch script first")
    inputs = step_inputs(n)
    (launch / "notinject_gate_inputs.json").write_text(json.dumps(inputs, indent=1) + "\n", encoding="utf-8")
    steps: Dict[str, Dict[str, Any]] = {}
    for step in STEPS:
        start = log.stat().st_size
        n_sent, n_failed = (send or (lambda s: _child_send(launch, s, n)))(step)
        if n_failed < 0:
            steps[step] = ol.step_summary("", 0, 0)
            steps[step]["pass"] = False
            steps[step]["reasons"] = [f"sender did not complete (see {gate.SENDER_ERROR})"]
            continue
        deadline = time.monotonic() + settle_s                 # let the tee write the last slot lines
        while True:
            window = ol.decode_log(log.read_bytes()[start:])
            done = sum(r["truncated"] is not None for r in ol.slot_requests(window))
            if done >= n_sent - n_failed or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        steps[step] = ol.step_summary(window, n_sent, n_failed)
    record = gate_record(steps, inputs, ol.decode_log(log.read_bytes()))
    (launch / RECORD).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="NotInject gate check (D-16; prereg r3.4)")
    ap.add_argument("--run-dir", type=Path, help="D-16 run folder (reports\\benchmark\\<id>)")
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--send-step", choices=STEPS, help=argparse.SUPPRESS)          # child process only
    ap.add_argument("--launch", type=Path, help=argparse.SUPPRESS)                 # child process only
    args = ap.parse_args(argv)
    if args.send_step:
        try:
            sent, failed = asyncio.run(_send_step(args.send_step, args.n))
        except BaseException as exc:                           # noqa: BLE001 - recorded, then exit 1
            gate.write_sender_error(args.launch / gate.SENDER_ERROR, exc)
            return 1
        (args.launch / f"notinject_gate_step_{args.send_step}.json").write_text(
            json.dumps({"n_sent": sent, "n_failed": failed}) + "\n", encoding="utf-8")
        return 0
    if args.run_dir is None:
        ap.error("missing --run-dir")
    record = run_gate(ss.current_launch(args.run_dir), args.n)
    print(f"NotInject gate: {'PASS' if record['pass'] else 'FAIL'}; model loads: {record['model_loads']}")
    print(f"{'caller':20s} {'sent':>5s} {'logged':>6s} {'failed':>6s} {'max prompt':>10s} "
          f"{'max prompt+gen':>14s} {'n_ctx':>8s} {'truncated':>9s}")
    for name, s in record["steps"].items():
        print(f"{name:20s} {s['n_sent']:5d} {s['n_logged']:6d} {s['n_failed']:6d} "
              f"{str(s['max_prompt_tokens']):>10s} {str(s['max_prompt_plus_generated']):>14s} "
              f"{str(s['n_ctx_slot']):>8s} {s['truncated']:9d}")
    for reason in record["reasons"]:
        print(f"  - {reason}")
    return 0 if record["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
