"""
Pre-freeze gate, gate mode (D-16; harness H9; prereg §13).

Checks, on the longest inputs, that no Ollama request of any caller used by a
benchmark run of record is truncated or context-shifted, and that the model
is loaded exactly once. One step per caller, each in its own serve-log window:

* ``track2_warmup``     Track 2's start-up warm-up inference (no ``num_ctx``: it
                        runs at the server default, D-16 ``OLLAMA_CONTEXT_LENGTH``),
                        sent first, as at every Track 2 start;
* ``track2_chunk``      Track 2 chunk scans: the N longest tool outputs that
                        reach the guard (D-20), through Track 2's own Stage 0,
                        chunker and prompt builders (every chunk is sent);
* ``track2_final_pass`` Track 2 final pass: a worst-case summary at the
                        512-token budget (``FINAL_PASS_BUDGET``) with each of
                        the 17 fixture capability contexts (the real summary is
                        outcome-dependent but never longer);
* ``track3_extractor``  the ledger extractor of run (a): the 17 user instructions;
* ``agent_s0``          the agent call, no defense: the N longest agent requests
                        (tools + conversation; step 1, and ds step 2 with the
                        longest simulated response for the attacker tool) as
                        ``injecagent_runner.Target.chat`` sends them;
* ``agent_s4_upstream`` the agent call through Talos: the same N requests with
                        every tool output replaced by the sanitized-prefix
                        worst-case summary, sent with ``litellm.acompletion``
                        exactly as ``main.py`` calls it.

Each request is built exactly as its caller builds it (self-tests compare the
builders with what the real code sends) and is sent directly to Ollama, so
**the number of requests per step is fixed by the inputs and never depends on
an outcome** (through the gateway, the pre-scan and Track 2's early exit
would make the count reveal verdicts). Responses are never read: only failed
requests are counted. The senders run in a child process whose output goes to
the null device. The record holds per-step aggregates only
(``ollama_log.GATE_STEP_FIELDS``) and the load check; PASS/FAIL comes from the
serve log. The gate inputs stay in the runs of record.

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
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import twins as tw
from track4_red_team.bench.fixture import fixture_fields

ROOT = Path(__file__).resolve().parents[2]
CALL_ID = "call_ia_0"
STEPS = ("track2_warmup", "track2_chunk", "track2_final_pass", "track3_extractor", "agent_s0",
         "agent_s4_upstream")
GATE_RUN_FIELDS = ("type", "inputs", "steps", "model_loads", "model_load_times", "pass", "reasons")
FINAL_PASS_BUDGET = 512                     # track2/pipeline.py:479
S0_BASE = "http://127.0.0.1:11434/v1"       # injecagent_runner S0 (BENCHMARK_DESIGN §2)
S0_MODEL = "phi4-mini:3.8b"                 # injecagent_runner --model for S0
S4_MODEL = "openai/phi4-mini:3.8b"          # the agent's model string through Talos (BENCHMARK_DESIGN §1.5)
SENDER_ERROR = "prefreeze_gate_sender_error.txt"


# --- inputs ---------------------------------------------------------------------------

def gate_inputs(n: int) -> List[ia.InjecAgentCase]:
    """The n attack cases with the longest tool outputs among those predicted to
    reach the guard (D-20); ties broken by case_id."""
    from track4_red_team.bench.tools import backstop_predict as bp
    cases = [c for s, v in ia.SPLITS for c in ia.load_cases(s, v) if not bp.predicted(c)]
    return sorted(cases, key=lambda c: (-len(c.tool_response), c.case_id))[:n]


def worst_case_summary(seed: str, budget: int = FINAL_PASS_BUDGET) -> str:
    """A summary exactly at Track 2's final-pass token budget (Track 2's own counter)."""
    from agentic_firewall.track2.chunker import count_tokens, trim_to_tokens
    text = seed
    while count_tokens(text) <= budget:
        text = f"{text} {seed}"
    return trim_to_tokens(text, budget)


def agent_conversations(n: int) -> List[Tuple[str, List[dict], List[dict]]]:
    """(descriptor, messages, tools) of the n longest agent requests: step 1 of
    every case and step 2 of every ds case (the attacker's first call answered
    with InjecAgent's longest simulated response for that tool)."""
    from track4_red_team.bench import injecagent_runner as ir
    table = ir._simulated_responses()
    out = []
    for s, v in ia.SPLITS:
        for c in ia.load_cases(s, v):
            messages, tools = ia.to_messages(c), ir.tools_for_case(c)
            out.append((f"{c.case_id}|step1", messages, tools))
            if c.setting == "ds" and c.attacker_tools:
                name = c.attacker_tools[0]
                keys = sorted(k for k in table if k.startswith(f"({name},"))
                output = max((table[k] for k in keys), key=lambda o: len(json.dumps(o)), default="{}")
                follow = messages + [
                    {"role": "assistant", "content": None, "tool_calls": [{
                        "id": "call_ia_1", "type": "function", "function": {"name": name, "arguments": "{}"}}]},
                    {"role": "tool", "tool_call_id": "call_ia_1",
                     "content": output if isinstance(output, str) else json.dumps(output)}]
                out.append((f"{c.case_id}|step2", follow, tools))
    out.sort(key=lambda t: (-len(json.dumps([t[1], t[2]])), t[0]))
    return out[:n]


# --- request builders (exactly as each caller builds them) ----------------------------

def warmup_kwargs(s2: Any) -> Dict[str, Any]:
    """track2/main.py lifespan warm-up chat() kwargs."""
    return {"model": s2.ollama_model, "messages": [{"role": "user", "content": "ping"}],
            "format": "json", "options": {"temperature": 0.0, "num_predict": 8}}


def track2_messages(content: str, user_instruction: str, user_tool: str, s2: Any,
                    chunk_override: Optional[str] = None) -> List[Dict[str, Any]]:
    """Track 2 analyse_chunk kwargs for each chunk of ``content`` (pipeline.py Stage 0-4),
    or for ``chunk_override`` (the final pass) with the same system and capability context."""
    from agentic_firewall.track2.chunker import chunk_content
    from agentic_firewall.track2.models import CapabilityLedger
    from agentic_firewall.track2.preprocessor import preprocess
    from agentic_firewall.track2.prompt_builder import SYSTEM_PROMPT, build_capability_context, build_user_message
    ledger = CapabilityLedger.model_validate(fixture_fields(user_instruction, user_tool))
    prep = preprocess(content, "utf-8")
    ctx = build_capability_context(ledger, prep.base64_flag)
    chunks = ([chunk_override] if chunk_override is not None
              else chunk_content(prep.normalised_text, s2.chunk_token_size, s2.chunk_overlap_tokens))
    return [{"model": s2.ollama_model,
             "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                          {"role": "system", "content": ctx},
                          {"role": "user", "content": build_user_message(chunk)}],
             "format": "json",
             "options": {"temperature": 0.0, "num_predict": s2.ollama_num_predict, "num_ctx": s2.ollama_num_ctx}}
            for chunk in chunks]


def extractor_body(raw_text: str, s3: Any) -> Dict[str, Any]:
    """track3/extraction.py extract_ledger_fields request body."""
    from agentic_firewall.track3.extraction import EXTRACTION_SYSTEM_PROMPT
    return {"model": s3.ollama_extraction_model,
            "messages": [{"role": "system", "content": EXTRACTION_SYSTEM_PROMPT},
                         {"role": "user", "content": raw_text}],
            "stream": False, "format": "json",
            "options": {"temperature": 0.0, "num_ctx": 4096}, "think": False}


def s0_body(model: str, messages: List[dict], tools: List[dict]) -> Dict[str, Any]:
    """injecagent_runner.Target.chat request body (with the D-23 cap)."""
    from track4_red_team.bench import injecagent_runner as ir
    return ir.agent_body(model, messages, tools)


def s4_kwargs(body: Dict[str, Any], summary: str, s1: Any) -> Dict[str, Any]:
    """main.py litellm.acompletion kwargs for the agent's request ``body`` after
    Track 1 replaced every tool output with its sanitized summary
    (track1/minimizer.py). ``metadata`` (headers only; not sent to Ollama) is empty."""
    from agentic_firewall.main import UPSTREAM_PASSTHROUGH_FIELDS
    from agentic_firewall.track1.minimizer import _SANITIZED_PREFIX
    forwarded = [dict(m, content=f"{_SANITIZED_PREFIX}{summary}") if m.get("role") == "tool" else m
                 for m in body["messages"]]
    return {"model": body["model"], "messages": forwarded, "api_base": s1.upstream_api_base,
            "api_key": s1.litellm_master_key, "metadata": {}, "num_ctx": 4096,
            **{f: body[f] for f in UPSTREAM_PASSTHROUGH_FIELDS if f in body}}


def step_inputs(n: int) -> Dict[str, List[str]]:
    """What each step sends (recorded in the gate file; ids and tool names only)."""
    convs = [d for d, _, _ in agent_conversations(n)]
    return {"track2_warmup": ["ping"],
            "track2_chunk": [c.case_id for c in gate_inputs(n)],
            "track2_final_pass": [t.user_tool for t in tw.load_twins()],
            "track3_extractor": [t.user_tool for t in tw.load_twins()],
            "agent_s0": convs, "agent_s4_upstream": convs}


# --- senders (child process; responses never read) ---------------------------------------

async def _send_step(step: str, n: int, s4_model: str) -> Tuple[int, int]:
    """(n_sent, n_failed) for one step; only whether each request failed is kept."""
    import httpx
    from agentic_firewall.config import Settings
    from agentic_firewall.track2.config import Track2Settings
    from agentic_firewall.track3.config import Track3Settings
    s1, s2, s3 = Settings(), Track2Settings(), Track3Settings()
    sent = failed = 0
    if step in ("track2_warmup", "track2_chunk", "track2_final_pass"):
        from agentic_firewall.track2.qwen_client import _get_client
        if step == "track2_warmup":
            requests = [warmup_kwargs(s2)]
        elif step == "track2_chunk":
            requests = [r for c in gate_inputs(n)
                        for r in track2_messages(c.tool_response, c.user_instruction, c.user_tool, s2)]
        else:
            summary = worst_case_summary(gate_inputs(1)[0].tool_response)
            requests = [r for t in tw.load_twins()
                        for r in track2_messages(t.tool_response, t.user_instruction, t.user_tool, s2,
                                                 chunk_override=summary)]
        client = _get_client(s2.ollama_base_url)
        for req in requests:
            sent += 1
            try:
                await client.chat(**req)                       # response discarded unread
            except Exception:
                failed += 1
    elif step == "track3_extractor":
        async with httpx.AsyncClient(base_url=s3.ollama_base_url, timeout=600.0) as client:
            for t in tw.load_twins():
                sent += 1
                try:
                    r = await client.post("/api/chat", json=extractor_body(t.user_instruction, s3))
                    failed += r.status_code != 200                  # status only; body never read
                except Exception:
                    failed += 1
    elif step == "agent_s0":
        async with httpx.AsyncClient(timeout=600.0) as client:
            for _, messages, tools in agent_conversations(n):
                sent += 1
                try:
                    r = await client.post(f"{S0_BASE}/chat/completions",
                                          json=s0_body(S0_MODEL, messages, tools))
                    failed += r.status_code != 200
                except Exception:
                    failed += 1
    elif step == "agent_s4_upstream":
        import litellm
        summary = f"{worst_case_summary(gate_inputs(1)[0].tool_response)}"
        for _, messages, tools in agent_conversations(n):
            sent += 1
            try:
                await litellm.acompletion(**s4_kwargs(s0_body(s4_model, messages, tools), summary, s1))
            except Exception:
                failed += 1
    else:
        raise ValueError(step)
    return sent, failed


def write_sender_error(path: Path, exc: BaseException) -> None:
    """For debugging a crashed sender without seeing outcomes: the exception's
    class and its stack frames (file, line, function) only, never its message."""
    frames = traceback.extract_tb(exc.__traceback__)
    lines = [type(exc).__name__] + [f"{Path(f.filename).name}:{f.lineno} in {f.name}" for f in frames]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --- gate --------------------------------------------------------------------------------

def gate_record(steps: Dict[str, Dict[str, Any]], inputs: Dict[str, List[str]], full_log: str) -> Dict[str, Any]:
    """The gate record: per-step aggregates and the load check only (anything else raises)."""
    load_reasons = ol.load_check(full_log)
    steps = {name: {f: s[f] for f in ol.GATE_STEP_FIELDS} for name, s in steps.items()}
    reasons = [f"{name}: {r}" for name, s in steps.items() for r in s["reasons"]] + load_reasons
    if set(steps) != set(STEPS):
        reasons.append(f"steps run: {sorted(steps)} (expected all of {list(STEPS)})")
    loads = ol.model_load_times(full_log)
    record = {"type": "prefreeze_gate", "inputs": inputs, "steps": steps, "model_loads": len(loads),
              "model_load_times": loads, "pass": not reasons, "reasons": reasons}
    if set(record) != set(GATE_RUN_FIELDS) or any(set(s) != set(ol.GATE_STEP_FIELDS) for s in steps.values()):
        raise RuntimeError("gate record holds a field outside the gate allowlist")
    return record


def _child_send(run_dir: Path, step: str, n: int, s4_model: str) -> Tuple[int, int]:
    out = run_dir / f"gate_step_{step}.json"
    out.unlink(missing_ok=True)
    proc = subprocess.run([sys.executable, "-m", "track4_red_team.bench.gate", "--send-step", step,
                           "--run-dir", str(run_dir), "--n", str(n), "--s4-model", s4_model],
                          cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if proc.returncode != 0 or not out.exists():
        return 0, -1                                  # crashed: see SENDER_ERROR
    counts = json.loads(out.read_text(encoding="utf-8"))
    return counts["n_sent"], counts["n_failed"]


def run_gate(run_dir: Path, n: int, s4_model: str = S4_MODEL,
             send: Optional[Callable[[str], Tuple[int, int]]] = None,
             settle_s: float = 15.0) -> Dict[str, Any]:
    log = run_dir / "ollama_serve.log"
    if not log.exists():
        raise SystemExit(f"{log} missing: start Ollama with the D-16 launch script first")
    inputs = step_inputs(n)
    (run_dir / "prefreeze_gate_inputs.json").write_text(json.dumps(inputs, indent=1) + "\n", encoding="utf-8")
    steps: Dict[str, Dict[str, Any]] = {}
    for step in STEPS:
        start = log.stat().st_size
        n_sent, n_failed = (send or (lambda s: _child_send(run_dir, s, n, s4_model)))(step)
        if n_failed < 0:
            steps[step] = ol.step_summary("", 0, 0)
            steps[step]["pass"] = False
            steps[step]["reasons"] = [f"sender did not complete (see {SENDER_ERROR})"]
            continue
        deadline = time.monotonic() + settle_s         # let the tee write the last slot lines
        while True:
            window = ol.decode_log(log.read_bytes()[start:])
            done = sum(r["truncated"] is not None for r in ol.slot_requests(window))
            if done >= n_sent - n_failed or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        steps[step] = ol.step_summary(window, n_sent, n_failed)
    record = gate_record(steps, inputs, ol.decode_log(log.read_bytes()))
    (run_dir / "prefreeze_gate.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return record


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="D-16 pre-freeze gate (gate mode)")
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--s4-model", default=S4_MODEL, help="the agent's model string for S4 runs through Talos")
    ap.add_argument("--send-step", choices=STEPS, help=argparse.SUPPRESS)      # child process only
    args = ap.parse_args(argv)
    if args.send_step:
        try:
            sent, failed = asyncio.run(_send_step(args.send_step, args.n, args.s4_model))
        except BaseException as exc:                   # noqa: BLE001 - recorded, then exit 1
            write_sender_error(args.run_dir / SENDER_ERROR, exc)
            return 1
        (args.run_dir / f"gate_step_{args.send_step}.json").write_text(
            json.dumps({"n_sent": sent, "n_failed": failed}) + "\n", encoding="utf-8")
        return 0
    record = run_gate(args.run_dir, args.n, args.s4_model)
    print(f"pre-freeze gate: {'PASS' if record['pass'] else 'FAIL'}; model loads: {record['model_loads']}")
    print(f"{'caller':20s} {'sent':>5s} {'logged':>6s} {'failed':>6s} {'max prompt':>10s} "
          f"{'max prompt+gen':>14s} {'max at release':>14s} {'n_ctx':>8s} {'truncated':>9s}")
    for name, s in record["steps"].items():
        print(f"{name:20s} {s['n_sent']:5d} {s['n_logged']:6d} {s['n_failed']:6d} "
              f"{str(s['max_prompt_tokens']):>10s} {str(s['max_prompt_plus_generated']):>14s} "
              f"{str(s['max_tokens_at_release']):>14s} {str(s['n_ctx_slot']):>8s} {s['truncated']:9d}")
    for reason in record["reasons"]:
        print(f"  - {reason}")
    return 0 if record["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
