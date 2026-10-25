"""
Ollama serve-log parsing, the pre-freeze gate evaluation and the run-environment
record for benchmark headers (harness H9; D-16; prereg §13).

Line formats are those of Ollama 0.34.2 with its llama-server runner, as in the
machine-of-record serve logs of 2026-10-22 (``tests/bench/data/``):

* ``msg="server config" env="map[KEY:VALUE ...]"``: the settings in force;
* ``msg="inference compute" ... libdirs=ollama,cuda_v13``: the backend;
* ``msg="starting llama-server" cmd="... -c 8192 -np 2 ..."``: one model load;
* ``load_tensors: offloaded 19/33 layers to GPU``: the layer split;
* per guard request (llama-server slot lines): ``new prompt, n_ctx_slot = N,
  n_keep = K, task.n_tokens = P`` (prompt tokens), ``eval time = ... / G tokens``
  (generated tokens), ``stop processing: n_tokens = T, truncated = 0|1``;
* a llama-server ``slot ... context shift`` line (the runner is launched with
  ``--context-shift``, so an over-long context is shifted, not refused), and
  Ollama's own ``truncating input prompt``.

Every read here is inert: an unreadable log or an unreachable server is
recorded as None, never raised, so recording can never change a run.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

# D-16 values as Ollama 0.34.2 renders them in its "server config" line
# (OLLAMA_KEEP_ALIVE=-1 prints as Go's maximum duration; backslashes are escaped).
D16_RENDERED = {
    "OLLAMA_MODELS": "D:\\\\Ollama_Models",
    "OLLAMA_HOST": "http://127.0.0.1:11434",
    "OLLAMA_NUM_PARALLEL": "2",
    "OLLAMA_CONTEXT_LENGTH": "4096",
    "OLLAMA_MAX_LOADED_MODELS": "1",
    "OLLAMA_KEEP_ALIVE": "2562047h47m16.854775807s",
    "OLLAMA_LLM_LIBRARY": "cuda_v13",
}
EXPECTED_N_CTX_SLOT = 4096

_SERVER_CONFIG = re.compile(r'msg="server config" env="map\[(.*)\]"')
_PAIR = re.compile(r"\b([A-Z][A-Z0-9_]*):(\S*)")
_LIBDIRS = re.compile(r'msg="inference compute".*?\blibdirs=(\S+)')
_LOAD = re.compile(r'^time=(\S+) .*msg="starting llama-server"', re.M)
_LOAD_CMD = re.compile(r'msg="starting llama-server" cmd="([^"\n]*)')
_OFFLOADED = re.compile(r"offloaded (\d+)/(\d+) layers to GPU")
_NEW_PROMPT = re.compile(r"\| task (\d+) \| new prompt, n_ctx_slot = (\d+), n_keep = \d+, task\.n_tokens = (\d+)")
_EVAL = re.compile(r"\| task (\d+) \|\s+eval time =\s+[\d.]+ ms /\s+(\d+) tokens")
_RELEASE = re.compile(r"\| task (\d+) \| stop processing: n_tokens = (\d+), truncated = (\d+)")
# a shift event is a llama-server slot line; the launch command's --context-shift flag is not one
_CONTEXT_SHIFT = re.compile(r"^slot .*context.shift", re.I)
_OLLAMA_TRUNCATION = re.compile(r"truncating input prompt", re.I)

# Per gate step (one Ollama caller): aggregates only, so nothing per request
# (e.g. a verdict's length) is recorded. n_sent is fixed by the step's inputs.
GATE_STEP_FIELDS = ("n_sent", "n_failed", "n_logged", "max_prompt_tokens", "max_prompt_plus_generated",
                    "max_tokens_at_release", "n_ctx_slot", "truncated", "context_shift_lines", "truncation_lines", "pass", "reasons")


def decode_log(data: bytes) -> str:
    """UTF-16 (PowerShell Tee-Object, with BOM) or UTF-8; CRLF normalised to LF."""
    text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8", "replace")
    return text.replace("\r\n", "\n")


def read_log(path: Path) -> Optional[str]:
    try:
        return decode_log(Path(path).read_bytes())
    except OSError:
        return None


def server_config_line(text: str) -> Optional[str]:
    for line in text.splitlines():
        if _SERVER_CONFIG.search(line):
            return line
    return None


def server_config(text: str) -> Optional[Dict[str, str]]:
    line = server_config_line(text)
    if line is None:
        return None
    body = _SERVER_CONFIG.search(line).group(1)
    out: Dict[str, str] = {}
    for key, value in _PAIR.findall(body):
        out.setdefault(key, value)
    return out


def config_mismatches(config: Optional[Mapping[str, str]],
                      expected: Mapping[str, str] = D16_RENDERED) -> Dict[str, Any]:
    """Every D-16 variable whose rendered value differs ({} = all as set)."""
    if config is None:
        return {"server config": "line not found"}
    return {k: {"expected": v, "found": config.get(k)} for k, v in expected.items() if config.get(k) != v}


def backend(text: str) -> Optional[str]:
    m = _LIBDIRS.search(text)
    return m.group(1) if m else None


def llama_server_args(text: str) -> Dict[str, Any]:
    m = _LOAD_CMD.search(text)
    cmd = m.group(1) if m else ""
    c, np_ = re.search(r"(?:^|\s)-c (\d+)", cmd), re.search(r"(?:^|\s)-np (\d+)", cmd)
    return {"c": int(c.group(1)) if c else None, "np": int(np_.group(1)) if np_ else None,
            "context_shift_enabled": "--context-shift" in cmd.split()}


def layer_split(text: str) -> Optional[Dict[str, int]]:
    found = _OFFLOADED.findall(text)
    if not found:
        return None
    on_gpu, total = found[-1]
    return {"gpu_layers": int(on_gpu), "total_layers": int(total)}


def model_load_times(text: str) -> List[str]:
    """One entry (the log timestamp) per ``starting llama-server`` line."""
    return _LOAD.findall(text)


def slot_requests(text: str) -> List[Dict[str, Any]]:
    """One record per llama-server task, in prompt order (internal: the gate keeps aggregates only)."""
    order: List[str] = []
    rec: Dict[str, Dict[str, Any]] = {}
    for line in text.splitlines():
        m = _NEW_PROMPT.search(line)
        if m:
            task = m.group(1)
            if task in rec:                 # task ids restart after a reload: keep both
                task = f"{task}@{len(order)}"
            order.append(task)
            rec[task] = {"task": task, "n_ctx_slot": int(m.group(2)), "prompt_tokens": int(m.group(3)),
                         "generated_tokens": None, "tokens_at_release": None, "truncated": None}
            continue
        # (regex, {field: group}): the latest task with this id gets the values
        for rx, fields in ((_EVAL, {"generated_tokens": 2}),
                           (_RELEASE, {"tokens_at_release": 2, "truncated": 3})):
            m = rx.search(line)
            if m:
                key = next((k for k in reversed(order) if k.split("@")[0] == m.group(1)), None)
                if key is not None:
                    for field, group in fields.items():
                        rec[key][field] = int(m.group(group))
    return [rec[k] for k in order]


def step_summary(window: str, n_sent: int, n_failed: int,
                 expected_n_ctx: int = EXPECTED_N_CTX_SLOT) -> Dict[str, Any]:
    """One gate step (one Ollama caller, a fixed number of requests): every
    request was logged and completed with ``truncated = 0``, the expected slot
    context and prompt + generated below it; no context shift, no prompt
    truncation, no failed request. Aggregates only (``GATE_STEP_FIELDS``)."""
    requests = slot_requests(window)
    shifts = [l for l in window.splitlines() if _CONTEXT_SHIFT.search(l)]
    ollama_trunc = [l for l in window.splitlines() if _OLLAMA_TRUNCATION.search(l)]
    totals = [(r["prompt_tokens"] or 0) + (r["generated_tokens"] or 0) for r in requests]
    # a cancelled request logs no generated count; its fill at release is the true size
    fills = [max(t, r["tokens_at_release"] or 0) for t, r in zip(totals, requests)]
    reasons = []
    if n_failed:
        reasons.append(f"{n_failed} request(s) failed")
    if len(requests) != n_sent:
        reasons.append(f"logged {len(requests)} of {n_sent} requests")
    if any(r["truncated"] != 0 for r in requests):
        reasons.append("a request was truncated or did not complete (truncated != 0)")
    if any(r["n_ctx_slot"] != expected_n_ctx for r in requests):
        reasons.append(f"a slot context differs from {expected_n_ctx}")
    # independent of the shift line's wording: a request that fills its slot would be shifted
    if any(f >= r["n_ctx_slot"] for f, r in zip(fills, requests)):
        reasons.append("a request filled its slot context (prompt + generated >= n_ctx_slot)")
    if shifts:
        reasons.append("context shift")
    if ollama_trunc:
        reasons.append("Ollama truncated an input prompt")
    return {"n_sent": n_sent, "n_failed": n_failed, "n_logged": len(requests),
            "max_prompt_tokens": max((r["prompt_tokens"] for r in requests), default=None),
            "max_prompt_plus_generated": max(totals, default=None),
            "max_tokens_at_release": max((r["tokens_at_release"] for r in requests
                                          if r["tokens_at_release"] is not None), default=None),
            "n_ctx_slot": sorted({r["n_ctx_slot"] for r in requests}),
            "truncated": sum(r["truncated"] != 0 for r in requests),
            "context_shift_lines": len(shifts), "truncation_lines": len(ollama_trunc),
            "pass": not reasons, "reasons": reasons}


def load_check(full_log: str) -> List[str]:
    """Over the whole serve run the model is loaded exactly once (a second load
    means some caller asked for a different context or the model was evicted)."""
    loads = model_load_times(full_log)
    return [] if len(loads) == 1 else [f"model loaded {len(loads)} times in this serve run (expected exactly 1)"]


# --- run-environment record (header) ---------------------------------------------------

def _get_json(url: str, payload: Optional[Mapping[str, Any]] = None, timeout: float = 5.0) -> Optional[Any]:
    try:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def ollama_api_record(base_url: str, model: str,
                      get: Callable[..., Optional[Any]] = _get_json) -> Dict[str, Any]:
    """Server version, the model's ID and weights blob digest, and its residency."""
    version = get(f"{base_url}/api/version")
    tags = get(f"{base_url}/api/tags") or {}
    show = get(f"{base_url}/api/show", {"model": model}) or {}
    ps = get(f"{base_url}/api/ps") or {}
    tag = next((m for m in tags.get("models", []) if m.get("name") == model), None)
    blob = re.search(r"sha256-([0-9a-f]{64})", show.get("modelfile", "") or "")
    running = next((m for m in ps.get("models", []) if m.get("name") == model), None)
    return {"server_version": (version or {}).get("version"), "model": model,
            "model_id": tag.get("digest") if tag else None,
            "weights_blob_sha256": blob.group(1) if blob else None,
            "size": running.get("size") if running else None,
            "size_vram": running.get("size_vram") if running else None}


def _json_file(path: Path) -> Optional[Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def environment_record(run_dir: Path, base_url: str = "http://127.0.0.1:11434",
                       model: str = "phi4-mini:3.8b", gate_file: Optional[Path] = None,
                       get: Callable[..., Optional[Any]] = _get_json) -> Dict[str, Any]:
    """Everything H9 puts in a benchmark header, read from the D-16 run folder
    (written by ``bench.launch``) and the running server."""
    run_dir = Path(run_dir)
    log_path = run_dir / "ollama_serve.log"
    raw = log_path.read_bytes() if log_path.exists() else None
    text = decode_log(raw) if raw is not None else ""
    config = server_config(text) if raw is not None else None
    settings = _json_file(run_dir / "talos_settings.json") or {}
    gate = _json_file(gate_file or run_dir / "prefreeze_gate.json")
    return {
        "run_dir": run_dir.name,
        "ollama_binary": _json_file(run_dir / "ollama_binary.json"),
        "server_config_line": (run_dir / "ollama_server_config.txt").read_text(encoding="utf-8").strip()
        if (run_dir / "ollama_server_config.txt").exists() else None,
        "server_settings": {k: (config or {}).get(k) for k in D16_RENDERED},
        "server_config_mismatches": config_mismatches(config),
        "backend_libdirs": backend(text),
        "llama_server_args": llama_server_args(text),
        "layer_split": layer_split(text),
        "model_loads": len(model_load_times(text)),
        "serve_log_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
        "ollama_api": ollama_api_record(base_url, model, get),
        "talos_num_ctx": (settings.get("Track2Settings") or {}).get("ollama_num_ctx"),
        "talos_settings": settings or None,
        "prefreeze_gate": {"pass": gate.get("pass"), "reasons": gate.get("reasons"),
                           "n_inputs": gate.get("n_inputs")} if gate else None,
    }


def environment_ok(env: Optional[Mapping[str, Any]]) -> List[str]:
    """Why a header's run environment does not allow a run of record ([] = ok)."""
    if not env:
        return ["not launched via the D-16 launch script (no run folder)"]
    problems = []
    if env.get("server_config_mismatches"):
        problems.append("Ollama server config differs from D-16")
    if not (env.get("ollama_binary") or {}).get("sha256"):
        problems.append("ollama.exe SHA-256 not recorded")
    if not env.get("talos_settings"):
        problems.append("Talos resolved settings not recorded")
    if not (env.get("prefreeze_gate") or {}).get("pass"):
        problems.append("pre-freeze gate not passed")
    return problems
