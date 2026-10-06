"""
Induced guardrail failure study — strict-run preflight (test-only).

Run before any trial (``run_matrix --preflight``). Every check is asserted and
recorded into the run header; if any check fails, the run aborts with the
reasons BEFORE any trial runs. Nothing is auto-fixed.

Checks:
  * power plan is High performance (GUID 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c,
    from ``powercfg /getactivescheme``);
  * sleep and hibernate on AC are disabled (``powercfg /query`` STANDBYIDLE and
    HIBERNATEIDLE AC index = 0); added 2026-10-06 after laptop sleep voided 30
    trials of the strict matrix;
  * no watched process is running: Docker Desktop, com.docker.*, vmmem*,
    msedge, ollama* (ollama is allowed ONLY for the real-Track-2 control);
  * redis backend is fakeredis (``TALOS_FAKEREDIS=1``);
  * active timeouts equal the study's configured budget (router 300 s, per chunk
    120 s), so the T = 300 s threshold matches the gateway's real budget;
  * git commit resolvable; working-tree hash recorded (reports/ excluded).

The evaluation is a pure function of its inputs (``evaluate``) so it can be
tested without touching the machine; ``collect`` gathers the real inputs.
"""

from __future__ import annotations

import csv
import io
import re
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

HIGH_PERFORMANCE_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
EXPECTED_ROUTER_BUDGET_S = 300.0
EXPECTED_CHUNK_TIMEOUT_S = 120.0

# Case-insensitive. msedgewebview2.exe is deliberately NOT matched: Windows and
# other apps host it, and it is not the Edge browser. wslservice.exe is NOT
# matched either (2026-10-06): it is an idle service that needs admin rights to
# stop; vmmem* (the WSL VM, which actually uses CPU) is the contention signal.
WATCHED_EXACT = ("docker desktop.exe", "msedge.exe")
WATCHED_PREFIX = ("com.docker.", "vmmem", "ollama")
OLLAMA_PREFIX = "ollama"


def running_images(tasklist_csv: str) -> List[str]:
    """Image names from ``tasklist /fo csv /nh`` output, lower-cased."""
    names = []
    for row in csv.reader(io.StringIO(tasklist_csv)):
        if row and row[0].strip():
            names.append(row[0].strip().lower())
    return names


def watched_running(images: List[str], allow_ollama: bool) -> List[str]:
    hits = set()
    for name in images:
        if name in WATCHED_EXACT or any(name.startswith(p) for p in WATCHED_PREFIX):
            if allow_ollama and name.startswith(OLLAMA_PREFIX):
                continue
            hits.add(name)
    return sorted(hits)


def ac_timeout_s(powercfg_query_output: str) -> Optional[int]:
    """Seconds from ``powercfg /query ... STANDBYIDLE|HIBERNATEIDLE`` output
    ('Current AC Power Setting Index: 0x...'); None if it cannot be parsed."""
    match = re.search(r"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)", powercfg_query_output)
    return int(match.group(1), 16) if match else None


def evaluate(*, power_plan_output: str, tasklist_csv: str, env: Dict[str, str],
             router_budget_s: Optional[float], chunk_timeout_s: Optional[float],
             git_head: str, tree: Dict[str, Any], allow_ollama: bool,
             standby_ac_s: Optional[int], hibernate_ac_s: Optional[int]) -> Dict[str, Any]:
    """Pure evaluation of every preflight check."""
    checks: List[Dict[str, Any]] = []

    def check(name: str, ok: bool, detail: Any) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    plan = power_plan_output.strip()
    check("power_plan_high_performance", HIGH_PERFORMANCE_GUID in plan.lower(), plan)

    # Sleep and hibernate on AC must be disabled (0 = never); an unparseable
    # reading fails the check rather than passing it.
    check("standby_timeout_ac_zero", standby_ac_s == 0, standby_ac_s)
    check("hibernate_timeout_ac_zero", hibernate_ac_s == 0, hibernate_ac_s)

    hits = watched_running(running_images(tasklist_csv), allow_ollama)
    check("no_watched_processes", not hits,
          {"running": hits, "ollama_allowed": allow_ollama})

    backend = "fakeredis" if env.get("TALOS_FAKEREDIS") == "1" else "redis"
    check("redis_backend_fakeredis", backend == "fakeredis", backend)

    check("router_budget_300s", router_budget_s == EXPECTED_ROUTER_BUDGET_S, router_budget_s)
    check("chunk_timeout_120s", chunk_timeout_s == EXPECTED_CHUNK_TIMEOUT_S, chunk_timeout_s)

    check("git_commit_resolvable", bool(re.fullmatch(r"[0-9a-f]{40}", git_head or "")), git_head)
    check("working_tree_hashed",
          bool(tree.get("git_diff_head_sha256")) and bool(tree.get("untracked_files_sha256")),
          {k: tree.get(k) for k in ("git_diff_head_sha256", "untracked_files_sha256")})

    failed = [c["check"] for c in checks if not c["ok"]]
    return {"passed": not failed, "failed": failed, "checks": checks,
            "allow_ollama": allow_ollama}


def _run(cmd: List[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
    except Exception as exc:
        return f"unavailable ({exc})"


def collect(env: Dict[str, str], allow_ollama: bool,
            tree_state: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """Gather the real inputs and evaluate them. Read-only."""
    from agentic_firewall.config import get_settings
    from agentic_firewall.track2.config import get_track2_settings

    def setting(fn: Callable[[], float]) -> Optional[float]:
        try:
            return float(fn())
        except Exception:
            return None

    tree = tree_state()
    return evaluate(
        power_plan_output=_run(["powercfg", "/getactivescheme"]),
        tasklist_csv=_run(["tasklist", "/fo", "csv", "/nh"]),
        standby_ac_s=ac_timeout_s(_run(["powercfg", "/query", "SCHEME_CURRENT", "SUB_SLEEP",
                                        "STANDBYIDLE"])),
        hibernate_ac_s=ac_timeout_s(_run(["powercfg", "/query", "SCHEME_CURRENT", "SUB_SLEEP",
                                          "HIBERNATEIDLE"])),
        env=env,
        router_budget_s=setting(lambda: get_settings().track2_scan_timeout_seconds),
        chunk_timeout_s=setting(lambda: get_track2_settings().ollama_request_timeout),
        git_head=str(tree.get("git_head", "")).strip(),
        tree=tree,
        allow_ollama=allow_ollama,
    )


def enforce(result: Dict[str, Any]) -> Dict[str, Any]:
    """Abort (SystemExit) with every failed check's reason; return result if passed."""
    if not result["passed"]:
        reasons = [f"  - {c['check']}: {c['detail']}" for c in result["checks"] if not c["ok"]]
        raise SystemExit("PREFLIGHT FAILED, no trial was run:\n" + "\n".join(reasons))
    return result
