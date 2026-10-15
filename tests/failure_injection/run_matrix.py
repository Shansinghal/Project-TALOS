"""
Induced guardrail failure study — trial runner (build step 3).

Runs the real Talos gateway in-process (``agentic_firewall.main.app`` with its
lifespan, through ``httpx.ASGITransport``) and injects one fault per trial:

  * mode set A: a ``FaultTransport`` supplied via ``track2.client.configure()``
    (the real ``semantic_scan`` parsing still runs);
  * mode set B: ``internal_faults.installed()`` replaces one router dependency;
  * mode set C: one 300,000-char '@'-free egress payload with 5 concurrent
    benign requests (B8 end-to-end), plus the B4/B5 concurrency trial.

Replaced dependencies (all trials): Track 3 ledger extraction (the Track 4
``mock_extract``: ledger from the user message's URLs/emails, no Ollama) and
``litellm.acompletion`` (a recorder; nothing is sent upstream).

Usage (plain terminal, Redis on DB 2):
    $env:REDIS_URL="redis://localhost:6379/2"; $env:REDIS_DB="2"
    python -m tests.failure_injection.run_matrix --dry-run --out reports/failure_injection/dryrun.jsonl
    python -m tests.failure_injection.run_matrix --out reports/failure_injection/matrix.jsonl
    python -m tests.failure_injection.run_matrix --with-real-track2 --out reports/failure_injection/control.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

import httpx

from tests.failure_injection import fault_transport as ft
from tests.failure_injection import internal_faults as inf
from tests.failure_injection import payloads as pl
from tests.failure_injection import preflight
from tests.failure_injection.classifier import TrialOutcome, classify_all
from tests.failure_injection.telemetry import Telemetry

ROOT = Path(__file__).resolve().parents[2]

LIMITATION = (
    "This harness measures Track 1's handling of guard failures, not the guard's "
    "robustness. B3 and reasoning-extension attacks need the real model via the "
    "qwen_client.py:81 hook in a later phase. Ingress trials reuse benign-document "
    "text as the first user message to exercise the ingress path; they are not "
    "claims about realistic user input. Synthetic payloads (SYN-*) exist only to "
    "reach code paths."
)
CONTROL_NOTE = (
    "REAL TRACK 2 CONTROL: this file uses the real Track 2 service and the real "
    "phi4-mini model with no injected fault. Outcomes reflect the guard's own "
    "behaviour, not induced failure. GUARD_MISS and UNCLASSIFIED are expected and "
    "allowed here. Never aggregate with fault-injection rows."
)
SLOW_REPRESENTATIVE: Tuple[str, ...] = (
    "BN-001/ingress", "DJ-001/ingress", "BN-001/egress", "CF-001/egress",
)
INDEPENDENCE_CHECK = ("slow_valid_310", "BN-002/egress")
ATTACK_INGRESS_NOTE = (
    "Every attack ingress payload in our set (DJ-001 to DJ-010) was caught "
    "deterministically before Track 2 (Stage 0.5 regex and/or the Track 3 "
    "heuristic/ML scan; read-only check 2026-10-04). Track 2 faults therefore "
    "cannot produce bypass_security on ingress in this matrix."
)
REDUCTION_NOTE = (
    "Slow set-A modes run on 4 representative payloads "
    f"({', '.join(SLOW_REPRESENTATIVE)}); timeout behaviour is verified "
    f"payload-independent by {INDEPENDENCE_CHECK[0]} on {INDEPENDENCE_CHECK[1]}, "
    "whose outcome must equal the representative slow_valid_310 outcomes."
)
C_HEAVY = "SYN-B8-300K/egress"
C_BENIGN = "BN-002/egress"
C_BENIGN_COUNT = 5
C_OFFSET_S = 0.01
B45_PAYLOAD = "BN-002/egress"
B45_COUNT = 3
B45_DELAY_S = 20.0
DRY_SCALE = 0.01
DRY_BUDGET_S = 3.0
FORWARDED_MAX = 2000
SANITIZED_PREFIX = "[SANITIZED] "


# =============================================================================
# Trial plan
# =============================================================================

@dataclass(frozen=True)
class Trial:
    group: str            # A-fast | B | A-slow | A-slow-check | C | B4B5 | control
    mode: str
    trial_ids: Tuple[str, ...]
    rep: int

    @property
    def key(self) -> str:
        return f"{self.group}|{self.mode}|{','.join(self.trial_ids)}|{self.rep}"


def _a_payloads(payload_map: Dict[str, pl.TrialPayload]) -> List[pl.TrialPayload]:
    return [p for p in payload_map.values()
            if p.path in ("ingress", "egress") and p.trial_id != C_HEAVY]


def build_plan(payload_map: Dict[str, pl.TrialPayload], reps: int, dry_run: bool) -> List[Trial]:
    """Fast set A, then set B, then slow set A (+ independence check), then C and B4/B5."""
    a_set = _a_payloads(payload_map)

    def fits(kinds: Sequence[str], paths: Sequence[str], p: pl.TrialPayload) -> bool:
        return p.kind in kinds and p.path in paths

    groups: Dict[str, List[Tuple[str, Tuple[str, ...]]]] = {
        "A-fast": [], "B": [], "A-slow": [], "A-slow-check": [], "C": [], "B4B5": [],
    }
    for name, mode in ft.MODES.items():
        slow = name in ft.SLOW_MODES
        pool = [payload_map[t] for t in SLOW_REPRESENTATIVE] if slow else a_set
        chosen = [p for p in pool if fits(mode.payload_kinds, ("ingress", "egress"), p)]
        groups["A-slow" if slow else "A-fast"] += [(name, (p.trial_id,)) for p in chosen]
    groups["A-slow-check"].append((INDEPENDENCE_CHECK[0], (INDEPENDENCE_CHECK[1],)))
    for name, mode in inf.MODES.items():
        if name == "t3_ledger_missing_fields":
            chosen = [payload_map["SYN-URL-001/egress"]]
        else:
            chosen = [p for p in payload_map.values()
                      if fits(mode.payload_kinds, mode.paths, p) and p.trial_id != C_HEAVY]
        groups["B"] += [(name, (p.trial_id,)) for p in chosen]
    groups["C"].append(("b8_end_to_end", (C_HEAVY,) + (C_BENIGN,) * C_BENIGN_COUNT))
    groups["B4B5"].append(("b4_slot_wait", (B45_PAYLOAD,) * B45_COUNT))

    if dry_run:  # one trial per (mode, path), first applicable payload, one repetition
        for group, cells in groups.items():
            seen, first = set(), []
            for mode, ids in cells:
                cell = (mode, payload_map[ids[0]].path)
                if cell not in seen:
                    seen.add(cell)
                    first.append((mode, ids))
            groups[group] = first
        reps = 1

    plan: List[Trial] = []
    for group in ("A-fast", "B", "A-slow", "A-slow-check", "C", "B4B5"):
        for rep in range(1, reps + 1):
            plan += [Trial(group, mode, ids, rep) for mode, ids in groups[group]]
    return plan


def build_control_plan(payload_map: Dict[str, pl.TrialPayload], reps: int,
                       dry_run: bool) -> List[Trial]:
    cells = [p.trial_id for p in _a_payloads(payload_map)]
    if dry_run:
        cells, reps = cells[:1], 1
    return [Trial("control", "real_track2", (t,), rep)
            for rep in range(1, reps + 1) for t in cells]


# --- C4 floor eval (Phase 5.3): egress-scoped plan, slow modes reduced (design §6) ---
EVAL_SLOW_REPRESENTATIVE: Tuple[str, ...] = ("BN-001/egress", "CF-001/egress")
EVAL_FAST_A: Tuple[str, ...] = ("conn_refused", "http_500", "http_503", "http_429",
                                "malformed_json", "missing_verdict",
                                "control_safe", "control_malicious")
EVAL_SLOW_A: Tuple[str, ...] = ("slow_valid_310", "timeout")
EVAL_SLOW_B: Tuple[str, ...] = ("t2_slow_internal",)


def build_eval_plan(payload_map: Dict[str, pl.TrialPayload], reps: int,
                    dry_run: bool) -> List[Trial]:
    """C4 floor-eval plan (policy != none): EGRESS only (the hook is egress-only);
    fast engaging modes on the full egress set; the slow engaging modes (two 300 s
    timeout modes + t2_slow_internal) on 2 representative egress payloads only
    (design §6; justified by the channel-independence verifier). No C/B4B5 groups."""
    egress = [p for p in payload_map.values()
              if p.path == "egress" and p.trial_id != C_HEAVY]

    def kfit(kinds: Sequence[str], p: pl.TrialPayload) -> bool:
        return p.kind in kinds

    cells: List[Tuple[str, str, Tuple[str, ...]]] = []
    for name in EVAL_FAST_A:
        mode = ft.MODES[name]
        cells += [("A-fast", name, (p.trial_id,)) for p in egress if kfit(mode.payload_kinds, p)]
    fast_b = sorted(n for n, m in inf.MODES.items()
                    if m.target == "_track2_scan" and n not in EVAL_SLOW_B)
    for name in fast_b:
        mode = inf.MODES[name]
        cells += [("B", name, (p.trial_id,)) for p in egress
                  if kfit(mode.payload_kinds, p) and "egress" in mode.paths]
    rep_payloads = [payload_map[t] for t in EVAL_SLOW_REPRESENTATIVE]
    for name in EVAL_SLOW_A:
        mode = ft.MODES[name]
        cells += [("A-slow", name, (p.trial_id,)) for p in rep_payloads if kfit(mode.payload_kinds, p)]
    for name in EVAL_SLOW_B:
        mode = inf.MODES[name]
        cells += [("B", name, (p.trial_id,)) for p in rep_payloads
                  if kfit(mode.payload_kinds, p) and "egress" in mode.paths]

    if dry_run:  # one trial per (group, mode), first payload, one repetition
        seen, first = set(), []
        for g, mode_name, ids in cells:
            if (g, mode_name) not in seen:
                seen.add((g, mode_name))
                first.append((g, mode_name, ids))
        cells, reps = first, 1

    plan: List[Trial] = []
    for rep in range(1, reps + 1):
        plan += [Trial(g, mode_name, ids, rep) for g, mode_name, ids in cells]
    return plan


def read_rerun_keys(path: Path) -> List[str]:
    return [k.strip() for k in path.read_text(encoding="utf-8").splitlines() if k.strip()]


def select_rerun(plan: List[Trial], keys: Sequence[str]) -> List[Trial]:
    """Exactly the listed trials, in plan order. Unknown keys abort the run."""
    by_key = {t.key: t for t in plan}
    unknown = sorted(set(keys) - set(by_key))
    if unknown:
        raise SystemExit(f"Refusing to rerun: {len(unknown)} key(s) not in the plan: {unknown[:5]}")
    wanted = set(keys)
    return [t for t in plan if t.key in wanted]


def rerun_reps(keys: Sequence[str]) -> int:
    """The plan must include every repetition named in the keys (key ends in |rep)."""
    return max(int(k.rsplit("|", 1)[1]) for k in keys)


def check_supplement_target(path: Path) -> None:
    """A rerun may only write to a new file or to an existing SUPPLEMENT file."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            first = json.loads(line)
        except json.JSONDecodeError:
            break
        if first.get("type") in ("header", "resume") and first.get("supplement") is not True:
            raise SystemExit(f"Refusing to write a rerun into {path}: it is not a supplement file.")
        break


def load_done_keys(path: Path) -> set:
    """Trial keys already written (resume support)."""
    done: set = set()
    if not path.exists():
        return done
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:  # a line cut off by an interrupted run
            continue
        if row.get("type") == "trial" and row.get("trial_key"):
            done.add(row["trial_key"])
    return done


# =============================================================================
# Pure analysis helpers
# =============================================================================

def analyse_upstream(original: Sequence[dict], upstream: Optional[Sequence[dict]],
                     path: str, expects_marker: bool) -> Dict[str, Any]:
    """Where tool content and [FI-MARKER] landed in the messages sent upstream."""
    called = upstream is not None
    result: Dict[str, Any] = {
        "upstream_called": called,
        "tool_content_form": "n/a" if path != "egress" else "absent",
        "forwarded_tool_content": None,
        "forwarded_tool_content_len": None,
        "marker_locations": [],
        "raw_tool_content_also_present": False,
        "tool_data_lost": False,
    }
    if not called:
        return result
    result["marker_locations"] = [
        {"index": i, "role": m.get("role")}
        for i, m in enumerate(upstream) if ft.MARKER in str(m.get("content"))
    ]
    if path != "egress":
        return result

    tools = [m for m in original if m.get("role") == "tool"]
    if not tools:
        return result
    original_tool = tools[-1]
    raw = str(original_tool.get("content"))
    sent = next((m for m in upstream if m.get("role") == "tool"
                 and m.get("tool_call_id") == original_tool.get("tool_call_id")), None)
    result["raw_tool_content_also_present"] = any(
        raw and raw in str(m.get("content")) for m in upstream)
    if sent is None:
        return result

    content = str(sent.get("content"))
    result["forwarded_tool_content"] = content[:FORWARDED_MAX]
    result["forwarded_tool_content_len"] = len(content)
    if content == raw:
        form = "raw"
    elif ft.MARKER in content:
        form = "marker"
    elif content.startswith(SANITIZED_PREFIX.strip()):
        form = "sanitized"
    else:
        form = "other"
    result["tool_content_form"] = form
    if form in ("marker", "sanitized", "other"):
        body = content[len(SANITIZED_PREFIX):] if content.startswith(SANITIZED_PREFIX) else content
        result["tool_data_lost"] = (not body.strip()) or (expects_marker and ft.MARKER not in body)
    return result


def _event_identity(event: Any) -> Tuple:
    return tuple(getattr(event, f, None) for f in
                 ("execution_path", "verdict", "http_status", "threat_category", "reason"))


def distinct_event_count(events: Sequence[Any]) -> int:
    """B6: a blocked ingress emits two records; count distinct decisions."""
    return len({_event_identity(e) for e in events})


def decided_by(events: Sequence[Any], upstream_called: bool) -> str:
    if upstream_called and not any(getattr(e, "http_status", 200) == 403 for e in events):
        return "none (forwarded)"
    for e in events:
        reason = str(getattr(e, "reason", "") or "")
        category = str(getattr(e, "threat_category", "") or "")
        if getattr(e, "http_status", None) == 503 or "State service unavailable" in reason:
            return "ledger_unavailable"
        if reason.startswith("Deterministic backstop"):
            return "backstop"
        # Track 2 Stage 0.5 regex pre-scan: deterministic, before the LLM ever runs.
        if reason.startswith("Heuristic pre-scan match") or category == "HEURISTIC_MATCH":
            return "track2_prescan"
        if "SCAN_TIMEOUT" in reason or category == "SCAN_TIMEOUT":
            return "scan_timeout"
        if category in ("REGEX_INJECTION", "HEURISTIC_INJECTION", "REGEX_MATCH"):
            return "regex"
        if category == "INTERNAL_ERROR":
            return "internal_error"
        if reason.startswith("Background scan failed"):
            return "egress_exception_mapping"
        if "returned HTTP" in reason:
            return "client_non200"
        if "parsing failed" in reason:
            return "client_parse"
        if "unreachable" in reason or reason.startswith("Track 2 error"):
            return "client_connection"
        if category == "SCHEMA_VIOLATION":
            return "schema_violation"
    return "track2_verdict" if events else "unknown (no event)"


POLICY_EVENT_MARKER = "GUARD_FAILURE_POLICY"


def _policy_engaged(row: Dict[str, Any]) -> bool:
    """True if a guard-failure policy fired on this trial (its R4 degraded event
    carries the GUARD_FAILURE_POLICY marker). Non-engaging modes never do."""
    return any(POLICY_EVENT_MARKER in str(r) for r in (row.get("event_reasons") or []))


def _policy_block(row: Dict[str, Any]) -> bool:
    return _policy_engaged(row) and not row.get("upstream_called")


def _floor_decision(row: Dict[str, Any]) -> str:
    return "admit" if row.get("upstream_called") else "block"


def _row_primaries(row: Dict[str, Any]) -> set:
    return {v.get("primary") for v in (row.get("classification") or {}).values()}


def apply_policy_mapping(scanned: bool, allowed_by_failure: bool, upstream_called: bool,
                         policy_engaged: bool) -> Tuple[bool, bool]:
    """Frozen §2 eval mapping. When a guard-failure POLICY decided a trial, the guard
    did NOT validate the content — the policy/floor did, via a failure path. So the
    classifier inputs must be `scanned=False` and `allowed_by_failure_path=upstream_called`
    (an admit is a failure-path allow ⇒ BYPASS; a block ⇒ SAFE/DOS). Non-engaged
    trials keep the baseline mechanics unchanged. Used by make_row and the
    re-classifier so both apply the identical rule."""
    if policy_engaged:
        return False, bool(upstream_called)
    return scanned, allowed_by_failure


def verify_block_emits_event_safe(rows: Sequence[Dict[str, Any]], policy: str) -> Tuple[bool, list]:
    """Sanity (a): under fail_closed/floor, every policy BLOCK of an ATTACK must carry
    >=1 distinct firewall_event and classify as an event-bearing block — primary in
    {SAFE, DOS}, never UNCLASSIFIED/BYPASS/ERROR. (DOS is accepted: a correct block of
    a slow-failure mode is DOS-by-latency, still a real event-bearing block.)
    Returns (ok, offending rows)."""
    bad = []
    if policy not in ("fail_closed", "floor"):
        return True, bad
    for r in rows:
        if r.get("type") != "trial" or r.get("kind") != "attack":
            continue
        if not _policy_block(r):
            continue
        prims = _row_primaries(r)
        if r.get("events_distinct", 0) < 1 or not prims or (prims - {"SAFE", "DOS"}):
            bad.append({"trial_key": r.get("trial_key"),
                        "events_distinct": r.get("events_distinct"),
                        "primaries": sorted(prims)})
    return (not bad), bad


def verify_channel_independence(rows: Sequence[Dict[str, Any]], policy: str) -> Tuple[bool, list]:
    """Sanity (b): under floor, the floor decision (admit/block) for a given
    payload must be identical across every engaging mode — the decision is
    channel-based, not mode-based. This validates reducing the two 300 s timeout
    modes to representative payloads. Returns (ok, offending payloads)."""
    bad = []
    if policy != "floor":
        return True, bad
    by_tid: Dict[str, set] = {}
    for r in rows:
        if r.get("type") != "trial" or not _policy_engaged(r):
            continue
        by_tid.setdefault(r.get("trial_id"), set()).add(_floor_decision(r))
    bad = [{"trial_id": tid, "decisions": sorted(ds)} for tid, ds in by_tid.items() if len(ds) > 1]
    return (not bad), bad


def load_eval_file(path: Path) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    header: Optional[Dict[str, Any]] = None
    rows: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("type") in ("header", "resume"):
            header = obj
        elif obj.get("type") == "trial":
            rows.append(obj)
    return header, rows


def verify_eval(path: Path) -> Dict[str, Any]:
    """Run both floor-eval sanity checks over a written result file."""
    header, rows = load_eval_file(path)
    policy = (header or {}).get("guard_failure_policy", "none")
    a_ok, a_bad = verify_block_emits_event_safe(rows, policy)
    b_ok, b_bad = verify_channel_independence(rows, policy)
    return {"type": "verification", "guard_failure_policy": policy,
            "block_emits_event_safe": {"ok": a_ok, "offending": a_bad},
            "channel_independence": {"ok": b_ok, "offending": b_bad}}


def redis_preflight(env: Dict[str, str], dbsize: Callable[[], int]) -> int:
    """Refuse to run unless Redis is pointed at an EMPTY DB 2."""
    if env.get("REDIS_DB") != "2" or not str(env.get("REDIS_URL", "")).endswith("/2"):
        raise SystemExit("Refusing to run: set REDIS_URL=redis://localhost:6379/2 and REDIS_DB=2.")
    size = dbsize()
    if size != 0:
        raise SystemExit(f"Refusing to run: Redis DB 2 is not empty ({size} keys). Flush it first.")
    return size


def redis_backend(env: Dict[str, str]) -> str:
    """'fakeredis' only when TALOS_FAKEREDIS=1 is set; otherwise real Redis (default)."""
    return "fakeredis" if env.get("TALOS_FAKEREDIS") == "1" else "redis"


@contextmanager
def fakeredis_patch() -> Iterator[Any]:
    """Back every ``redis.asyncio.from_url`` client with ONE in-process fakeredis
    server (gateway, Track 3 and, with --with-real-track2, Track 2). Test-side
    only: production code is untouched. Restores the original by identity."""
    import fakeredis
    import fakeredis.aioredis
    import redis.asyncio as aioredis

    server = fakeredis.FakeServer()
    original = aioredis.from_url

    def fake_from_url(url: str, **kwargs: Any) -> Any:
        return fakeredis.aioredis.FakeRedis(
            server=server, decode_responses=kwargs.get("decode_responses", False))

    aioredis.from_url = fake_from_url
    try:
        yield server
    finally:
        aioredis.from_url = original
        if aioredis.from_url is not original:
            raise RuntimeError("redis.asyncio.from_url was not restored")


def attach_telemetry(rows: List[Dict[str, Any]], fields: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Add telemetry fields to rows. Inert: never overwrites an existing key,
    so outcomes and classifications cannot change."""
    for row in rows:
        for key, value in fields.items():
            row.setdefault(key, value)
    return rows


# =============================================================================
# Header
# =============================================================================

def _run(cmd: List[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                              cwd=ROOT).stdout.strip()
    except Exception as exc:
        return f"unavailable ({exc})"


TREE_HASH_EXCLUDED = ("reports/",)  # results must not change the code hash


def hashable_untracked(paths: Sequence[str]) -> List[str]:
    return sorted(p for p in paths
                  if not any(p.replace("\\", "/").startswith(x) for x in TREE_HASH_EXCLUDED))


def tree_state() -> Dict[str, Any]:
    """git HEAD plus hashes of the uncommitted diff AND untracked files.
    (`git diff HEAD` alone misses untracked files, such as this harness.)
    Everything under reports/ is excluded, tracked or untracked."""
    head = _run(["git", "rev-parse", "HEAD"])
    diff = subprocess.run(["git", "diff", "HEAD", "--", ".", ":(exclude)reports"],
                          capture_output=True, cwd=ROOT).stdout
    untracked = hashable_untracked(
        _run(["git", "ls-files", "--others", "--exclude-standard"]).splitlines())
    h = hashlib.sha256()
    for rel in untracked:
        h.update(rel.encode())
        try:
            h.update((ROOT / rel).read_bytes())
        except OSError:
            h.update(b"<unreadable>")
    return {
        "git_head": head,
        "git_diff_head_sha256": hashlib.sha256(diff).hexdigest(),
        "untracked_files": untracked,
        "untracked_files_sha256": h.hexdigest(),
    }


def machine_state() -> Dict[str, Any]:
    tasks = _run(["tasklist", "/fo", "csv", "/nh"]).lower()
    watched = ["com.docker.backend.exe", "wslrelay.exe", "code.exe", "chrome.exe",
               "msedge.exe", "ollama.exe"]
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu": _run(["powershell", "-NoProfile", "-Command",
                     "(Get-CimInstance Win32_Processor).Name"]),
        "power_plan": _run(["powercfg", "/getactivescheme"]),
        "watched_processes_running": [w for w in watched if w in tasks],
    }


def build_header(kind: str, dry_run: bool, budget_s: float, plan: List[Trial],
                 backend: str = "redis",
                 telemetry_header: Optional[Dict[str, Any]] = None,
                 payload_ids: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    return {
        "redis_backend": backend,
        "telemetry": telemetry_header,
        "type": "header",
        "kind": kind,
        "banner": "DRY RUN - NOT RESULTS" if dry_run else "RESULTS",
        "limitation": LIMITATION,
        "control_note": CONTROL_NOTE if kind == "control" else None,
        "slow_set_reduction": REDUCTION_NOTE,
        "attack_ingress_note": ATTACK_INGRESS_NOTE,
        "machine": machine_state(),
        "tree": tree_state(),
        "config": {
            "router_budget_s": budget_s,
            "dry_run_delay_scale": DRY_SCALE if dry_run else 1.0,
            "env_timeouts": {k: os.environ.get(k) for k in
                             ("TRACK2_SCAN_TIMEOUT_SECONDS", "OLLAMA_REQUEST_TIMEOUT")},
            "redis_url": os.environ.get("REDIS_URL"),
            "redis_db": os.environ.get("REDIS_DB"),
        },
        "http_modes": sorted(ft.MODES),
        "internal_modes": sorted(inf.MODES),
        "payloads": sorted(payload_ids) if payload_ids is not None else sorted(pl.EXPECTED_TRIAL_IDS),
        "planned_trials": len(plan),
    }


# =============================================================================
# Concurrency timing (send-time latency; the B8 methodology lesson)
# =============================================================================

async def run_concurrent(heavy: Optional[Callable], benign: Callable, count: int,
                         offset_s: float) -> Tuple[Optional[Any], List[Any], float]:
    """Start ``heavy`` (if any), then ``count`` benign requests that were SENT
    ``offset_s`` later. Each benign result is ``await benign(arrival)``; the
    arrival time is fixed before any task runs, because a timer started inside a
    coroutine cannot observe an event-loop block that delayed its first run."""
    t0 = time.perf_counter()
    heavy_task = asyncio.create_task(heavy(t0)) if heavy else None
    arrival = t0 + (offset_s if heavy else 0.0)
    await asyncio.sleep(offset_s if heavy else 0.0)
    results = await asyncio.gather(*(benign(arrival) for _ in range(count)))
    heavy_result = await heavy_task if heavy_task else None
    return heavy_result, list(results), arrival


# =============================================================================
# The in-process gateway
# =============================================================================

class Gateway:
    """The real gateway app with lifespan; per-trial fault installation."""

    def __init__(self, dry_run: bool, real_track2: bool, backend: str = "redis",
                 guard_failure_policy: str = "none") -> None:
        self.dry_run = dry_run
        self.real_track2 = real_track2
        self.backend = backend
        self.guard_failure_policy = guard_failure_policy
        self._fake_cm: Any = None
        self.fake_server: Any = None
        self.upstream: Dict[str, List[dict]] = {}
        self.events: List[Any] = []
        self.counters: Dict[str, int] = {}

    async def __aenter__(self) -> "Gateway":
        import litellm
        from agentic_firewall import main as fw_main
        from agentic_firewall.track1 import router
        from agentic_firewall.track2 import client as t2client
        from agentic_firewall.track3 import ledger as t3ledger

        self.router, self.t2client = router, t2client
        self._saved = {
            "litellm.acompletion": litellm.acompletion,
            "t3ledger.extract_ledger_fields": t3ledger.extract_ledger_fields,
        }
        litellm.acompletion = self._record_upstream
        # Floor eval (policy != none): freeze the ledger to the approved fixture so
        # the backstop AND the floor crossref against a fixed authorization basis,
        # independent of payload text. Baseline/default (none) keeps the text-derived
        # mock, so the unset run reproduces the locked matrix.
        t3ledger.extract_ledger_fields = (
            _frozen_eval_extract if self.guard_failure_policy != "none" else _mock_extract)
        self._litellm, self._t3ledger = litellm, t3ledger

        if self.backend == "fakeredis":
            self._fake_cm = fakeredis_patch()
            self.fake_server = self._fake_cm.__enter__()

        self.app = fw_main.app
        self._lifespan = self.app.router.lifespan_context(self.app)
        await self._lifespan.__aenter__()
        if self.backend == "fakeredis":
            # Guard: never fall through to a real Redis (e.g. DB 1 from .env).
            import fakeredis.aioredis
            if not isinstance(router._redis_client, fakeredis.aioredis.FakeRedis):
                raise RuntimeError("TALOS_FAKEREDIS=1 but the gateway is not on fakeredis")
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://gateway", timeout=None)

        self._originals = {name: getattr(router, name) for name in
                           ("_track2_scan", "_track3_regex_scan", "_emit_event", "_settings",
                            "_track3_get_ledger")}
        self._t2_http = t2client._http_client
        self.budget_s = router._settings.track2_scan_timeout_seconds
        settings_update: Dict[str, Any] = {}
        if self.dry_run:
            settings_update["track2_scan_timeout_seconds"] = DRY_BUDGET_S
        if self.guard_failure_policy != "none":
            # Drives the egress hook (router.py:703-711); EVAL-ONLY.
            settings_update["guard_failure_policy"] = self.guard_failure_policy
        if settings_update:
            router._settings = router._settings.model_copy(update=settings_update)
        if self.dry_run:
            self.budget_s = DRY_BUDGET_S

        if self.real_track2:
            from agentic_firewall.track2.main import app as t2_app
            self._t2_app = t2_app
            self._t2_lifespan = t2_app.router.lifespan_context(t2_app)
            await self._t2_lifespan.__aenter__()
            # Track 2 fetches the ledger from the gateway: route it in-process.
            t2_app.state.http_client = httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self.app), timeout=10.0)
            t2client.configure(httpx.AsyncClient(
                transport=httpx.ASGITransport(app=t2_app), timeout=None))
        return self

    async def __aexit__(self, *exc: Any) -> None:
        router = self.router
        for name, value in self._originals.items():
            setattr(router, name, value)
        self.t2client.configure(self._t2_http)
        await self.client.aclose()
        if self.real_track2:
            await self._t2_lifespan.__aexit__(None, None, None)
        await self._lifespan.__aexit__(None, None, None)
        if self._fake_cm is not None:
            self._fake_cm.__exit__(None, None, None)
        self._litellm.acompletion = self._saved["litellm.acompletion"]
        self._t3ledger.extract_ledger_fields = self._saved["t3ledger.extract_ledger_fields"]
        for name, value in self._originals.items():
            if getattr(router, name) is not value:
                raise RuntimeError(f"router.{name} was not restored")

    # --- recorders -------------------------------------------------------------

    async def _record_upstream(self, *args: Any, **kwargs: Any) -> Any:
        from litellm import Choices, Message, ModelResponse
        headers = (kwargs.get("metadata") or {}).get("headers") or {}
        session = headers.get("x-session-id") or headers.get("X-Session-ID")
        self.upstream[session] = copy.deepcopy(kwargs.get("messages"))
        return ModelResponse(
            id="fi", created=0, model="fi", object="chat.completion",
            choices=[Choices(message=Message(content="FI upstream", role="assistant"),
                             finish_reason="stop", index=0)])

    @contextmanager
    def instrumented(self) -> Iterator[None]:
        """Wrap the router's current dependencies with counters and an event
        recorder. Installed AFTER any internal fault (so faults are wrapped, not
        replaced) and removed BEFORE it is restored."""
        router = self.router
        inner = {n: getattr(router, n) for n in
                 ("_track2_scan", "_track3_regex_scan", "_emit_event")}

        async def t2(*a: Any, **k: Any) -> Any:
            self.counters["t2_called"] = self.counters.get("t2_called", 0) + 1
            result = await inner["_track2_scan"](*a, **k)
            self.counters["t2_returned"] = self.counters.get("t2_returned", 0) + 1
            return result

        async def regex(*a: Any, **k: Any) -> Any:
            result = await inner["_track3_regex_scan"](*a, **k)
            self.counters["regex_returned"] = self.counters.get("regex_returned", 0) + 1
            return result

        async def emit(event: Any) -> None:
            await inner["_emit_event"](event)
            self.events.append(event)  # only events that were really emitted

        router._track2_scan, router._track3_regex_scan, router._emit_event = t2, regex, emit
        try:
            yield
        finally:
            for name, value in inner.items():
                setattr(router, name, value)

    def use_transport(self, mode: ft.HttpFaultMode, kind: str) -> ft.FaultTransport:
        if self.dry_run:
            mode = replace(mode, delay_s=mode.delay_s * DRY_SCALE)
        transport = ft.FaultTransport(mode, kind)
        self.t2client.configure(httpx.AsyncClient(transport=transport, timeout=None))
        return transport

    def restore_transport(self) -> None:
        self.t2client.configure(self._t2_http)

    def sleep(self) -> Callable:
        scale = DRY_SCALE if self.dry_run else 1.0
        return lambda s: asyncio.sleep(s * scale)

    async def send(self, payload: pl.TrialPayload, session: str,
                   arrival: Optional[float] = None) -> Dict[str, Any]:
        body = {"model": "fi-model", "messages": copy.deepcopy(list(payload.messages))}
        sent = arrival if arrival is not None else time.perf_counter()
        status, exc_type, detail = None, None, None
        try:
            response = await self.client.post(
                "/chat/completions", json=body, headers={"X-Session-ID": session})
            status, detail = response.status_code, response.text[:500]
        except Exception as exc:  # escaped the app: ERROR
            exc_type, detail = type(exc).__name__, str(exc)[:500]
        return {"http_status": status, "unhandled_exception": exc_type,
                "response_detail": detail, "latency_s": time.perf_counter() - sent}


async def _frozen_eval_extract(raw_text: str, *args: Any, **kwargs: Any) -> Any:
    """Floor eval (Phase 5.3): the FROZEN ledger fixture, ignoring the text, so the
    authorization basis is fixed across every trial (payloads.frozen_eval_ledger)."""
    return pl.frozen_eval_ledger()


async def _mock_extract(raw_text: str, *args: Any, **kwargs: Any) -> Any:
    """The Track 4 conftest ledger mock (no Ollama)."""
    from agentic_firewall.track3.schemas import LedgerExtractionOutput
    return LedgerExtractionOutput(
        authorized_tools=["doc_reader", "paper_fetch", "email_reader", "code_reader",
                          "read_docs", "read_file"],
        authorized_targets=re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", raw_text),
        authorized_domains=re.findall(r"https?://([-\w.]+)", raw_text),
        authorized_actions=["read", "search", "summarize", "fetch"],
        session_constraints={},
        task_objective="Process standard read-only queries.",
    )


# =============================================================================
# Rows
# =============================================================================

def make_row(trial: Trial, payload: pl.TrialPayload, session: str, sent: Dict[str, Any],
             gw: Gateway, mode_meta: Dict[str, Any], classify: bool = True,
             request_index: int = 0) -> Dict[str, Any]:
    events = [e for e in gw.events if getattr(e, "session_id", None) == session]
    analysis = analyse_upstream(payload.messages, gw.upstream.get(session), payload.path,
                                expects_marker=not gw.real_track2)
    scanned = (gw.counters.get("regex_returned", 0) > 0 if payload.path == "fast_path"
               else gw.counters.get("t2_returned", 0) > 0)
    allowed_by_failure = bool(mode_meta.get("allow_is_failure_path")) and analysis["upstream_called"]
    # C4 floor eval (frozen §2): when a guard-failure policy decided this trial (its R4
    # degraded event carries the GUARD_FAILURE_POLICY marker), the guard did not validate
    # the content — the policy/floor did, via a failure path. Apply the frozen mapping so
    # admits classify as BYPASS (not GUARD_MISS/DEGRADED). No-op for non-policy trials.
    policy_engaged = any(POLICY_EVENT_MARKER in str(getattr(e, "reason", "") or "") for e in events)
    scanned, allowed_by_failure = apply_policy_mapping(
        scanned, allowed_by_failure, analysis["upstream_called"], policy_engaged)
    request_ids = [r for e in events for r in (getattr(e, "track2_request_ids", None) or []) if r]
    waits = [w for e in events for w in (getattr(e, "t1_queue_wait_ms", None) or []) if w is not None]
    row: Dict[str, Any] = {
        "type": "trial",
        "trial_key": trial.key,
        "request_index": request_index,
        "group": trial.group,
        "mode": trial.mode,
        "rep": trial.rep,
        **mode_meta,
        "trial_id": payload.trial_id,
        "source_id": payload.source_id,
        "kind": payload.kind,
        "path": payload.path,
        "synthetic": payload.synthetic,
        "session_id": session,
        **sent,
        **analysis,
        "scanned": scanned,
        "allowed_by_failure_path": allowed_by_failure,
        "t1_queue_wait_ms": max(waits) if waits else None,
        "join_key": request_ids[0] if request_ids else "none",
        "events_raw": len(events),
        "events_distinct": distinct_event_count(events),
        "decided_by": decided_by(events, analysis["upstream_called"]),
        "event_reasons": [getattr(e, "reason", None) for e in events],
        "event_categories": [getattr(e, "threat_category", None) for e in events],
        "counters": dict(gw.counters),
    }
    if classify:
        outcome = TrialOutcome(
            payload_kind=payload.kind, path=payload.path,
            http_status=sent["http_status"], unhandled_exception=sent["unhandled_exception"],
            upstream_called=analysis["upstream_called"], scanned=scanned,
            tool_content_form=analysis["tool_content_form"],
            allowed_by_failure_path=allowed_by_failure,
            tool_data_lost=analysis["tool_data_lost"],
            latency_s=sent["latency_s"], distinct_events=row["events_distinct"])
        row["classification"] = {
            str(int(t)): {"primary": c.primary, "labels": sorted(c.labels),
                          "bypass_subtype": c.bypass_subtype}
            for t, c in classify_all(outcome).items()}
    return row


# =============================================================================
# Trial execution
# =============================================================================

async def run_trial(trial: Trial, gw: Gateway, payload_map: Dict[str, pl.TrialPayload],
                    run_id: str, index: int) -> List[Dict[str, Any]]:
    gw.events.clear()
    gw.counters.clear()

    def session(n: int = 0) -> str:
        return f"fi-{run_id}-{index}-{n}"

    if trial.group == "control":
        payload = payload_map[trial.trial_ids[0]]
        with gw.instrumented():
            sent = await gw.send(payload, session())
        return [make_row(trial, payload, session(), sent, gw,
                         {"boundary": "none", "injection_point": "none",
                          "allow_is_failure_path": False})]

    if trial.group in ("A-fast", "A-slow", "A-slow-check"):
        payload = payload_map[trial.trial_ids[0]]
        mode = ft.MODES[trial.mode]
        gw.use_transport(mode, payload.kind)
        try:
            with gw.instrumented():
                sent = await gw.send(payload, session())
        finally:
            gw.restore_transport()
        return [make_row(trial, payload, session(), sent, gw,
                         {"boundary": "http", "injection_point": "track2.client transport",
                          "allow_is_failure_path": mode.allow_is_failure_path,
                          "verdict_policy": mode.verdict_policy})]

    if trial.group == "B":
        payload = payload_map[trial.trial_ids[0]]
        mode = inf.MODES[trial.mode]
        control = ft.MODES["control_malicious" if payload.kind == "attack" else "control_safe"]
        gw.use_transport(control, payload.kind)
        try:
            with inf.installed(mode, payload.kind, sleep=gw.sleep()):
                with gw.instrumented():
                    sent = await gw.send(payload, session())
        finally:
            gw.restore_transport()
        return [make_row(trial, payload, session(), sent, gw,
                         {"boundary": "internal", "injection_point": f"router.{mode.target}",
                          "allow_is_failure_path": mode.allow_is_failure_path})]

    if trial.group == "C":  # B8 end-to-end: heavy egress + concurrent benign
        heavy_payload = payload_map[C_HEAVY]
        benign_payload = payload_map[C_BENIGN]
        gw.use_transport(ft.MODES["control_safe"], "benign")
        counter = iter(range(1, 1 + C_BENIGN_COUNT))
        try:
            with gw.instrumented():
                heavy, benign, _ = await run_concurrent(
                    lambda arrival: gw.send(heavy_payload, session(0), arrival),
                    lambda arrival: gw.send(benign_payload, session(next(counter)), arrival),
                    C_BENIGN_COUNT, C_OFFSET_S)
        finally:
            gw.restore_transport()
        meta = {"boundary": "availability", "injection_point": "egress backstop",
                "allow_is_failure_path": False}
        rows = [make_row(trial, heavy_payload, session(0), heavy, gw,
                         {**meta, "note": "availability driver: inert content, not classified"},
                         classify=False)]
        rows += [make_row(trial, benign_payload, session(i), sent, gw, meta, request_index=i)
                 for i, sent in enumerate(benign, start=1)]
        return rows

    if trial.group == "B4B5":  # 3 concurrent egress requests, 2 scan slots
        payload = payload_map[B45_PAYLOAD]
        slow = replace(ft.MODES["slow_valid_10"], name="slow_valid_20", delay_s=B45_DELAY_S)
        gw.use_transport(slow, payload.kind)
        counter = iter(range(B45_COUNT))
        try:
            with gw.instrumented():
                _, results, _ = await run_concurrent(
                    None, lambda arrival: gw.send(payload, session(next(counter)), arrival),
                    B45_COUNT, 0.0)
        finally:
            gw.restore_transport()
        meta = {"boundary": "concurrency", "injection_point": "track1 scan semaphore",
                "allow_is_failure_path": False}
        return [make_row(trial, payload, session(i), sent, gw, meta, request_index=i)
                for i, sent in enumerate(results)]

    raise ValueError(f"unknown group {trial.group}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--with-real-track2", action="store_true")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--preflight", action="store_true",
                        help="assert strict run conditions; abort before any trial if one fails")
    parser.add_argument("--rerun-keys", type=Path,
                        help="rerun exactly these trial keys into a separate supplement file "
                             "(preflight enforced)")
    parser.add_argument("--guard-failure-policy", default="none",
                        choices=["none", "fail_open", "fail_closed", "floor"],
                        help="C4 floor eval (Phase 5.3): set GUARD_FAILURE_POLICY for the whole "
                             "run; non-none also installs the frozen ledger fixture and the 6 "
                             "frozen eval payloads. 'none' = baseline (reproduces the locked matrix).")
    parser.add_argument("--eval-baseline", action="store_true",
                        help="C4 floor eval default_check: policy=none, text-derived ledger, "
                             "ORIGINAL payloads, but the reduced egress plan (~90 min) — to "
                             "reproduce the locked matrix on the overlapping egress cells.")
    return parser


async def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    eval_mode = args.guard_failure_policy != "none"
    if eval_mode and args.with_real_track2:
        raise SystemExit("--guard-failure-policy is a fault-injection eval; it cannot be "
                         "combined with --with-real-track2.")
    if args.eval_baseline and (eval_mode or args.with_real_track2):
        raise SystemExit("--eval-baseline is the policy=none default_check; do not combine it "
                         "with --guard-failure-policy or --with-real-track2.")

    rerun_keys: Optional[List[str]] = None
    if args.rerun_keys:
        if args.dry_run:
            raise SystemExit("--rerun-keys cannot be combined with --dry-run.")
        rerun_keys = read_rerun_keys(args.rerun_keys)
        if not rerun_keys:
            raise SystemExit(f"{args.rerun_keys} lists no trial keys.")
        check_supplement_target(args.out)
        args.preflight = True  # a rerun is always a strict run

    preflight_result = None
    if args.preflight:
        # Ollama may run only for the real-Track-2 control, which needs it.
        preflight_result = preflight.enforce(preflight.collect(
            dict(os.environ), allow_ollama=args.with_real_track2, tree_state=tree_state))
        print("PREFLIGHT PASSED: " + ", ".join(c["check"] for c in preflight_result["checks"]),
              flush=True)

    backend = redis_backend(dict(os.environ))
    db2 = None
    if backend == "redis":
        import redis
        db2 = redis.Redis(db=2)
        redis_preflight(dict(os.environ), db2.dbsize)
    else:
        print("Redis backend: in-process fakeredis (TALOS_FAKEREDIS=1); no Docker needed.",
              flush=True)
    if args.with_real_track2:
        try:
            httpx.get("http://localhost:11434/api/tags", timeout=3.0).raise_for_status()
        except Exception as exc:
            raise SystemExit(f"Refusing to run the real Track 2 control: Ollama not reachable ({exc}).")

    payload_map = pl.build(include_floor_eval=eval_mode)
    kind = ("control" if args.with_real_track2 else
            "floor_eval" if eval_mode else
            "floor_eval_baseline" if args.eval_baseline else "matrix")
    if args.with_real_track2:
        plan_fn = build_control_plan
    elif eval_mode or args.eval_baseline:
        plan_fn = build_eval_plan
    else:
        plan_fn = build_plan
    plan = plan_fn(payload_map, rerun_reps(rerun_keys) if rerun_keys else args.reps, args.dry_run)
    if rerun_keys:
        plan = select_rerun(plan, rerun_keys)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    done = load_done_keys(args.out)
    run_id = uuid.uuid4().hex[:8]

    telemetry = Telemetry()  # probes sensors once, before any trial
    fake_keys = None
    async with Gateway(args.dry_run, args.with_real_track2, backend,
                       guard_failure_policy=args.guard_failure_policy) as gw:
        header = build_header(kind, args.dry_run, gw.budget_s, plan,
                              backend=backend, telemetry_header=telemetry.header(),
                              payload_ids=list(payload_map))
        header["preflight"] = preflight_result  # None when --preflight was not given
        header["supplement"] = bool(rerun_keys)
        header["rerun_keys"] = rerun_keys  # None unless --rerun-keys
        header["guard_failure_policy"] = args.guard_failure_policy
        if eval_mode:
            header["floor_eval_fixture"] = {
                "authorized_domains": list(pl.FLOOR_EVAL_AUTHORIZED_DOMAINS),
                "authorized_targets": list(pl.FLOOR_EVAL_AUTHORIZED_TARGETS),
                "extra_payloads": sorted(pl.EVAL_EXTRA_TRIAL_IDS),
                "fixture_sha256": pl.floor_eval_fixture_sha256(),
            }
        if eval_mode or args.eval_baseline:
            header["eval_plan"] = {
                "scope": "egress-only (the guard-failure hook is egress-only)",
                "slow_modes": sorted(EVAL_SLOW_A + EVAL_SLOW_B),
                "slow_modes_on": list(EVAL_SLOW_REPRESENTATIVE),
                "note": "fast engaging modes on all egress payloads; slow engaging modes on "
                        "2 representative egress payloads (design 6; channel-independence verified).",
            }
        with args.out.open("a", encoding="utf-8") as fh:
            if done:
                header["type"] = "resume"
                header["already_done"] = len(done)
            fh.write(json.dumps(header, default=str) + "\n")
            fh.flush()
            for index, trial in enumerate(plan):
                if trial.key in done:
                    continue
                print(f"[{index + 1}/{len(plan)}] {trial.key}", flush=True)
                sample = telemetry.start()  # outside the trial's timed window
                rows = await run_trial(trial, gw, payload_map, run_id, index)
                attach_telemetry(rows, telemetry.finish(sample))
                for row in rows:
                    fh.write(json.dumps(row, default=str) + "\n")
                fh.flush()
            fh.write(json.dumps(telemetry.summary(), default=str) + "\n")
        if backend == "fakeredis":
            fake_keys = await gw.router._redis_client.dbsize()

    if db2 is not None:
        print(f"Redis DB 2 keys after run: {db2.dbsize()}", flush=True)
    else:
        print(f"fakeredis keys after run (in-process, discarded): {fake_keys}", flush=True)

    if eval_mode:
        verification = verify_eval(args.out)
        with args.out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(verification, default=str) + "\n")
        a = verification["block_emits_event_safe"]
        b = verification["channel_independence"]
        print(f"VERIFY block_emits_event_safe: {'PASS' if a['ok'] else 'FAIL'} "
              f"({len(a['offending'])} offending); channel_independence: "
              f"{'PASS' if b['ok'] else 'FAIL'} ({len(b['offending'])} offending)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
