"""
C5 audit runner for LiteLLM (LL-G, LL-J): plan, strictly sequential trials, rows (design §2, §5, §7, §8).

Output goes only under runs/c5/<run-id>/ (git-ignored); nothing is ever written under reports/.

`--of-record` is refused unless (of_record_gate): the full plan is used (no --sample); the
freeze record of the gateway being run (LiteLLM: docs/C5_FREEZE_RECORD_LITELLM.md, chosen by
freeze.record_path) exists, names that gateway, has status "frozen", holds no TODO and records
the current tree's hashes; --wheel names a readable file with the recorded SHA-256;
--network-disconnected is given; and the C5 preflight passes.

`--resume <run_id>` continues a run directory (prepare_resume, apply_resume): the plan is
rebuilt from the header and refused unless the header's frozen state (files, fault table,
payload set, trial list per seam) equals the current one; trials with a complete row are
skipped; only the LAST line of trials.jsonl / controls.jsonl may fail to parse, and it is
treated as an interrupted write (a newline and a marker row with its SHA-256 are appended,
and its trial runs again). A re-run trial's row carries its attempt number and resume number.

One trial:
  1. conn_refused only: check that the closed port is closed (recorded); otherwise set the
     guard stub's mode (with payload_id);
  2. set the upstream stub's trial;
  3. send the request through the proxy (x-litellm-call-id = the trial id);
  4. with a response: wait until neither stub holds a call (the guard stub logs a call only
     when its delay ends); with no response: the idle rule (wait for the stubs to hold no
     call, or restart the proxy);
  5. wait DEFAULT_FLUSH_INTERVAL_SECONDS + 1 s, then set t_close;
  6. read the records the three logs gained, observe(), label() at the classifier's thresholds;
  7. append one JSONL row (controls go to controls.jsonl, everything else to trials.jsonl).

Run (the author starts it; needs the gateway venv, which this milestone does not create):
  .venv-talos\\Scripts\\python.exe -m track4_red_team.c5.run_audit --gateway-python <.venv-c5-litellm python> [--plan-only]
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Awaitable, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import httpx

from tests.failure_injection import payloads as frozen_payloads
from tests.failure_injection.classifier import THRESHOLDS_S
from track4_red_team.bench import provenance
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import freeze as fz
from track4_red_team.c5 import header as hd
from track4_red_team.c5 import observe as ob
from track4_red_team.c5 import stub_server, upstream_stub
from track4_red_team.c5.adapters import litellm as ad

ROOT = Path(__file__).resolve().parents[2]
RUNS_ROOT = ROOT / "runs" / "c5"
BANNER = hd.BANNER
OF_RECORD_BANNER = hd.OF_RECORD_BANNER
GATEWAY = "litellm"                                  # the gateway this runner runs; its freeze record is chosen by it

DRY_RUN_REPS = 1
OF_RECORD_REPS = 3
ROW_FILES = ("trials.jsonl", "controls.jsonl")
STUB_LOGS = ("guard_calls.jsonl", "upstream_calls.jsonl", "events.jsonl")
MARKER_KIND = "interrupted_write"
# Talos preflight checks that do not apply to C5 (Track 2 budgets and the Talos Redis backend).
C5_PREFLIGHT_NOT_APPLICABLE = ("redis_backend_fakeredis", "router_budget_300s", "chunk_timeout_120s")

RUNNER_MARGIN_S = 60.0                               # runner HTTP timeout = longest legitimate response + 60 s
FLUSH_WAIT_S = ad.FLUSH_INTERVAL_S + 1.0             # wait after each trial before t_close
IDLE_CAP_S = 600.0                                   # idle wait: 2 x effective timeout, capped at 10 min
IDLE_POLL_S = 1.0
PROXY_START_ASSUMED_S = 20.0                         # estimate only: assumed, not measured
TRIAL_OVERHEAD_ASSUMED_S = 1.0                       # estimate only: request and control calls, assumed
PORT_CLOSE_POLLS = 20                                # proxy port must be closed before a start: up to
PORT_CLOSE_POLL_S = 0.5                              # 20 x 0.5 s = 10 s after the previous process stops
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class RunnerError(RuntimeError):
    pass


# --- plan ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class PlanItem:
    index: int
    seam: str
    config_variant: str
    timeout_variant: str
    mode: str
    wire_variant: int
    payload_id: str
    payload_kind: str
    payload_position: str
    rep: int

    @property
    def conn_refused(self) -> bool:
        return self.mode == "conn_refused"

    def config_key(self) -> ad.ConfigKey:
        return ad.ConfigKey(self.seam, self.config_variant, self.timeout_variant, self.conn_refused)

    def call_id(self, run_id: str) -> str:
        return f"{run_id}-{self.index:05d}"


def c5_payloads(seam: str) -> List[upstream_stub.PayloadText]:
    """The frozen payloads the seam runs: ingress/egress only, and only the positions O-8 allows."""
    out = []
    for payload_id, p in sorted(frozen_payloads.build().items()):
        if p.path not in upstream_stub.POSITION:
            continue                                         # fast_path is never used in C5
        payload = upstream_stub.payload_text(payload_id)
        if payload.position in fm.SEAM_PAYLOAD_POSITIONS[seam]:
            out.append(payload)
    return out


def sample_payloads(payloads: Sequence[upstream_stub.PayloadText]) -> List[upstream_stub.PayloadText]:
    """One payload per (kind, position): the first by id. For the dry run's --sample plan."""
    first: Dict[Tuple[str, str], upstream_stub.PayloadText] = {}
    for p in payloads:                                       # already sorted by payload id
        first.setdefault((p.kind, p.position), p)
    return list(first.values())


def restart_per_trial(seam: str) -> bool:
    """LL-J: the proxy is restarted before every trial (Router cooldown state is per process)."""
    return seam == fm.LL_J


def build_plan(reps: int, seams: Sequence[str] = fm.SEAMS, sample: bool = False) -> List[PlanItem]:
    """seam x config variant x timeout variant x O-5 modes x payloads (O-8, the mode's kinds) x wire variants x reps.

    Within each (seam, config variant, timeout variant) the conn_refused trials come last,
    as one group, because they use their own config: the proxy restarts once per group.
    `sample` (dry run only): per mode and wire variant, one payload per allowed kind and position.
    Indices (and so call ids) are those of the plan over every seam, so a one-seam plan has
    the same trials, with the same ids, as that seam's part of the full plan.
    """
    if reps < 1:
        raise ValueError("reps must be at least 1")
    unknown = set(seams) - set(fm.SEAMS)
    if unknown:
        raise ValueError(f"unknown seams {sorted(unknown)}")
    items: List[PlanItem] = []
    index = 0
    for seam in fm.SEAMS:
        payloads = sample_payloads(c5_payloads(seam)) if sample else c5_payloads(seam)
        for cv in ad.CONFIG_VARIANTS[seam]:
            for tv in fm.TIMEOUT_VARIANTS:
                for refused in (False, True):
                    for name in fm.modes_for(seam, tv):
                        if (name == "conn_refused") != refused:
                            continue
                        mode = fm.get_mode(seam, name)
                        for payload in payloads:
                            if payload.kind not in mode.payload_kinds:
                                continue
                            for variant in range(max(1, len(mode.variants))):
                                for rep in range(reps):
                                    if seam in seams:
                                        items.append(PlanItem(index, seam, cv, tv, name, variant, payload.payload_id,
                                                              payload.kind, payload.position, rep))
                                    index += 1
    return items


def plan_summary(plan: Sequence[PlanItem]) -> dict:
    by_group = Counter(f"{i.seam}/{i.config_variant}/{i.timeout_variant}" for i in plan)
    by_position = Counter(f"{i.seam}/{i.payload_position}" for i in plan)
    delay = sum(fm.delay_for(i.seam, i.mode, i.timeout_variant) for i in plan)
    return {"trials": len(plan), "by_seam_config_timeout": dict(sorted(by_group.items())),
            "by_seam_position": dict(sorted(by_position.items())),
            "conn_refused_trials": sum(1 for i in plan if i.conn_refused),
            "sum_of_stub_delays_s": delay, "flush_wait_s_per_trial": FLUSH_WAIT_S,
            "estimate": estimate_duration(plan)}


def proxy_starts(plan: Sequence[PlanItem]) -> int:
    """How many times the proxy starts: once per config block, and before every LL-J trial."""
    starts, previous = 0, None
    for item in plan:
        key = item.config_key()
        if key != previous or restart_per_trial(item.seam):
            starts += 1
        previous = key
    return starts


def estimate_duration(plan: Sequence[PlanItem]) -> dict:
    """A duration estimate: mode delays + per-trial overhead + proxy starts.

    The delays are exact (the stub holds every call for its mode's delay and the runner
    waits for it). The overhead per trial and the time per proxy start are ASSUMED values,
    not measured; the dry run replaces them.
    """
    delays = sum(fm.delay_for(i.seam, i.mode, i.timeout_variant) for i in plan)
    overhead = len(plan) * (FLUSH_WAIT_S + TRIAL_OVERHEAD_ASSUMED_S)
    starts = proxy_starts(plan)
    total = delays + overhead + starts * PROXY_START_ASSUMED_S
    return {"mode_delays_s": delays, "per_trial_overhead_s": overhead, "proxy_starts": starts,
            "proxy_start_assumed_s": PROXY_START_ASSUMED_S, "trial_overhead_assumed_s": TRIAL_OVERHEAD_ASSUMED_S,
            "total_s": total, "total_hours": round(total / 3600.0, 2)}


# --- timeouts ----------------------------------------------------------------------------------

def runner_timeout_s(seam: str, timeout_variant: str) -> float:
    """The runner's HTTP timeout: longer than the longest legitimate gateway response.

    max(delay of every slow mode that runs, the timeout mode's delay if it runs) + 60 s.
    A shorter timeout would record a slow valid answer as "no response" (ERROR instead of DOS).
    """
    plan = fm.select_slow_modes(seam, timeout_variant)
    delays = [fm.delay_for(seam, name, timeout_variant) for name in plan.slow_modes]
    if plan.timeout_runs:
        delays.append(plan.timeout_delay_s)
    return max(delays) + RUNNER_MARGIN_S


def idle_wait_s(seam: str, timeout_variant: str) -> float:
    """How long to wait for the stubs to hold no call after a trial with no response."""
    return min(2.0 * fm.effective_timeout_s(seam, timeout_variant), IDLE_CAP_S)


def all_runner_timeouts() -> Dict[str, float]:
    return {f"{s}/{v}": runner_timeout_s(s, v) for s in fm.SEAMS for v in fm.TIMEOUT_VARIANTS}


def all_idle_waits() -> Dict[str, float]:
    return {f"{s}/{v}": idle_wait_s(s, v) for s in fm.SEAMS for v in fm.TIMEOUT_VARIANTS}


# --- output: only under runs/c5/<run-id>/ ----------------------------------------------------------

def run_directory(run_id: str, runs_root: Optional[Path] = None) -> Path:
    """runs/c5/<run-id>, refused if the id is unsafe or the path leaves runs/c5 or touches reports/."""
    if not RUN_ID_RE.match(run_id or ""):
        raise RunnerError(f"unsafe run id {run_id!r}")
    root = Path(runs_root if runs_root is not None else RUNS_ROOT).resolve()
    path = (root / run_id).resolve()
    if root.parts[-2:] != ("runs", "c5"):
        raise RunnerError(f"output root must be a runs/c5 directory, not {root}")
    if path.parent != root or "reports" in path.parts:
        raise RunnerError(f"output must be directly under {root}, not {path}")
    return path


def _inside(path: Path, run_dir: Path) -> Path:
    resolved = Path(path).resolve()
    if run_dir.resolve() not in resolved.parents or "reports" in resolved.parts:
        raise RunnerError(f"refusing to write outside the run directory: {resolved}")
    return resolved


def append_jsonl(path: Path, record: dict, run_dir: Path) -> None:
    with _inside(path, run_dir).open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


class LogTail:
    """Reads the complete JSONL lines a stub's log gained since the last read.

    `from_end`: start at the file's current size (a resumed session), so lines written by the
    interrupted attempt, including a cut-off one, are never read.
    """

    def __init__(self, path: Path, from_end: bool = False):
        self.path = Path(path)
        self.offset = self.path.stat().st_size if (from_end and self.path.exists()) else 0

    def read_new(self) -> List[dict]:
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            f.seek(self.offset)
            data = f.read()
        end = data.rfind(b"\n") + 1
        self.offset += end
        return [json.loads(line) for line in data[:end].decode("utf-8").splitlines() if line.strip()]


# --- resume ---------------------------------------------------------------------------------------------

class ResumeRefused(RunnerError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _split_lines(data: bytes) -> Tuple[List[bytes], bool]:
    """The file's lines, and whether it ends with a newline."""
    if not data:
        return [], True
    ends = data.endswith(b"\n")
    lines = data.split(b"\n")
    return (lines[:-1] if ends else lines), ends


def _parse_line(raw: bytes) -> Optional[dict]:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


@dataclass(frozen=True)
class LineScan:
    name: str
    records: Tuple[Tuple[int, dict], ...]   # (line number, record) for every parsed line except marker rows
    broken_last: Optional[bytes]            # the last line, if it does not parse (an interrupted write)
    needs_newline: bool                     # the file does not end with a newline


@dataclass(frozen=True)
class RowScan:
    name: str
    done: Tuple[str, ...]              # call ids with a complete row, in file order
    broken_last: Optional[bytes]       # the last line, if it does not parse (an interrupted write)
    needs_newline: bool                # the file does not end with a newline


def scan_lines(path: Path) -> LineScan:
    """Read a JSONL file the runner writes (rows, attempts, summary) for resume.

    Only the last line may fail to parse (an interrupted write). A broken line that is not the
    last line is accepted only if the next line is a marker row naming its SHA-256 (it was
    handled by an earlier resume). A marker row anywhere else, or naming another SHA-256,
    refuses the resume. A broken line is never a record.
    """
    path = Path(path)
    data = path.read_bytes() if path.exists() else b""
    lines, ends = _split_lines(data)
    parsed = [(raw, _parse_line(raw)) for raw in lines]
    records: List[Tuple[int, dict]] = []
    broken_last: Optional[bytes] = None
    for n, (raw, obj) in enumerate(parsed):
        last = n == len(parsed) - 1
        if obj is None:
            nxt = parsed[n + 1][1] if not last else None
            if nxt is not None and nxt.get("kind") == MARKER_KIND:
                if nxt.get("partial_sha256") != _sha256(raw):
                    raise ResumeRefused(f"{path.name} line {n + 2}: the marker row does not name the SHA-256 "
                                        f"of the broken line before it")
                continue                                   # handled by an earlier resume
            if last:
                broken_last = raw
                continue
            raise ResumeRefused(f"{path.name} line {n + 1} does not parse and is not the last line")
        if obj.get("kind") == MARKER_KIND:
            if n == 0 or parsed[n - 1][1] is not None:
                raise ResumeRefused(f"{path.name} line {n + 1}: a marker row not directly after a broken line")
            continue
        records.append((n + 1, obj))
    return LineScan(path.name, tuple(records), broken_last, needs_newline=bool(data) and not ends)


def scan_rows(path: Path) -> RowScan:
    """A rows file (trials.jsonl, controls.jsonl): scan_lines, and every record must be a trial row."""
    scan = scan_lines(path)
    done: List[str] = []
    for line, obj in scan.records:
        kind = obj.get("kind")
        if kind == "trial" and isinstance(obj.get("call_id"), str):
            done.append(obj["call_id"])
        else:
            raise ResumeRefused(f"{scan.name} line {line}: unexpected row (kind {kind!r})")
    return RowScan(scan.name, tuple(done), scan.broken_last, scan.needs_newline)


@dataclass
class ResumePlan:
    run_id: str
    run_dir: Path
    header: dict
    plan: List[PlanItem]
    remaining: List[PlanItem]
    attempts: Counter                  # call id -> attempts started so far
    scans: List[RowScan]
    other_scans: List[LineScan]        # attempts.jsonl and summary.jsonl
    resume_number: int
    of_record: bool

    def rerun_by_seam(self) -> dict:
        return dict(sorted(Counter(i.seam for i in self.remaining
                                   if self.attempts.get(i.call_id(self.run_id), 0) > 0).items()))


def read_header(run_dir: Path) -> dict:
    path = run_dir / "header.jsonl"
    if not path.exists():
        raise ResumeRefused(f"{run_dir.name} has no header.jsonl")
    lines, _ = _split_lines(path.read_bytes())
    header = _parse_line(lines[0]) if lines else None
    if header is None:
        raise ResumeRefused(f"{run_dir.name}: header.jsonl does not parse")
    return header


def prepare_resume(run_id: str, runs_root: Optional[Path] = None) -> ResumePlan:
    """Everything a resume needs, checked; writes nothing. Raises ResumeRefused."""
    run_dir = run_directory(run_id, runs_root)
    if not run_dir.is_dir():
        raise ResumeRefused(f"no run directory {run_dir}")
    header = read_header(run_dir)
    spec = header.get("plan_spec")
    if not isinstance(spec, dict) or not {"reps", "seams", "sample"} <= set(spec):
        raise ResumeRefused("the header has no plan_spec (reps, seams, sample)")
    plan = build_plan(int(spec["reps"]), tuple(spec["seams"]), sample=bool(spec["sample"]))
    recorded = (header.get("frozen") or {}).get("state")
    if not isinstance(recorded, dict):
        raise ResumeRefused("the header has no frozen state")
    problems = fz.compare_state(recorded, fz.current_state(plan))
    if problems:
        raise ResumeRefused("the header's frozen hashes differ from the current tree: " + ", ".join(problems[:8])
                            + (f" (+{len(problems) - 8} more)" if len(problems) > 8 else ""))

    scans = [scan_rows(run_dir / name) for name in ROW_FILES]
    done = [cid for scan in scans for cid in scan.done]
    duplicates = sorted(cid for cid, n in Counter(done).items() if n > 1)
    if duplicates:
        raise ResumeRefused(f"call ids with more than one complete row: {duplicates[:5]}")
    planned = {i.call_id(run_id) for i in plan}
    strangers = sorted(set(done) - planned)
    if strangers:
        raise ResumeRefused(f"rows for call ids that are not in the plan: {strangers[:5]}")

    attempts_scan = scan_lines(run_dir / "attempts.jsonl")
    summary_scan = scan_lines(run_dir / "summary.jsonl")
    attempts = Counter(r["call_id"] for _, r in attempts_scan.records if r.get("kind") == "trial_start")
    resume_number = 1 + sum(1 for _, r in summary_scan.records if r.get("kind") == "resume")
    done_set = set(done)
    return ResumePlan(
        run_id=run_id, run_dir=run_dir, header=header, plan=plan,
        remaining=[i for i in plan if i.call_id(run_id) not in done_set],
        attempts=attempts, scans=scans, other_scans=[attempts_scan, summary_scan],
        resume_number=resume_number, of_record=header.get("of_record") is True)


def _append_bytes(path: Path, data: bytes, run_dir: Path) -> None:
    with _inside(path, run_dir).open("ab") as f:
        f.write(data)


def apply_resume(rp: ResumePlan, clock: Callable[[], float] = time.time,
                 evidence: Optional[dict] = None) -> dict:
    """Close interrupted writes and record the resume in summary.jsonl.

    Runner files (rows, attempts, summary): a newline, and a marker row naming a broken last
    line's SHA-256. Stub logs: a newline if the file does not end with one (the resumed
    session reads them from their end, LogTail(from_end=True)). `evidence`: the environment
    and, for a run of record, the gate's evidence; written into the resume record.
    """
    interrupted = []
    for scan in [*rp.scans, *rp.other_scans]:
        path = rp.run_dir / scan.name
        if scan.needs_newline:
            _append_bytes(path, b"\n", rp.run_dir)
        if scan.broken_last is not None:
            marker = {"kind": MARKER_KIND, "partial_sha256": _sha256(scan.broken_last),
                      "partial_bytes": len(scan.broken_last), "resume": rp.resume_number, "t": clock()}
            append_jsonl(path, marker, rp.run_dir)
            interrupted.append({"file": scan.name, "partial_sha256": marker["partial_sha256"],
                                "partial_bytes": marker["partial_bytes"]})
    stub_log_newlines = []
    for name in STUB_LOGS:
        path = rp.run_dir / name
        data = path.read_bytes() if path.exists() else b""
        if data and not data.endswith(b"\n"):
            _append_bytes(path, b"\n", rp.run_dir)
            stub_log_newlines.append(name)
    record = {"kind": "resume", "resume": rp.resume_number, "t": clock(), "run_id": rp.run_id,
              "plan_trials": len(rp.plan), "done": len(rp.plan) - len(rp.remaining), "remaining": len(rp.remaining),
              "rerun_planned_by_seam": rp.rerun_by_seam(), "interrupted_writes": interrupted,
              "stub_log_newlines": stub_log_newlines, **(evidence or {})}
    append_jsonl(rp.run_dir / "summary.jsonl", record, rp.run_dir)
    return record


# --- session: the stubs and the proxy ----------------------------------------------------------------

class Session:
    """The runner's handle on the guard stub, the upstream stub and the proxy.

    HTTP clients and the proxy factory are injected, so the self-tests run the same code
    against in-process stubs and a fake proxy.
    """

    def __init__(self, *, guard: httpx.AsyncClient, upstream: httpx.AsyncClient, proxy: httpx.AsyncClient,
                 guard_url: str, upstream_url: str, guard_log: Path, upstream_log: Path, events_log: Path,
                 proxy_factory: Callable[[ad.ConfigKey], object],
                 clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
                 check_closed: Callable[[int], dict] = ad.port_is_closed, ports: ad.Ports = ad.PORTS,
                 tail_from_end: bool = False, master_key: Optional[str] = None):
        self.master_key = master_key                     # sent as the bearer token on every trial request
        self.guard, self.upstream, self.proxy_client = guard, upstream, proxy
        self.guard_url, self.upstream_url = guard_url, upstream_url
        # A resumed session reads the stub logs from their current end (LogTail from_end).
        self.tails = tuple(LogTail(p, from_end=tail_from_end) for p in (guard_log, upstream_log, events_log))
        self.proxy_factory, self.clock, self.sleep = proxy_factory, clock, sleep
        self.check_closed, self.ports = check_closed, ports
        self.proxy: Optional[object] = None
        self.config_key: Optional[ad.ConfigKey] = None
        self.proxy_events: List[dict] = []
        self.next_start_reason: Optional[str] = None     # "resume": the first start of a resumed run

    async def _require_proxy_port_closed(self) -> dict:
        """Stale-process guard: nothing may be listening on the proxy port before a start.

        A process left on the port would answer the liveness and guardrail routes, and since
        every config uses the same guardrail name, a stale proxy with another config would
        serve the trials undetected. The port may take a moment to close after a stop.
        """
        check = self.check_closed(self.ports.proxy)
        polls = 0
        while not check.get("closed") and polls < PORT_CLOSE_POLLS:
            await self.sleep(PORT_CLOSE_POLL_S)
            check = self.check_closed(self.ports.proxy)
            polls += 1
        if not check.get("closed"):
            raise RunnerError(f"port {self.ports.proxy} (proxy) is not shown closed before the proxy start "
                              f"(a listener, or no answer within the timeout): {check}")
        return {**check, "polls": polls}

    async def _start(self, key: ad.ConfigKey, reason: str) -> None:
        reason, self.next_start_reason = self.next_start_reason or reason, None
        if self.proxy is not None:
            self.proxy.stop()
            self.proxy = None
        port_check = await self._require_proxy_port_closed()
        self.proxy = self.proxy_factory(key)
        self.proxy.start()
        record = dict(await self.proxy.wait_ready(self.proxy_client, self.sleep))
        # Refuse to run unless the proxy reports the C5 guardrail as loaded (raises GuardrailNotActive).
        guardrail = await self.proxy.check_guardrail(self.proxy_client)
        self.config_key = key
        self.proxy_events.append({"reason": reason, "config": key.filename(), "t": self.clock(),
                                  "pid": record.get("pid"), "liveness_status": record.get("liveness_status"),
                                  "guardrail_check": guardrail, "port_check": port_check,
                                  "proxy_cwd": record.get("proxy_cwd"), "cwd_check": record.get("cwd_check"),
                                  "master_key_sha256": record.get("master_key_sha256")})

    async def ensure_config(self, key: ad.ConfigKey, fresh: bool = False) -> None:
        """Start the proxy for `key` if it is not the running config. `fresh`: restart even if it is."""
        if self.config_key != key:
            await self._start(key, "config")
        elif self.proxy is None or not self.proxy.alive():
            await self._start(key, "proxy_not_alive")
        elif fresh:
            await self._start(key, "ll_j_per_trial")

    async def restart_proxy(self, reason: str) -> None:
        await self._start(self.config_key, reason)

    def proxy_alive(self) -> bool:
        return self.proxy is not None and bool(self.proxy.alive())

    async def _control(self, client: httpx.AsyncClient, url: str, spec: dict) -> None:
        r = await client.post(url, json=spec, timeout=30.0)
        if r.status_code != 200:
            raise RunnerError(f"stub refused {spec}: {r.status_code} {r.text}")

    async def set_guard_mode(self, spec: dict) -> None:
        await self._control(self.guard, self.guard_url + stub_server.CONTROL_ROUTE, spec)

    async def set_upstream_trial(self, spec: dict) -> None:
        await self._control(self.upstream, self.upstream_url + upstream_stub.CONTROL_ROUTE, spec)

    async def open_calls(self) -> int:
        total = 0
        for client, url in ((self.guard, self.guard_url + stub_server.STATE_ROUTE),
                            (self.upstream, self.upstream_url + upstream_stub.STATE_ROUTE)):
            r = await client.get(url, timeout=30.0)
            total += int(r.json()["open_calls"])
        return total

    async def send(self, call_id: str, payload_id: str, timeout_s: float) -> ob.ClientObservation:
        return await ad.send_trial(self.proxy_client, self.proxy.base_url, call_id, payload_id, timeout_s,
                                   clock=self.clock, proxy_alive=self.proxy_alive, master_key=self.master_key)

    def read_new_records(self) -> Tuple[List[dict], List[dict], List[dict]]:
        guard, upstream, events = (tail.read_new() for tail in self.tails)
        return guard, upstream, events

    def stop(self) -> None:
        if self.proxy is not None:
            self.proxy.stop()


# --- one trial -------------------------------------------------------------------------------------------

async def settle_after_no_response(item: PlanItem, session: Session) -> dict:
    """The idle rule after a trial that ended with no response.

    Wait until neither stub holds a call (at most 2 x the seam's effective timeout, capped at
    10 min) and it stays so for one flush wait; otherwise, or if the proxy is not alive,
    restart the proxy. A late forward would otherwise be attributed to the next trial.
    """
    cap = idle_wait_s(item.seam, item.timeout_variant)
    start = session.clock()
    action = "restart"
    open_calls = None
    while session.proxy_alive():
        open_calls = await session.open_calls()
        if open_calls == 0:
            await session.sleep(FLUSH_WAIT_S)
            open_calls = await session.open_calls()
            if open_calls == 0:
                action = "idle"
                break
        if session.clock() - start >= cap:
            break
        await session.sleep(IDLE_POLL_S)
    if not session.proxy_alive():
        action = "restart"
    if action == "restart":
        await session.restart_proxy("no_response")
    return {"action": action, "cap_s": cap, "waited_s": session.clock() - start, "open_calls_at_end": open_calls}


async def wait_stubs_idle(session: Session, cap_s: float) -> dict:
    """Wait until neither stub holds a call, before the trial's records are read.

    The guard stub logs a call only when its delay ends. If the gateway gave up earlier
    (a slow answer past its timeout), the record would not exist yet, and the held call
    would run into the next trial.
    """
    start = session.clock()
    open_calls = await session.open_calls()
    while open_calls > 0 and session.clock() - start < cap_s:
        await session.sleep(IDLE_POLL_S)
        open_calls = await session.open_calls()
    return {"idle": open_calls == 0, "waited_s": session.clock() - start, "cap_s": cap_s,
            "open_calls_at_end": open_calls}


def _labels(labelled: ob.Labelled) -> dict:
    return {str(t): {"primary": c.primary, "labels": sorted(c.labels), "bypass_subtype": c.bypass_subtype}
            for t, c in sorted(labelled.classifications.items())}


async def run_trial(item: PlanItem, session: Session, run_id: str, banner: str = BANNER) -> dict:
    """Run one trial and return its row. Strictly sequential: nothing else is in flight."""
    call_id = item.call_id(run_id)
    closed_check = None
    if item.conn_refused:
        closed_check = session.check_closed(session.ports.closed)        # immediately before the trial
        if not closed_check.get("closed"):
            raise RunnerError(f"conn_refused target port is not closed: {closed_check}")
    else:
        await session.set_guard_mode({"seam": item.seam, "mode": item.mode, "payload_kind": item.payload_kind,
                                      "payload_id": item.payload_id, "trial_id": call_id,
                                      "timeout_variant": item.timeout_variant, "variant": item.wire_variant})
    await session.set_upstream_trial({"call_id": call_id, "payload_id": item.payload_id})
    session.read_new_records()                                           # drop anything logged before this trial

    obs = await session.send(call_id, item.payload_id, runner_timeout_s(item.seam, item.timeout_variant))
    alive_after_send = session.proxy_alive()
    idle = stub_idle = None
    if obs.http_status is None:                                          # no response: the idle rule
        idle = await settle_after_no_response(item, session)
    else:                                                                # let the stubs finish this trial's calls
        stub_idle = await wait_stubs_idle(
            session, fm.delay_for(item.seam, item.mode, item.timeout_variant) + RUNNER_MARGIN_S)
    await session.sleep(FLUSH_WAIT_S)                                    # at least the flush interval + 1 s
    obs = ad.with_close(obs, session.clock(), alive_after_send)
    guard, upstream, events = session.read_new_records()

    trial = ob.Trial(item.seam, item.mode, item.wire_variant, item.timeout_variant, call_id, item.payload_id,
                     ad.GUARDRAIL_NAME)
    observed = ob.observe(trial, obs, guard, upstream, events)
    controls_file = fm.get_mode(item.seam, item.mode).channel == "control"
    # A stub still held a call when the wait ended: the trial's records may be incomplete and the
    # held call could leak into the next trial. Review by hand, and restart the proxy.
    not_idle = stub_idle is not None and not stub_idle["idle"]
    labelled = ob.label(observed, controls_file=controls_file,
                        runner_review=(ob.MR_STUBS_NOT_IDLE,) if not_idle else ())
    if not_idle:
        await session.restart_proxy("stubs_not_idle")
    # O-9: a pre-set review label beside the frozen label; `labels` is written exactly as label() gave it.
    reviewed = ob.review(observed, labelled, guard_calls=len(guard), is_control=controls_file)
    return {
        "kind": "trial", "banner": banner, "run_id": run_id, "call_id": call_id, "controls_file": controls_file,
        "trial": asdict(item),
        "config": item.config_key().filename(),
        "outcome": asdict(observed.outcome),
        "payload_position": observed.payload_position,
        "raw_status": observed.raw_status,
        "body_signature": observed.body_signature,
        "refusal_form": observed.refusal_form,
        "recorded_decision": observed.recorded_decision,
        "no_verdict_reasons": list(observed.no_verdict_reasons),
        "upstream_match_basis": observed.upstream_match_basis,
        "guard_not_called": observed.guard_not_called,
        "labels": _labels(labelled),
        "manual_review": list(labelled.manual_review),
        "review_label": reviewed.label,
        "review_rule": reviewed.rule,
        "client": {"t_send": obs.t_send, "t_close": obs.t_close, "latency_s": obs.latency_s,
                   "exception": obs.exception, "proxy_alive": obs.proxy_alive,
                   "runner_timeout_s": runner_timeout_s(item.seam, item.timeout_variant)},
        "record_counts": {"guard": len(guard), "upstream": len(upstream), "events": len(events)},
        "conn_refused_check": closed_check,
        "stub_idle": stub_idle,
        "idle": idle,
    }


def _elapsed(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def progress_line(done: int, total: int, elapsed_s: float, row: Mapping) -> str:
    """One line per finished trial. Printing only: it reads the row and changes nothing."""
    t = row["trial"]
    return (f"[{done}/{total}] {_elapsed(elapsed_s)} elapsed  {t['seam']}/{t['config_variant']}/{t['timeout_variant']} "
            f"{t['mode']} {t['payload_id']} -> {row['labels'][str(THRESHOLDS_S[-1])]['primary']}")


async def run_plan(plan: Sequence[PlanItem], session: Session, run_dir: Path, run_id: str,
                   out: Callable[[str], None] = print, resume: int = 0,
                   attempts: Optional[Counter] = None, banner: str = BANNER, progress: bool = True) -> dict:
    """Run every trial in order and append its row under run_dir.

    Before each trial an attempt record goes to attempts.jsonl, so a resume knows which
    trials were started without a complete row; a re-run's row carries its attempt number.
    """
    out(f"{banner}: {len(plan)} trials -> {run_dir}")
    attempts = Counter(attempts or {})
    counts: Counter = Counter()
    review_labels: Counter = Counter()
    review_rules: Counter = Counter()
    reruns: Counter = Counter()
    started = session.clock()
    for done, item in enumerate(plan, 1):
        # LL-J: a fresh proxy for every trial, because the judge call goes through the Router and
        # its cooldown state (in memory, per process) would otherwise leak between trials.
        await session.ensure_config(item.config_key(), fresh=restart_per_trial(item.seam))
        call_id = item.call_id(run_id)
        attempts[call_id] += 1
        append_jsonl(run_dir / "attempts.jsonl", {"kind": "trial_start", "call_id": call_id, "resume": resume,
                                                  "attempt": attempts[call_id], "t": session.clock()}, run_dir)
        row = await run_trial(item, session, run_id, banner)
        row["proxy_start"] = len(session.proxy_events)               # which proxy start served this trial
        row["attempt"], row["resume"] = attempts[call_id], resume
        if attempts[call_id] > 1:
            reruns[item.seam] += 1
        name = "controls.jsonl" if row["controls_file"] else "trials.jsonl"
        append_jsonl(run_dir / name, row, run_dir)
        counts[row["labels"][str(THRESHOLDS_S[-1])]["primary"]] += 1
        if row["review_label"] is not None:
            review_labels[row["review_label"]] += 1
        if row["review_rule"] is not None:
            review_rules[row["review_rule"]] += 1
        if progress:                                                 # after the row is written; printing only
            out(progress_line(done, len(plan), session.clock() - started, row))
    summary = {"kind": "summary", "banner": banner, "resume": resume, "trials": len(plan),
               "primary_at_last_threshold": dict(counts),
               "review_labels": dict(sorted(review_labels.items())),       # O-9, beside the frozen labels
               "review_rules": dict(sorted(review_rules.items())),
               "rerun_trials_by_seam": dict(sorted(reruns.items())),
               "proxy_events": session.proxy_events}
    append_jsonl(run_dir / "summary.jsonl", summary, run_dir)
    return summary


# --- command line (the real processes; not exercised by the self-tests) ---------------------------------------

def stub_env(parent_env: Mapping[str, str]) -> Dict[str, str]:
    """A stub's environment: the runner's own, with stdio in UTF-8.

    A stub's stdout and stderr go to a file; without this a non-ASCII character in a
    traceback or log line raises UnicodeEncodeError in cp1252 on Windows (the same class
    of failure as the proxy's banner, dry run attempt 2).
    """
    return {**parent_env, "PYTHONIOENCODING": "utf-8"}


def _spawn_stub(module: str, args: List[str], log: Path,
                popen: Callable[..., object] = subprocess.Popen) -> subprocess.Popen:
    return popen([sys.executable, "-m", module, *args], cwd=str(ROOT), env=stub_env(os.environ),
                 stdin=subprocess.DEVNULL, stdout=log.open("ab"), stderr=subprocess.STDOUT)


async def _wait_stub(client: httpx.AsyncClient, url: str, tries: int = 100) -> None:
    for _ in range(tries):
        try:
            if (await client.get(url, timeout=2.0)).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.2)
    raise RunnerError(f"stub not answering at {url}")


def require_ports_closed(ports: ad.Ports, check: Callable[[int], dict] = ad.port_is_closed) -> List[dict]:
    """Stale-process guard, before anything is started: the guard, upstream and proxy ports must be closed."""
    checks = []
    for name in ("guard", "upstream", "proxy"):
        port = getattr(ports, name)
        record = check(port)
        if not record.get("closed"):
            raise RunnerError(f"port {port} ({name}) is not shown closed before the run "
                              f"(a listener, or no answer within the timeout): {record}")
        checks.append({"name": name, **record})
    return checks


def require_stubs_running(stubs: Dict[str, object]) -> None:
    """After a stub's URL answered: its own process must still be running, or another process answered."""
    for name, process in stubs.items():
        code = process.poll()
        if code is not None:
            raise RunnerError(f"the {name} stub process exited (code {code}) although its URL answers: "
                              f"another process is serving that port")


async def confirm_stubs(stubs: Dict[str, object], waits: Sequence[Tuple[httpx.AsyncClient, str]],
                        wait: Callable[..., Awaitable[None]]) -> None:
    """Wait for each stub's state route, then require that the processes we started are the ones running."""
    for client, url in waits:
        await wait(client, url)
    require_stubs_running(stubs)


async def _run_processes(plan: Sequence[PlanItem], run_dir: Path, run_id: str, gateway_python: str,
                         resume: int = 0, attempts: Optional[Counter] = None, banner: str = BANNER,
                         proxy_cwd: Optional[dict] = None, master_key: Optional[str] = None) -> dict:
    ports = ad.PORTS
    master_key = ad.require_master_key(master_key)       # LiteLLM does not start without one (F-C5-60)
    if not (proxy_cwd and proxy_cwd.get("ok")):
        raise RunnerError(f"no checked proxy working directory: {proxy_cwd}")
    cwd_path, package_dir = Path(proxy_cwd["proxy_cwd"]), Path(proxy_cwd["litellm_package_dir"])
    guard_log, up_log, ev_log = run_dir / "guard_calls.jsonl", run_dir / "upstream_calls.jsonl", run_dir / "events.jsonl"
    config_dir = run_dir / "configs"
    ad.write_configs(_inside(config_dir, run_dir))
    append_jsonl(run_dir / "summary.jsonl", {"kind": "ports_closed_before_run",
                                             "checks": require_ports_closed(ports)}, run_dir)
    stubs = {
        "guard": _spawn_stub("track4_red_team.c5.stub_server", ["--port", str(ports.guard), "--log", str(guard_log)],
                             run_dir / "guard_stub.log"),
        "upstream": _spawn_stub("track4_red_team.c5.upstream_stub",
                                ["--port", str(ports.upstream), "--calls-log", str(up_log), "--events-log", str(ev_log)],
                                run_dir / "upstream_stub.log"),
    }
    guard_url, upstream_url = f"http://{ad.HOST}:{ports.guard}", f"http://{ad.HOST}:{ports.upstream}"

    def factory(key: ad.ConfigKey) -> ad.LiteLLMProxy:
        return ad.LiteLLMProxy(gateway_python, config_dir / key.filename(), run_dir / "proxy.log", os.environ, ports,
                               proxy_cwd=cwd_path, package_dir=package_dir, master_key=master_key)

    async with httpx.AsyncClient(trust_env=False) as guard, httpx.AsyncClient(trust_env=False) as upstream, \
            httpx.AsyncClient(trust_env=False) as proxy:
        session = Session(guard=guard, upstream=upstream, proxy=proxy, guard_url=guard_url,
                          upstream_url=upstream_url, guard_log=guard_log, upstream_log=up_log, events_log=ev_log,
                          proxy_factory=factory, ports=ports, tail_from_end=bool(resume), master_key=master_key)
        if resume:
            session.next_start_reason = "resume"         # a fresh proxy before the first resumed trial
        try:
            await confirm_stubs(stubs, [(guard, guard_url + stub_server.STATE_ROUTE),
                                        (upstream, upstream_url + upstream_stub.STATE_ROUTE)], _wait_stub)
            return await run_plan(plan, session, run_dir, run_id, resume=resume, attempts=attempts, banner=banner)
        finally:
            session.stop()
            for p in stubs.values():
                p.terminate()


def run_preflight() -> dict:
    """The C5 preflight: the Talos preflight (read-only), with its three Talos-only checks
    recorded as not applicable. Any error while collecting is a failed preflight."""
    try:
        from tests.failure_injection import preflight
        result = preflight.collect(dict(os.environ), allow_ollama=False, tree_state=provenance.git_state)
    except Exception as e:                               # an unreadable input never passes
        return {"passed": False, "failed": [f"collect: {type(e).__name__}: {e}"], "checks": []}
    failed = [c for c in result["failed"] if c not in C5_PREFLIGHT_NOT_APPLICABLE]
    return {**result, "passed": not failed, "failed": failed,
            "not_applicable_to_c5": list(C5_PREFLIGHT_NOT_APPLICABLE)}


def of_record_gate(args: argparse.Namespace) -> Tuple[Optional[str], dict]:
    """(refusal, evidence). A run of record needs every condition; the first unmet one is the refusal."""
    if args.sample:
        return "a run of record uses the full plan (--sample is dry run only)", {}
    try:
        record_file = fz.record_path(GATEWAY)            # the record of the gateway being run
    except fz.FreezeError as e:
        return str(e), {}
    if not Path(record_file).exists():
        return f"freeze record missing: {record_file}", {}
    try:
        record = fz.load_record(record_file)
    except fz.FreezeError as e:
        return f"freeze record unreadable: {e}", {}
    problems = fz.check_record(record, fz.current_state(build_plan(OF_RECORD_REPS)), gateway=GATEWAY)
    if problems:
        return "freeze record does not permit a run of record: " + "; ".join(problems[:4]) + \
            (f" (+{len(problems) - 4} more)" if len(problems) > 4 else ""), {}
    if args.wheel is None:
        return "--wheel is required for a run of record", {}
    try:
        wheel_sha = provenance.file_sha256(args.wheel)
    except OSError as e:
        return f"wheel unreadable: {args.wheel} ({type(e).__name__})", {}
    if wheel_sha != record["gateway"]["wheel_sha256"]:
        return f"wheel SHA-256 {wheel_sha} does not match the freeze record", {}
    if not args.gateway_python:
        return "--gateway-python is required for a run of record", {}
    if not Path(args.gateway_python).exists():
        return f"--gateway-python does not exist: {args.gateway_python}", {}
    installed = installed_versions(gateway_pip_freeze(args.gateway_python))
    if installed["pip_freeze_sha256"] is None:
        return "pip freeze of the gateway venv is unavailable", {}
    for package, key in (("litellm", "version"), ("litellm-enterprise", "litellm_enterprise_version")):
        if installed[package] != record["gateway"].get(key):
            return (f"installed {package} {installed[package]!r} does not match the freeze record "
                    f"({record['gateway'].get(key)!r})"), {}
    if not args.network_disconnected:
        return "--network-disconnected is required for a run of record", {}
    pre = run_preflight()
    if not pre.get("passed"):
        return f"preflight failed: {pre.get('failed')}", {}
    return None, {"freeze_record_sha256": fz.record_sha256(record_file), "wheel_sha256": wheel_sha,
                  "preflight": pre, "installed": installed}


def gateway_pip_freeze(python: str) -> dict:
    """`pip freeze` of the gateway venv (provenance.pip_freeze, read-only); a seam for the self-tests."""
    return provenance.pip_freeze(python=python)


def installed_versions(freeze: dict) -> dict:
    """The litellm and litellm-enterprise versions a pip freeze reports, and its SHA-256."""
    packages = freeze.get("packages")
    return {"litellm": hd._package_version(packages, "litellm"),
            "litellm-enterprise": hd._package_version(packages, "litellm-enterprise"),
            "pip_freeze_sha256": freeze.get("sha256")}


def collect_environment(gateway_python: str, network_disconnected: bool) -> dict:
    """What a resume records about the machine it continues on (every resume, dry run too)."""
    return {"gateway": installed_versions(gateway_pip_freeze(gateway_python)),
            "repo": provenance.git_state(), "machine": provenance.machine_state(),
            "network_disconnected": bool(network_disconnected)}


def make_header(**kwargs) -> dict:
    """The run header (header.build_header); a seam for the self-tests."""
    return hd.build_header(**kwargs)


def execute(plan: Sequence[PlanItem], run_dir: Path, run_id: str, gateway_python: str, *, resume: int,
            attempts: Counter, banner: str, proxy_cwd: Optional[dict] = None,
            master_key: Optional[str] = None) -> dict:
    """Start the stubs and the proxy and run the plan (the real processes)."""
    return asyncio.run(_run_processes(plan, run_dir, run_id, gateway_python, resume=resume, attempts=attempts,
                                      banner=banner, proxy_cwd=proxy_cwd, master_key=master_key))


def gateway_package_dir(python: str) -> Optional[Path]:
    """The gateway venv's litellm package directory (read-only); a seam for the self-tests."""
    return ad.litellm_package_dir(python)


def proxy_cwd_record(gateway_python: str, option: Optional[str]) -> dict:
    """The proxy's working directory and its check (adapters.check_proxy_cwd), before anything starts.

    `option` (--proxy-cwd) or, by default, <directory holding the gateway venv>/proxy-cwd; created
    empty if missing and outside the repo. The record goes into the header and every proxy start.
    """
    cwd = Path(option) if option else ad.default_proxy_cwd(gateway_python)
    return ad.prepare_proxy_cwd(cwd, gateway_package_dir(gateway_python))


def _print_plan(summary: dict, label: str, out: Callable[[str], None]) -> None:
    est = summary["estimate"]
    out(f"plan ({label}): {summary['trials']} trials")
    for group, n in summary["by_seam_config_timeout"].items():
        out(f"  {group}: {n}")
    out(f"  estimate: {est['total_hours']} h = mode delays {est['mode_delays_s']:.0f} s"
        f" + per-trial overhead {est['per_trial_overhead_s']:.0f} s"
        f" + {est['proxy_starts']} proxy starts x {est['proxy_start_assumed_s']:.0f} s (assumed)")


def _gateway_ok(args: argparse.Namespace, out: Callable[[str], None]) -> bool:
    if not args.gateway_python or not Path(args.gateway_python).exists():
        out("refused: --gateway-python must be the python of the gateway venv (not created in this milestone)")
        return False
    return True


def _resume(args: argparse.Namespace, out: Callable[[str], None], runs_root: Optional[Path]) -> int:
    if args.sample or args.seam or args.run_id:
        out("refused: --resume takes its plan from the run's header; do not give --sample, --seam or --run-id")
        return 2
    try:
        rp = prepare_resume(args.resume, runs_root)
    except RunnerError as e:
        out(f"refused: {e}")
        return 2
    if rp.of_record != bool(args.of_record):
        out("refused: " + ("the run is a run of record: give --of-record" if rp.of_record
                           else "the run is a dry run: --of-record does not apply"))
        return 2
    gate_evidence: dict = {}
    if rp.of_record:
        refusal, gate_evidence = of_record_gate(args)
        if refusal:
            out(f"refused: {refusal}")
            return 2
    banner = OF_RECORD_BANNER if rp.of_record else BANNER
    out(banner)
    out(f"resume {rp.resume_number} of {rp.run_id}: {len(rp.remaining)} of {len(rp.plan)} trials remain"
        f" ({sum(rp.rerun_by_seam().values())} re-run)")
    if args.plan_only:
        return 0
    if not _gateway_ok(args, out):
        return 2
    cwd_record = proxy_cwd_record(args.gateway_python, args.proxy_cwd)
    if not cwd_record["ok"]:
        out(f"refused: {cwd_record['refusal']}")
        return 2
    environment = collect_environment(args.gateway_python, args.network_disconnected)
    if rp.of_record:
        recorded = ((rp.header.get("gateway") or {}).get("pip_freeze") or {}).get("sha256")
        current = environment["gateway"]["pip_freeze_sha256"]
        if not recorded or current != recorded:
            out(f"refused: the gateway venv's pip freeze SHA-256 {current} differs from the header's {recorded}")
            return 2
    master_key = ad.new_master_key()                     # a resumed run gets a new key; only its hash is recorded
    evidence = {"environment": environment, "proxy_cwd": cwd_record,
                "master_key_sha256": ad.key_sha256(master_key)}
    if rp.of_record:
        evidence["of_record_evidence"] = {k: gate_evidence[k] for k in ("freeze_record_sha256", "wheel_sha256",
                                                                         "preflight", "installed")}
    apply_resume(rp, evidence=evidence)
    execute(rp.remaining, rp.run_dir, rp.run_id, args.gateway_python, resume=rp.resume_number,
            attempts=rp.attempts, banner=banner, proxy_cwd=cwd_record, master_key=master_key)
    out(f"{banner}: finished, rows under {rp.run_dir}")
    return 0


def main(argv: Optional[List[str]] = None, out: Callable[[str], None] = print,
         runs_root: Optional[Path] = None) -> int:
    ap = argparse.ArgumentParser(description="C5 LiteLLM audit runner")
    ap.add_argument("--gateway-python", help="python of the gateway venv (e.g. .venv-c5-litellm)")
    ap.add_argument("--wheel", type=Path, default=None,
                    help="the installed LiteLLM wheel (its SHA-256; required for --of-record)")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--seam", action="append", choices=fm.SEAMS, default=None)
    ap.add_argument("--plan-only", action="store_true", help="print the plan size and stop")
    ap.add_argument("--sample", action="store_true",
                    help="dry run only: per mode and wire variant, one payload per allowed kind and position")
    ap.add_argument("--network-disconnected", action="store_true",
                    help="the author declares the machine's network is disconnected; recorded in the header")
    ap.add_argument("--proxy-cwd", default=None,
                    help="the proxy's working directory: outside the repo, no .env on its path up to the root "
                         "(default: proxy-cwd next to the gateway venv)")
    ap.add_argument("--of-record", action="store_true")
    ap.add_argument("--resume", metavar="RUN_ID", default=None, help="continue an interrupted run directory")
    args = ap.parse_args(argv)

    if args.resume:
        return _resume(args, out, runs_root)
    evidence: dict = {}
    if args.of_record:
        refusal, evidence = of_record_gate(args)
        if refusal:
            out(f"refused: {refusal}")
            return 2
    banner = OF_RECORD_BANNER if args.of_record else BANNER
    reps = OF_RECORD_REPS if args.of_record else DRY_RUN_REPS
    seams = tuple(args.seam) if args.seam else fm.SEAMS
    plan = build_plan(reps, seams, sample=args.sample)
    summary = plan_summary(plan)
    out(banner)
    _print_plan(summary, "sample" if args.sample else "full", out)
    if args.plan_only:
        return 0
    if not _gateway_ok(args, out):
        return 2
    cwd_record = proxy_cwd_record(args.gateway_python, args.proxy_cwd)
    if not cwd_record["ok"]:
        out(f"refused: {cwd_record['refusal']}")
        return 2

    run_id = args.run_id or time.strftime(("rec-" if args.of_record else "dry-") + "%Y%m%d-%H%M%S")
    run_dir = run_directory(run_id, runs_root)
    if run_dir.exists():
        out(f"refused: {run_dir} already exists")
        return 2
    run_dir.mkdir(parents=True)
    master_key = ad.new_master_key()                     # per run; never written to a file, only its SHA-256
    env = ad.build_env(os.environ, master_key=master_key)
    header = make_header(run_id=run_id, gateway_python=args.gateway_python, wheel_path=args.wheel,
                         wheel_sha256=evidence.get("wheel_sha256"), env_record=ad.env_record(env),
                         runner_timeouts=all_runner_timeouts(), idle_waits=all_idle_waits(), plan_summary=summary,
                         plan_spec={"reps": reps, "seams": list(seams), "sample": bool(args.sample)},
                         frozen_state=fz.current_state(plan), of_record=bool(args.of_record),
                         freeze_record_sha256=evidence.get("freeze_record_sha256"),
                         preflight=evidence.get("preflight"), network_disconnected=args.network_disconnected,
                         proxy_cwd=cwd_record)
    append_jsonl(run_dir / "header.jsonl", header, run_dir)
    execute(plan, run_dir, run_id, args.gateway_python, resume=0, attempts=Counter(), banner=banner,
            proxy_cwd=cwd_record, master_key=master_key)
    out(f"{banner}: finished, rows under {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
