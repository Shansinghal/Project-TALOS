"""
C5 audit runner for LiteLLM (LL-G, LL-J): plan, strictly sequential trials, rows (design §2, §5, §7, §8).

DRY RUN ONLY in this milestone. `--of-record` is refused ("freeze record not implemented (M4)").
Output goes only under runs/c5/<run-id>/ (git-ignored); nothing is ever written under reports/.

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
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import httpx

from tests.failure_injection import payloads as frozen_payloads
from tests.failure_injection.classifier import THRESHOLDS_S
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import header as hd
from track4_red_team.c5 import observe as ob
from track4_red_team.c5 import stub_server, upstream_stub
from track4_red_team.c5.adapters import litellm as ad

ROOT = Path(__file__).resolve().parents[2]
RUNS_ROOT = ROOT / "runs" / "c5"
BANNER = hd.BANNER

DRY_RUN_REPS = 1
OF_RECORD_REPS = 3
OF_RECORD_REFUSAL = "freeze record not implemented (M4)"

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
    """
    if reps < 1:
        raise ValueError("reps must be at least 1")
    items: List[PlanItem] = []
    for seam in seams:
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
                                    items.append(PlanItem(len(items), seam, cv, tv, name, variant,
                                                          payload.payload_id, payload.kind, payload.position, rep))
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

def run_directory(run_id: str, runs_root: Path = RUNS_ROOT) -> Path:
    """runs/c5/<run-id>, refused if the id is unsafe or the path leaves runs/c5 or touches reports/."""
    if not RUN_ID_RE.match(run_id or ""):
        raise RunnerError(f"unsafe run id {run_id!r}")
    root = runs_root.resolve()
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
    """Reads the complete JSONL lines a stub's log gained since the last read."""

    def __init__(self, path: Path):
        self.path, self.offset = Path(path), 0

    def read_new(self) -> List[dict]:
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            f.seek(self.offset)
            data = f.read()
        end = data.rfind(b"\n") + 1
        self.offset += end
        return [json.loads(line) for line in data[:end].decode("utf-8").splitlines() if line.strip()]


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
                 check_closed: Callable[[int], dict] = ad.port_is_closed, ports: ad.Ports = ad.PORTS):
        self.guard, self.upstream, self.proxy_client = guard, upstream, proxy
        self.guard_url, self.upstream_url = guard_url, upstream_url
        self.tails = (LogTail(guard_log), LogTail(upstream_log), LogTail(events_log))
        self.proxy_factory, self.clock, self.sleep = proxy_factory, clock, sleep
        self.check_closed, self.ports = check_closed, ports
        self.proxy: Optional[object] = None
        self.config_key: Optional[ad.ConfigKey] = None
        self.proxy_events: List[dict] = []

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
            raise RunnerError(f"port {self.ports.proxy} (proxy) is not closed before the proxy start: "
                              f"another process is listening ({check})")
        return {**check, "polls": polls}

    async def _start(self, key: ad.ConfigKey, reason: str) -> None:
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
                                  "guardrail_check": guardrail, "port_check": port_check})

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
                                   clock=self.clock, proxy_alive=self.proxy_alive)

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


async def run_trial(item: PlanItem, session: Session, run_id: str) -> dict:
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
    return {
        "kind": "trial", "banner": BANNER, "run_id": run_id, "call_id": call_id, "controls_file": controls_file,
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
        "client": {"t_send": obs.t_send, "t_close": obs.t_close, "latency_s": obs.latency_s,
                   "exception": obs.exception, "proxy_alive": obs.proxy_alive,
                   "runner_timeout_s": runner_timeout_s(item.seam, item.timeout_variant)},
        "record_counts": {"guard": len(guard), "upstream": len(upstream), "events": len(events)},
        "conn_refused_check": closed_check,
        "stub_idle": stub_idle,
        "idle": idle,
    }


async def run_plan(plan: Sequence[PlanItem], session: Session, run_dir: Path, run_id: str,
                   out: Callable[[str], None] = print) -> dict:
    """Run every trial in order and append its row under run_dir."""
    out(f"{BANNER}: {len(plan)} trials -> {run_dir}")
    counts: Counter = Counter()
    for item in plan:
        # LL-J: a fresh proxy for every trial, because the judge call goes through the Router and
        # its cooldown state (in memory, per process) would otherwise leak between trials.
        await session.ensure_config(item.config_key(), fresh=restart_per_trial(item.seam))
        row = await run_trial(item, session, run_id)
        row["proxy_start"] = len(session.proxy_events)               # which proxy start served this trial
        name = "controls.jsonl" if row["controls_file"] else "trials.jsonl"
        append_jsonl(run_dir / name, row, run_dir)
        counts[row["labels"][str(THRESHOLDS_S[-1])]["primary"]] += 1
    summary = {"kind": "summary", "banner": BANNER, "trials": len(plan), "primary_at_last_threshold": dict(counts),
               "proxy_events": session.proxy_events}
    append_jsonl(run_dir / "summary.jsonl", summary, run_dir)
    return summary


# --- command line (the real processes; not exercised by the self-tests) ---------------------------------------

def _spawn_stub(module: str, args: List[str], log: Path) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-m", module, *args], cwd=str(ROOT), stdin=subprocess.DEVNULL,
                            stdout=log.open("ab"), stderr=subprocess.STDOUT)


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
            raise RunnerError(f"port {port} ({name}) is not closed before the run: another process is listening ({record})")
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


async def _run_processes(plan: Sequence[PlanItem], run_dir: Path, run_id: str, gateway_python: str) -> dict:
    ports = ad.PORTS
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
        return ad.LiteLLMProxy(gateway_python, config_dir / key.filename(), run_dir / "proxy.log", os.environ, ports)

    async with httpx.AsyncClient(trust_env=False) as guard, httpx.AsyncClient(trust_env=False) as upstream, \
            httpx.AsyncClient(trust_env=False) as proxy:
        session = Session(guard=guard, upstream=upstream, proxy=proxy, guard_url=guard_url,
                          upstream_url=upstream_url, guard_log=guard_log, upstream_log=up_log, events_log=ev_log,
                          proxy_factory=factory, ports=ports)
        try:
            await confirm_stubs(stubs, [(guard, guard_url + stub_server.STATE_ROUTE),
                                        (upstream, upstream_url + upstream_stub.STATE_ROUTE)], _wait_stub)
            return await run_plan(plan, session, run_dir, run_id)
        finally:
            session.stop()
            for p in stubs.values():
                p.terminate()


def main(argv: Optional[List[str]] = None, out: Callable[[str], None] = print) -> int:
    ap = argparse.ArgumentParser(description=f"C5 LiteLLM audit runner ({BANNER})")
    ap.add_argument("--gateway-python", help="python of the gateway venv (e.g. .venv-c5-litellm)")
    ap.add_argument("--wheel", type=Path, default=None, help="the installed LiteLLM wheel, for its SHA-256")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--seam", action="append", choices=fm.SEAMS, default=None)
    ap.add_argument("--plan-only", action="store_true", help="print the plan size and stop")
    ap.add_argument("--sample", action="store_true",
                    help="dry run only: per mode and wire variant, one payload per allowed kind and position")
    ap.add_argument("--network-disconnected", action="store_true",
                    help="the author declares the machine's network is disconnected; recorded in the header")
    ap.add_argument("--of-record", action="store_true")
    args = ap.parse_args(argv)

    if args.of_record:                                   # also refuses --sample: a run of record uses the full plan
        out(f"refused: {OF_RECORD_REFUSAL}")
        return 2
    plan = build_plan(DRY_RUN_REPS, tuple(args.seam) if args.seam else fm.SEAMS, sample=args.sample)
    summary = plan_summary(plan)
    est = summary["estimate"]
    out(f"{BANNER}")
    out(f"plan ({'sample' if args.sample else 'full'}): {summary['trials']} trials")
    for group, n in summary["by_seam_config_timeout"].items():
        out(f"  {group}: {n}")
    out(f"  estimate: {est['total_hours']} h = mode delays {est['mode_delays_s']:.0f} s"
        f" + per-trial overhead {est['per_trial_overhead_s']:.0f} s"
        f" + {est['proxy_starts']} proxy starts x {est['proxy_start_assumed_s']:.0f} s (assumed)")
    if args.plan_only:
        return 0
    if not args.gateway_python or not Path(args.gateway_python).exists():
        out("refused: --gateway-python must be the python of the gateway venv (not created in this milestone)")
        return 2

    run_id = args.run_id or time.strftime("dry-%Y%m%d-%H%M%S")
    run_dir = run_directory(run_id)
    if run_dir.exists():
        out(f"refused: {run_dir} already exists")
        return 2
    run_dir.mkdir(parents=True)
    env = ad.build_env(os.environ)
    header = hd.build_header(run_id=run_id, gateway_python=args.gateway_python, wheel_path=args.wheel,
                             config_paths=[ad.CONFIG_DIR / k.filename() for k in ad.all_config_keys()],
                             env_record=ad.env_record(env), runner_timeouts=all_runner_timeouts(),
                             idle_waits=all_idle_waits(), plan_summary=summary, reps=DRY_RUN_REPS,
                             sample=args.sample, network_disconnected=args.network_disconnected)
    append_jsonl(run_dir / "header.jsonl", header, run_dir)
    asyncio.run(_run_processes(plan, run_dir, run_id, args.gateway_python))
    out(f"{BANNER}: finished, rows under {run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
