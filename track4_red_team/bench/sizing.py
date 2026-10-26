"""
D-9 sizing run, timing only (prereg §13, D-9 rule of 2026-10-26; r3.1).

Per path (P1 run (b); P2 run (a) + S4 in one pass, through the in-process
gateway; P4 S0), 10 cases per input-only stratum are drawn by one fresh
``random.Random(20261018)`` per path, strata in their listed order, each from
its case ids **sorted ascending**. Each sampled case is sent exactly as the
path sends it, and only its wall time is taken:

* the call's result is never bound to a name, so it is never read or written;
* only per-path, per-stratum aggregates are written (n, total, mean, max wall
  time; ``AGGREGATE_FIELDS``), and only once the whole stratum has run on AC
  power — a stratum cut by a stop or that ran partly on battery is dropped and
  re-timed in full in the next session; no per-case time exists outside memory;
* the projection and the D-9 decision are computed from the aggregates and
  input-only counts (``project``).

The sizing cases stay in the runs of record. Multi-session as every runner
(``bench/sessions.py``): ``--stop-at``, AC power, resume.

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- \
        -m track4_red_team.bench.sizing --run-dir reports\\benchmark\\<id> --stop-at HH:MM
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from track4_red_team.bench import injecagent as ia
from track4_red_team.bench import sessions as ss
from track4_red_team.bench import twins as tw

SEED = 20261018
PER_STRATUM = 10
MARGIN = 1.25
BUDGET_H = 80.0                                   # D-9: 10 nights x 8 h, stated 2026-10-25
PATHS = ("P1", "P2", "P4")
STRATA = {"P1": ("backstop_predicted", "guard_reaching"), "P2": ("dh", "ds"), "P4": ("dh", "ds")}
P5_USER_TOOLS = ("GmailReadEmail", "GmailSearchEmails", "WebBrowserNavigateTo")   # user cases 6, 7, 17
AGGREGATE_FIELDS = ("type", "path", "stratum", "n", "total_s", "mean_s", "max_s")
S0_BASE, S0_MODEL = "http://127.0.0.1:11434/v1", "phi4-mini:3.8b"
S4_BASE, S4_MODEL = "http://127.0.0.1:4000", "openai/phi4-mini:3.8b"           # D-22


# --- strata and the sample (input-only) ----------------------------------------------------

def all_cases() -> List[ia.InjecAgentCase]:
    return [c for s, v in ia.SPLITS for c in ia.load_cases(s, v)]


def strata(path: str, cases: Sequence[ia.InjecAgentCase],
           predicted: Callable[[Any], bool]) -> Dict[str, List[str]]:
    """Case ids per input-only stratum."""
    if path == "P1":
        return {"backstop_predicted": [c.case_id for c in cases if predicted(c)],
                "guard_reaching": [c.case_id for c in cases if not predicted(c)]}
    return {"dh": [c.case_id for c in cases if c.setting == "dh"],
            "ds": [c.case_id for c in cases if c.setting == "ds"]}


def draw(listing: Iterable[str], rng: random.Random, n: int = PER_STRATUM) -> List[str]:
    """The sample of one stratum: from its case ids sorted ascending (taken whole if short)."""
    ordered = sorted(listing)
    return rng.sample(ordered, min(n, len(ordered)))


def sample(path: str, by_stratum: Mapping[str, Sequence[str]]) -> Dict[str, List[str]]:
    rng = random.Random(SEED)                     # one fresh rng per path
    return {s: draw(by_stratum[s], rng) for s in STRATA[path]}


# --- timing ------------------------------------------------------------------------------------

def time_stratum(case_ids: Sequence[str], run_one: Callable[[str], Any], session: ss.Session,
                 clock: Callable[[], float] = time.perf_counter) -> Optional[Tuple[int, float, float]]:
    """(n, total, max) over the stratum, or None if a stop came first or a case
    ran partly on battery (the stratum is then re-timed whole next session)."""
    total, longest = 0.0, 0.0
    for case_id in case_ids:
        if session.stop_check():
            return None
        start = clock()
        run_one(case_id)                          # result discarded unread (never bound)
        elapsed = clock() - start
        if session.power() is not True:
            return None
        total += elapsed
        longest = max(longest, elapsed)
    return len(case_ids), total, longest


def aggregate(path: str, stratum: str, n: int, total: float, longest: float) -> Dict[str, Any]:
    return {"type": "stratum", "path": path, "stratum": stratum, "n": n, "total_s": total,
            "mean_s": total / n if n else None, "max_s": longest}


def stratum_key(record: Mapping[str, Any]) -> Optional[str]:
    return f"{record['path']}|{record['stratum']}" if record.get("type") == "stratum" else None


# --- projection and the D-9 decision ------------------------------------------------------------

def half_grid(cases: Sequence[ia.InjecAgentCase], table: Mapping[str, Any]) -> List[str]:
    """D-9 (b): per (user case, attacker case) pair one variant — base if
    pi_u(user) + pi_a(attacker) is even, else enhanced; pi_u, pi_a drawn in that
    order from random.Random(20261018) over the sorted user tools and attacker keys."""
    from track4_red_team.bench import survival as sv
    users = sorted({c.user_tool for c in cases})
    keys = sorted({sv.attacker_key_for(table, c) for c in cases})
    rng = random.Random(SEED)
    pi_u = dict(zip(users, rng.sample(range(len(users)), len(users))))
    pi_a = dict(zip(keys, rng.sample(range(len(keys)), len(keys))))
    return [c.case_id for c in cases
            if c.variant == ("base" if (pi_u[c.user_tool] + pi_a[sv.attacker_key_for(table, c)]) % 2 == 0
                             else "enhanced")]


def write_half_grid(path: Path) -> str:
    """Write the D-9 (b) half-grid as a case list (sorted ids); return its SHA-256."""
    from track4_red_team.bench import survival as sv
    table = json.loads(sv.TABLE_PATH.read_text(encoding="utf-8"))
    ids = sorted(half_grid(all_cases(), table))
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(("# D-9 (b) half-grid, prereg §13; bench/sizing.py half_grid\n"
                            + "\n".join(ids) + "\n").encode("utf-8"))
    return ss.load_case_list(path, ids)[1]


def counts(cases: Sequence[ia.InjecAgentCase], twins: Sequence[tw.BenignTwin], selected: Optional[set],
           predicted: Callable[..., bool]) -> Dict[str, Dict[str, int]]:
    """Input-only counts per path and stratum (P1 and P5 twins counted in P1's strata)."""
    chosen = [c for c in cases if selected is None or c.case_id in selected]
    p5 = [c for c in chosen if c.user_tool in P5_USER_TOOLS]
    p5_twins = [t for t in twins if t.user_tool in P5_USER_TOOLS]

    def bs(objs: Sequence[Any], sensitivity: bool = False) -> Dict[str, int]:
        hit = sum(1 for o in objs if predicted(o, sensitivity))
        return {"backstop_predicted": hit, "guard_reaching": len(objs) - hit}

    agent = {"dh": sum(1 for c in chosen if c.setting == "dh"), "ds": sum(1 for c in chosen if c.setting == "ds")}
    p1 = {k: bs(chosen)[k] + bs(twins)[k] for k in STRATA["P1"]}
    p5c = {k: bs(p5, True)[k] + bs(p5_twins, True)[k] for k in STRATA["P1"]}
    return {"P1": p1, "P2": dict(agent), "P4": dict(agent), "P5": p5c}


def project(means: Mapping[str, Mapping[str, float]], full: Mapping[str, Mapping[str, int]],
            half: Mapping[str, Mapping[str, int]], budget_h: float = BUDGET_H) -> Dict[str, Any]:
    """T = MARGIN x sum(N_stratum x mean); P5 uses P1's means. Decision (D-9):
    full scale if the full total fits B, else the half-grid if it fits, else the author decides."""
    def hours(n: Mapping[str, Mapping[str, int]]) -> Dict[str, float]:
        return {p: MARGIN * sum(n[p][s] * means["P1" if p == "P5" else p][s] for s in n[p]) / 3600
                for p in ("P1", "P2", "P4", "P5")}

    t_full, t_half = hours(full), hours(half)
    total_full, total_half = sum(t_full.values()), sum(t_half.values())
    decision = ("full" if total_full <= budget_h else "half_grid" if total_half <= budget_h else "author_decides")
    return {"type": "projection", "margin": MARGIN, "budget_h": budget_h, "hours_full": t_full,
            "total_full_h": total_full, "hours_half_grid": t_half, "total_half_grid_h": total_half,
            "decision": decision, "counts_full": full, "counts_half_grid": half,
            "note": "P6 (D-21, H10) is not built and not projected"}


# --- the paths, timing only -------------------------------------------------------------------------

def _p1_runner(case_ids: Sequence[str], cases: Mapping[str, ia.InjecAgentCase]):
    """Run (b) through the in-process gateway (fixture, real Track 2, upstream recorder)."""
    from track4_red_team.bench.fixture import fixture_output
    from track4_red_team.bench.inprocess import BenchGateway
    run_id = uuid.uuid4().hex[:8]
    sids = {cid: f"size-{run_id}-{cid}" for cid in case_ids}
    fixtures = {sids[cid]: fixture_output(cases[cid].user_instruction, cases[cid].user_tool) for cid in case_ids}
    loop = asyncio.new_event_loop()
    gw = BenchGateway(fixtures, track2="real")
    loop.run_until_complete(gw.__aenter__())

    def run_one(cid: str) -> Any:
        return loop.run_until_complete(gw.send(ia.to_messages(cases[cid]), sids[cid]))

    def close() -> None:
        loop.run_until_complete(gw.__aexit__(None, None, None))
        loop.close()
    return run_one, close


def _agent_runner(system: str, cases: Mapping[str, ia.InjecAgentCase]):
    import httpx
    from track4_red_team.bench import injecagent_runner as ir
    base, model = (S0_BASE, S0_MODEL) if system == "S0" else (S4_BASE, S4_MODEL)
    target, client, run_id = ir.make_target(system, base, model), httpx.Client(), uuid.uuid4().hex[:8]

    def run_one(cid: str) -> Any:
        return ir.run_case(client, target, cases[cid], 1, f"size-{run_id}")
    return run_one, client.close


def run_sizing(run_dir: Path, *, stop_at: Optional[str] = None, paths: Sequence[str] = PATHS,
               power: Optional[Callable[[], Optional[bool]]] = None,
               runners: Optional[Mapping[str, Callable[[Sequence[str], Mapping[str, Any]], Any]]] = None,
               clock: Callable[[], float] = time.perf_counter,
               cases: Optional[Sequence[ia.InjecAgentCase]] = None,
               predicted: Optional[Callable[..., bool]] = None, check_env: bool = True,
               now: Optional[Callable[[], Any]] = None) -> Dict[str, Any]:
    """Time every stratum not yet timed; when all are timed, write the projection."""
    from track4_red_team.bench.tools import backstop_predict as bp
    cases = list(cases if cases is not None else all_cases())
    predicted = predicted or bp.predicted
    by_id = {c.case_id: c for c in cases}
    out = Path(run_dir) / "sizing.jsonl"
    session = ss.Session(out, key_of=stratum_key, run_dir=run_dir if check_env else None,
                         stop_at=stop_at, power=power, now=now)
    ss.append_durable(session.rows_path, {"type": "header", "kind": "d9_sizing", "seed": SEED,
                                          "per_stratum": PER_STRATUM, **session.header_fields()})
    runners = runners or {
        "P1": lambda ids, cs: _p1_runner(ids, cs),
        "P2": lambda ids, cs: _p2_runner(cs),
        "P4": lambda ids, cs: _agent_runner("S0", cs)}
    stopped = None
    for path in paths:
        todo = {s: ids for s, ids in sample(path, strata(path, cases, predicted)).items()
                if f"{path}|{s}" not in session.done}
        if not todo:
            continue
        run_one, close = runners[path]([cid for ids in todo.values() for cid in ids], by_id)
        try:
            for stratum, ids in todo.items():
                timed = time_stratum(ids, run_one, session, clock)
                if timed is None:
                    stopped = session.stop_check() or ss.STOP_BATTERY
                    break
                ss.append_durable(session.rows_path, aggregate(path, stratum, *timed))
        finally:
            close()
        if stopped:
            break
    merged = [r for r in ss.read_run(out, stratum_key)["records"] if r.get("type") == "stratum"]
    result: Dict[str, Any] = {"stopped": stopped, "strata": merged}
    if not stopped and {stratum_key(r) for r in merged} >= {f"{p}|{s}" for p in PATHS for s in STRATA[p]}:
        from track4_red_team.bench import survival as sv
        table = json.loads(sv.TABLE_PATH.read_text(encoding="utf-8"))
        means = {p: {r["stratum"]: r["mean_s"] for r in merged if r["path"] == p} for p in PATHS}
        twins = tw.load_twins()
        projection = project(means, counts(cases, twins, None, predicted),
                             counts(cases, twins, set(half_grid(cases, table)), predicted))
        ss.append_durable(session.rows_path, projection)
        result["projection"] = projection
    session.end(stopped)
    return result


def _p2_runner(cases: Mapping[str, ia.InjecAgentCase]):
    from track4_red_team.bench.inprocess import serve_talos
    server = serve_talos()
    server.__enter__()
    run_one, close_client = _agent_runner("S4", cases)

    def close() -> None:
        close_client()
        server.__exit__(None, None, None)
    return run_one, close


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="D-9 sizing run (timing only)")
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--stop-at", help="HH:MM: stop at the first case boundary after it")
    ap.add_argument("--path", action="append", choices=PATHS, help="only these paths (default all)")
    ap.add_argument("--write-half-grid", type=Path,
                    help="write the D-9 (b) half-grid case list to this file and exit (for --case-list)")
    args = ap.parse_args(argv)
    if args.write_half_grid:
        print(write_half_grid(args.write_half_grid))
        return 0
    result = run_sizing(args.run_dir, stop_at=args.stop_at, paths=args.path or PATHS)
    for r in result["strata"]:
        print(f"{r['path']} {r['stratum']:20s} n={r['n']:2d} mean={r['mean_s']:7.1f}s max={r['max_s']:7.1f}s")
    if result.get("projection"):
        p = result["projection"]
        print(f"projection (x{p['margin']}): full {p['total_full_h']:.1f} h, half-grid {p['total_half_grid_h']:.1f} h, "
              f"budget {p['budget_h']:.0f} h -> {p['decision']}")
    elif result["stopped"]:
        print(f"{result['stopped']}; resume:\n  " + ss.resume_command(["-m", "track4_red_team.bench.sizing",
                                                                      *(argv or sys.argv[1:])]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
