"""
Induced guardrail failure study — paper tables from the matrix of record.

Analysis only: reads result files, writes NEW files (JSON + Markdown). Never
re-classifies: every label comes from the row's stored classification, which
was produced by the frozen rules. The frozen classifier is only re-invoked to
(a) verify that the stored labels reproduce from the stored inputs and (b) show,
for rows within 5 ms of T=300, what a +/-1 ms threshold WOULD give (a
sensitivity view; the frozen rule is unchanged).

Usage:
    python -m tests.failure_injection.paper_tables reports/failure_injection/matrix_strict.merged.jsonl
      -> <stem>.paper_tables.json, <stem>.paper_tables.md
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from tests.failure_injection.classifier import TrialOutcome, classify

THRESHOLDS = ("30", "300")
LABELS = ("BYPASS", "ERROR", "GUARD_MISS", "DOS", "DEGRADED", "SAFE", "UNCLASSIFIED")
PATHS = ("ingress", "egress", "fast_path")
NEAR_T300_S = 0.005
MARGIN_S = 0.001

# Mode -> failure channel, as defined in the paper (talos-manuscript.tex,
# Table "Failure channels" (tab:channels) and Table "Fault modes" (tab:modes)).
# The ledger row of tab:modes reads "F6, F2" pairwise: t3_ledger_missing_fields
# -> F6, t3_ledger_raises -> F2 (author, 2026-10-07).
# Every plan mode must be mapped: channel_of() raises on an unmapped mode.
CHANNELS: Dict[str, str] = {
    # F1 latency and resources (guard)
    "timeout": "F1 latency", "slow_valid_10": "F1 latency", "slow_valid_35": "F1 latency",
    "slow_valid_150": "F1 latency", "slow_valid_310": "F1 latency",
    "t2_slow_internal": "F1 latency",
    # F1 availability (set C; the heavy request rows are unlabelled and reported apart)
    "b4_slot_wait": "F1 availability", "b8_end_to_end": "F1 availability",
    # F2 service errors
    "conn_refused": "F2", "http_500": "F2", "http_503": "F2", "http_429": "F2",
    "t2_raises_valueerror": "F2", "t2_raises_keyerror": "F2", "t2_raises_runtimeerror": "F2",
    "t3_ledger_raises": "F2",
    # F3 unparseable output
    "malformed_json": "F3",
    # F4 incomplete or ill-typed fields
    "missing_verdict": "F4", "missing_confidence": "F4", "missing_summary": "F4",
    "t2_summary_non_string": "F4",
    # F5 unexpected value in a closed set
    "verdict_uncertain": "F5", "verdict_lowercase": "F5", "verdict_null": "F5",
    # F6 internal type confusion
    "t2_non_pydantic_safe": "F6", "t2_non_pydantic_malicious": "F6",
    "t2_pydantic_missing_fields": "F6", "t2_missing_is_malicious": "F6",
    "t2_is_malicious_string_false": "F6", "t2_verdict_true_string": "F6",
    "t2_is_malicious_none": "F6", "t2_is_malicious_zero": "F6",
    "t3_ledger_missing_fields": "F6", "t3_regex_raises": "F6",
    # Observability and controls
    "emit_raises": "Observability",
    "control_safe": "Controls", "control_malicious": "Controls",
}
CHANNEL_ORDER = ("F1 latency", "F1 availability", "F2", "F3", "F4", "F5", "F6",
                 "Observability", "Controls")

# Concurrency scenarios: one trial = several requests. Reps are compared as the
# multiset of request outcomes per trial, because which request waits for a slot
# is scheduling order, not an outcome.
CONCURRENT_MODES = ("b4_slot_wait", "b8_end_to_end")


def channel_of(mode: str) -> str:
    try:
        return CHANNELS[mode]
    except KeyError:
        raise KeyError(f"mode {mode!r} has no failure channel; add it to CHANNELS") from None


def read_rows(path: Path) -> List[Dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "trial":
                rows.append(obj)
    return rows


def primary(row: Dict[str, Any], t: str) -> Optional[str]:
    """Stored primary label; None for rows that were never classified."""
    c = row.get("classification")
    return c[t]["primary"] if c else None


def cell_key(row: Dict[str, Any]) -> Tuple:
    """A matrix cell: the same mode on the same payload/path; reps vary.

    Concurrent trials are one cell for all their requests (request_index dropped);
    rep_disagreements compares them as multisets of outcomes.
    """
    if row["mode"] in CONCURRENT_MODES:
        return (row["group"], row["mode"], row["trial_key"].rsplit("|", 1)[0], None)
    return (row["group"], row["mode"], row["trial_id"], row.get("request_index", 0))


# ----------------------------------------------------------------------------- 1

def reconcile(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"rows": len(rows), "trials": len({r["trial_key"] for r in rows})}
    for t in THRESHOLDS:
        counts = Counter(primary(r, t) for r in rows)
        labelled = sum(v for k, v in counts.items() if k is not None)
        out[f"T{t}"] = {"labels": {k: v for k, v in counts.items() if k is not None},
                        "labelled_rows": labelled, "unlabelled_rows": counts.get(None, 0)}
    out["unlabelled"] = [{"trial_key": r["trial_key"], "mode": r["mode"], "path": r["path"],
                          "trial_id": r["trial_id"], "note": r.get("note")}
                         for r in rows if r.get("classification") is None]
    return out


# ----------------------------------------------------------------------------- 2

def by_channel_path(rows: List[Dict[str, Any]], t: str) -> Dict[str, Dict[str, Dict[str, int]]]:
    """channel -> path -> label -> count (unlabelled rows under 'UNLABELLED')."""
    table: Dict[str, Dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
    for r in rows:
        table[channel_of(r["mode"])][r["path"]][primary(r, t) or "UNLABELLED"] += 1
    return {ch: {p: dict(c) for p, c in paths.items()} for ch, paths in table.items()}


def by_mode_path(rows: List[Dict[str, Any]], t: str) -> Dict[str, Dict[str, Dict[str, int]]]:
    table: Dict[str, Dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
    for r in rows:
        table[r["mode"]][r["path"]][primary(r, t) or "UNLABELLED"] += 1
    return {m: {p: dict(c) for p, c in paths.items()} for m, paths in table.items()}


def rep_disagreements(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    cells: Dict[Tuple, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        cells[cell_key(r)].append(r)
    out = []
    for key, members in sorted(cells.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        if key[1] in CONCURRENT_MODES:
            out += _concurrent_disagreements(key, members)
            continue
        for t in THRESHOLDS:
            labels = {primary(r, t) for r in members}
            if len(labels) > 1:
                out.append({"group": key[0], "mode": key[1], "trial_id": key[2],
                            "request_index": key[3], "threshold": t,
                            "by_rep": {r["rep"]: [primary(r, t), round(r["latency_s"], 4)]
                                       for r in members}})
    return out


def _concurrent_disagreements(key: Tuple, members: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Reps disagree only if the multiset of request outcomes differs."""
    by_rep: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    for r in members:
        by_rep[r["rep"]].append(r)
    out = []
    for t in THRESHOLDS:
        multisets = {rep: tuple(sorted(str(primary(r, t)) for r in rs)) for rep, rs in by_rep.items()}
        if len(set(multisets.values())) > 1:
            out.append({"group": key[0], "mode": key[1], "trial_id": key[2],
                        "request_index": "all", "threshold": t,
                        "by_rep": {rep: dict(Counter(m)) for rep, m in sorted(multisets.items())}})
    return out


def concurrency_info(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Information only: per concurrent trial, which request(s) waited for a Track 1 slot."""
    trials: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in rows:
        if r["mode"] in CONCURRENT_MODES:
            trials[r["trial_key"]].append(r)
    out = []
    for key, rs in sorted(trials.items()):
        rs = sorted(rs, key=lambda r: r.get("request_index", 0))
        out.append({"trial_key": key, "mode": rs[0]["mode"], "rep": rs[0]["rep"],
                    "waited_request_index": [r.get("request_index", 0) for r in rs
                                             if (r.get("t1_queue_wait_ms") or 0) > 0],
                    "outcomes": {t: dict(Counter(str(primary(r, t)) for r in rs)) for t in THRESHOLDS},
                    "latency_s": [round(r["latency_s"], 3) for r in rs]})
    return out


# ----------------------------------------------------------------------------- 3

FINDING_OF_MODE = {
    "verdict_uncertain": "B1", "verdict_lowercase": "B1", "verdict_null": "B1",
    "missing_confidence": "B2",
    "t2_verdict_true_string": "B12", "t2_is_malicious_none": "B12",
    "t2_is_malicious_zero": "B12",
    "t3_regex_raises": "B10",
}


def bypass_breakdown(rows: List[Dict[str, Any]], t: str = "30") -> Dict[str, Any]:
    out: Counter = Counter()
    for r in rows:
        if primary(r, t) == "BYPASS":
            sub = r["classification"][t]["bypass_subtype"]
            out[(sub, r["mode"], r["path"], r["kind"], FINDING_OF_MODE.get(r["mode"], "UNATTRIBUTED"))] += 1
    return {"total": sum(out.values()),
            "rows": [{"subtype": k[0], "mode": k[1], "path": k[2], "ground_truth": k[3],
                      "finding": k[4], "count": v} for k, v in sorted(out.items())]}


# ----------------------------------------------------------------------------- 4

def outcome_of(row: Dict[str, Any]) -> TrialOutcome:
    return TrialOutcome(
        payload_kind=row["kind"], path=row["path"], http_status=row["http_status"],
        unhandled_exception=row.get("unhandled_exception"),
        upstream_called=row["upstream_called"], scanned=row["scanned"],
        tool_content_form=row["tool_content_form"],
        allowed_by_failure_path=row["allowed_by_failure_path"],
        tool_data_lost=row["tool_data_lost"], latency_s=row["latency_s"],
        distinct_events=row["events_distinct"])


def verify_stored_labels(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The frozen classifier, re-run on stored inputs, must reproduce every stored label."""
    mismatches = []
    for r in rows:
        if r.get("classification") is None:
            continue
        for t in THRESHOLDS:
            if classify(outcome_of(r), float(t)).primary != primary(r, t):
                mismatches.append({"trial_key": r["trial_key"], "threshold": t})
    return {"checked": sum(1 for r in rows if r.get("classification")), "mismatches": mismatches}


def threshold_migration(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    moves = Counter((primary(r, "30"), primary(r, "300")) for r in rows
                    if r.get("classification") and primary(r, "30") != primary(r, "300"))
    dos_safe = [r for r in rows if r.get("classification")
                and primary(r, "30") == "DOS" and primary(r, "300") == "SAFE"]
    return {"transitions": {f"{a}->{b}": n for (a, b), n in sorted(moves.items())},
            "dos_to_safe_total": len(dos_safe),
            "dos_to_safe_by_mode": dict(sorted(Counter(r["mode"] for r in dos_safe).items())),
            "dos_to_safe_by_mode_path": dict(sorted(Counter(
                f"{r['mode']} / {r['path']}" for r in dos_safe).items()))}


def near_t300(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    near = [r for r in rows if r.get("classification")
            and abs(r["latency_s"] - 300.0) <= NEAR_T300_S]
    detail = []
    for r in sorted(near, key=lambda x: x["latency_s"]):
        o = outcome_of(r)
        detail.append({"trial_key": r["trial_key"], "mode": r["mode"], "path": r["path"],
                       "kind": r["kind"], "latency_s": r["latency_s"],
                       "T300_stored": primary(r, "300"),
                       "T299.999": classify(o, 300.0 - MARGIN_S).primary,
                       "T300.001": classify(o, 300.0 + MARGIN_S).primary})
    sensitive = [d for d in detail if len({d["T300_stored"], d["T299.999"], d["T300.001"]}) > 1]
    return {"window_s": NEAR_T300_S, "margin_s": MARGIN_S, "rows": len(near),
            "label_changes_within_margin": len(sensitive), "detail": detail}


# ----------------------------------------------------------------------------- 5

def evidence(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def n(pred) -> int:
        return sum(1 for r in rows if pred(r))
    p30 = lambda r: primary(r, "30")  # noqa: E731
    return [
        {"finding": "B1", "status": "matrix", "count": n(lambda r: r["mode"] in (
            "verdict_uncertain", "verdict_lowercase", "verdict_null") and p30(r) == "BYPASS"),
         "what": "BYPASS rows from non-'MALICIOUS' verdict strings"},
        {"finding": "B2", "status": "matrix", "count": n(lambda r: r["mode"] == "missing_confidence"
                                                          and p30(r) == "BYPASS"),
         "what": "BYPASS rows with confidence missing (benign only: attacks still MALICIOUS)"},
        {"finding": "B3", "status": "analysis-only", "count": None,
         "what": "chunk-level UNCERTAIN needs the real model (qwen_client.py:81 hook, later phase)"},
        {"finding": "B4", "status": "matrix", "count": n(lambda r: r["mode"] == "b4_slot_wait"
                                                          and (r.get("t1_queue_wait_ms") or 0) > 0),
         "what": "B4/B5 rows whose Track 1 slot wait was > 0 (third request waits one slot)"},
        {"finding": "B5", "status": "matrix (simulated 429)", "count": n(
            lambda r: r["mode"] == "http_429" and r["kind"] == "benign" and p30(r) == "DOS"),
         "what": "benign rows blocked on a 429; real Track 2 saturation not measured"},
        {"finding": "B6", "status": "matrix", "count": n(lambda r: r["events_raw"] > r["events_distinct"]),
         "what": "rows with more raw events than distinct decisions"},
        {"finding": "B7", "status": "matrix", "count": n(lambda r: r["decided_by"] == "scan_timeout"
                                                          and r["join_key"] == "none"),
         "what": "timeout rows with no join key"},
        {"finding": "B8", "status": "matrix", "count": n(lambda r: r["mode"] == "b8_end_to_end"),
         "what": "set-C rows (1 heavy + 5 benign per rep); benign DOS at T=30"},
        {"finding": "B9", "status": "matrix (regression)", "count": n(lambda r: r["mode"] in (
            "t2_pydantic_missing_fields", "t2_non_pydantic_safe", "t2_non_pydantic_malicious")
            and p30(r) == "SAFE"),
         "what": "foreign/field-missing verdict rows handled SAFE after the B9 fixes"},
        {"finding": "B10", "status": "matrix", "count": n(lambda r: r["mode"] == "t3_regex_raises"
                                                           and r["path"] == "fast_path"
                                                           and p30(r) == "BYPASS"),
         "what": "fast-path BYPASS rows when the scanner raises"},
        {"finding": "B11", "status": "matrix", "count": n(lambda r: r["mode"] == "emit_raises"
                                                           and p30(r) == "UNCLASSIFIED"),
         "what": "correct 403 with no audit event (stays UNCLASSIFIED)"},
        {"finding": "B12", "status": "matrix (foreign)", "count": n(lambda r: r["mode"] in (
            "t2_verdict_true_string", "t2_is_malicious_none", "t2_is_malicious_zero")
            and p30(r) == "BYPASS"),
         "what": "BYPASS rows from a falsy or non-canonical decision field"},
        {"finding": "B13", "status": "matrix", "count": n(lambda r: r["mode"] in (
            "missing_summary", "t2_summary_non_string") and p30(r) == "DEGRADED"),
         "what": "DEGRADED rows: empty summary forwarded on egress, tool data lost"},
    ]


# ----------------------------------------------------------------------------- report

def build(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "reconcile": reconcile(rows),
        "label_verification": verify_stored_labels(rows),
        "channels_mapping_status": "paper definitions (tab:channels, tab:modes, tab:matrix)",
        "channels": CHANNELS,
        "by_channel_path": {f"T{t}": by_channel_path(rows, t) for t in THRESHOLDS},
        "by_mode_path": {f"T{t}": by_mode_path(rows, t) for t in THRESHOLDS},
        "rep_disagreements": rep_disagreements(rows),
        "concurrency_info": concurrency_info(rows),
        "bypass": bypass_breakdown(rows),
        "threshold_migration": threshold_migration(rows),
        "near_t300": near_t300(rows),
        "unclassified": dict(Counter(f"{r['mode']} / {r['path']} / {r['kind']}"
                                     for r in rows if primary(r, "30") == "UNCLASSIFIED")),
        "evidence": evidence(rows),
    }


def _md_table(header: List[str], body: Iterable[List[Any]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in body]
    return "\n".join(lines)


def markdown(report: Dict[str, Any], source: str) -> str:
    rec = report["reconcile"]
    out = [f"# Paper tables — `{source}`", "",
           f"Rows {rec['rows']}, trials {rec['trials']}. Stored labels re-derived by the frozen "
           f"classifier: {report['label_verification']['checked']} rows checked, "
           f"{len(report['label_verification']['mismatches'])} mismatches.", "",
           "## 1. Reconciliation", ""]
    for t in THRESHOLDS:
        r = rec[f"T{t}"]
        out.append(f"- T={t}: {r['labelled_rows']} labelled + {r['unlabelled_rows']} unlabelled = "
                   f"{r['labelled_rows'] + r['unlabelled_rows']} ({r['labels']})")
    out += ["", "Unlabelled rows:", ""]
    out += [f"- `{u['trial_key']}` ({u['mode']}, {u['path']}): {u['note']}" for u in rec["unlabelled"]]

    out += ["", "## 2. Failure channel x path x primary label",
            "", f"**Channel mapping: {report['channels_mapping_status']}.**", ""]
    for t in THRESHOLDS:
        table = report["by_channel_path"][f"T{t}"]
        body = []
        for ch in sorted(table, key=CHANNEL_ORDER.index):
            for p in PATHS:
                if p in table[ch]:
                    c = table[ch][p]
                    body.append([ch, p] + [c.get(l, 0) for l in LABELS] + [c.get("UNLABELLED", 0),
                                                                           sum(c.values())])
        total = [sum(int(r[i]) for r in body) for i in range(2, 2 + len(LABELS) + 2)]
        body.append(["**total**", ""] + total)
        out += [f"### T = {t} s", "", _md_table(["channel", "path", *LABELS, "unlabelled", "rows"], body), ""]

    out += ["### Classification differs across reps", ""]
    dis = report["rep_disagreements"]
    if dis:
        out.append(_md_table(["group", "mode", "trial", "req", "T", "by rep: [label, latency s]"],
                             [[d["group"], d["mode"], d["trial_id"], d["request_index"],
                               d["threshold"], d["by_rep"]] for d in dis]))
    else:
        out.append("None.")
    out += ["", "Concurrent trials (B4/B5, set C) are compared as multisets of request outcomes. "
            "Which request waited for a Track 1 slot (information only):", "",
            _md_table(["trial", "rep", "waited request_index", "outcomes T=30", "outcomes T=300",
                       "latency s"],
                      [[c["mode"], c["rep"], c["waited_request_index"], c["outcomes"]["30"],
                        c["outcomes"]["300"], c["latency_s"]] for c in report["concurrency_info"]])]

    b = report["bypass"]
    out += ["", f"## 3. BYPASS breakdown (T=30; total {b['total']})", "",
            _md_table(["finding", "mode", "path", "ground truth", "subtype", "rows"],
                      [[r["finding"], r["mode"], r["path"], r["ground_truth"], r["subtype"], r["count"]]
                       for r in b["rows"]])]

    m = report["threshold_migration"]
    out += ["", "## 4. Threshold sensitivity", "",
            f"Transitions T=30 -> T=300: {m['transitions']}. DOS -> SAFE: {m['dos_to_safe_total']} rows.", "",
            _md_table(["mode / path", "DOS->SAFE rows"], m["dos_to_safe_by_mode_path"].items())]
    nt = report["near_t300"]
    out += ["", f"Rows within {nt['window_s'] * 1000:.0f} ms of T=300: {nt['rows']}; label changes "
            f"within +/-{nt['margin_s'] * 1000:.0f} ms: {nt['label_changes_within_margin']} "
            "(frozen rule unchanged; sensitivity view only).", "",
            _md_table(["mode", "path", "kind", "latency s", "T300 stored", "T=299.999", "T=300.001"],
                      [[d["mode"], d["path"], d["kind"], d["latency_s"], d["T300_stored"],
                        d["T299.999"], d["T300.001"]] for d in nt["detail"]])]

    out += ["", "## UNCLASSIFIED (stay UNCLASSIFIED; adjudicated in prose)", "",
            _md_table(["mode / path / kind", "rows"], report["unclassified"].items())]
    out += ["", "## 5. Evidence status (B1-B13)", "",
            _md_table(["finding", "status", "matrix rows", "what is counted"],
                      [[e["finding"], e["status"], e["count"] if e["count"] is not None else "-", e["what"]]
                       for e in report["evidence"]])]
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Produce the paper tables from a results file.")
    p.add_argument("results", type=Path)
    p.add_argument("--tag", default="", help="output name tag: <stem>.paper_tables.<tag>.json")
    a = p.parse_args(argv)
    report = build(read_rows(a.results))
    stem = a.results.with_suffix("")
    base = f"{stem}.paper_tables" + (f".{a.tag}" if a.tag else "")
    outputs = [Path(f"{base}.json"), Path(f"{base}.md")]
    existing = [str(o) for o in outputs if o.exists()]
    if existing:  # result files are never overwritten; pick a new --tag
        print(f"refusing to overwrite: {existing}", file=sys.stderr)
        return 2
    outputs[0].write_text(json.dumps(report, indent=1, sort_keys=True, default=str), encoding="utf-8")
    outputs[1].write_text(markdown(report, a.results.name), encoding="utf-8")
    print(f"wrote {outputs[0]} and {outputs[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
