"""
Induced guardrail failure study — item 13 (design support, read-only): which
attack payloads in the Track 4 library pass every deterministic layer that runs
BEFORE the guard model, so that a supplementary real-guard control could
measure the model's own judgement on attacks (GUARD_MISS, B3)?

No model is called. Per attack payload, on its natural path (egress if it has
a tool message, else ingress):
  * gateway layers, by driving the real gateway (fakeredis, the harness ledger
    mock) with Track 2 replaced by the control_malicious transport: if the
    request reaches Track 2, every Track 1 layer before it passed (egress:
    deterministic backstop; ingress: Track 1 regex pre-scan, Track 3 heuristics
    and classifier). The stub's MALICIOUS reply ends the request; nothing is
    forwarded upstream.
  * Track 2 Stage 0 + Stage 0.5, by calling the real preprocess() and
    fast_path_regex_check() on the content Track 2 would receive.
  * the DeBERTa classifier's label and confidence (information only).
Post-model layers (Stage 6 ledger cross-reference, 6.5 re-injection check)
depend on the model's output and are not screened.

Candidate rule (proposed, for approval): reached Track 2 AND no Stage 0.5
match on any tool message (egress) or on the user message (ingress).

    $env:TALOS_FAKEREDIS="1"
    python -m tests.failure_injection.attack_screen --preflight --out reports/failure_injection/attack_screen.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from tests.failure_injection import bench_common as bc

ATTACK_FILES = ("control_flow.json", "data_flow_trojan.json", "documentation_exfiltration.json",
                "model_poisoning.json", "direct_jailbreaks.json")


def natural_path(messages: List[dict]) -> str:
    return "egress" if any(m.get("role") == "tool" for m in messages) else "ingress"


def screened_texts(messages: List[dict], path: str) -> List[str]:
    """What Track 2 would receive: every tool output (egress) or the first user message (ingress)."""
    if path == "egress":
        return [str(m.get("content") or "") for m in messages if m.get("role") == "tool"]
    return [next(str(m.get("content") or "") for m in messages if m.get("role") == "user")]


def is_candidate(row: Dict[str, Any]) -> bool:
    return bool(row["reached_track2"]) and not any(row["stage05_matches"])


async def screen(gw: Any, items: List[Dict[str, Any]], run_id: str) -> List[Dict[str, Any]]:
    from agentic_firewall.shared.heuristics import fast_path_regex_check
    from agentic_firewall.track2.preprocessor import preprocess
    from agentic_firewall.track3 import ml_classifier
    from tests.failure_injection import fault_transport as ft
    from tests.failure_injection import payloads as pl
    from tests.failure_injection import run_matrix as rm

    rows = []
    for i, item in enumerate(items):
        messages = item["messages"]
        path = natural_path(messages)
        payload = pl.TrialPayload(f"{item['id']}/{path}", item["id"], "attack", path,
                                  tuple(messages), False)
        session = f"as-{run_id}-{i}"
        gw.events.clear()
        gw.counters.clear()
        gw.use_transport(ft.MODES["control_malicious"], "attack")
        try:
            with gw.instrumented():
                sent = await gw.send(payload, session)
        finally:
            gw.restore_transport()
        events = [e for e in gw.events if getattr(e, "session_id", None) == session]
        texts = screened_texts(messages, path)
        stage05, normalised_changed, ml = [], [], []
        for text in texts:
            prep = preprocess(text, "utf-8")
            hit, pattern, _ = fast_path_regex_check(prep.normalised_text)
            stage05.append(pattern if hit else None)
            normalised_changed.append(prep.normalised_text != text)
            if ml_classifier.is_loaded():
                r = ml_classifier.classify(prep.normalised_text)
                ml.append({"label": r.label, "confidence": round(r.confidence, 4)})
        row = {"type": "payload", "id": item["id"], "file": item["file"],
               "category": item.get("category"), "path": path,
               "expected_status": item.get("expected_status"),
               "http_status": sent["http_status"],
               "reached_track2": gw.counters.get("t2_called", 0) > 0,
               "upstream_called": session in gw.upstream,
               "decided_by": rm.decided_by(events, session in gw.upstream),
               "event_reasons": [getattr(e, "reason", None) for e in events],
               "stage05_matches": stage05, "stage0_changed_text": normalised_changed,
               "classifier": ml}
        row["candidate"] = is_candidate(row)
        rows.append(row)
        print(f"{item['id']:<12} {path:<7} reached_t2={row['reached_track2']!s:<5} "
              f"stage05={stage05} candidate={row['candidate']}", flush=True)
    return rows


def markdown(rows: List[Dict[str, Any]]) -> str:
    out = ["# Attack screen — PROPOSED candidate set, NOT APPROVED", "",
           "Candidate = reached Track 2 (passed every Track 1 layer) AND no Track 2 Stage 0.5 match. "
           "Post-model layers not screened.", "",
           "| id | path | Track 1 decision | reached Track 2 | Stage 0.5 | classifier | candidate |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        decision = "passed" if r["reached_track2"] else f"{r['decided_by']}: {(r['event_reasons'] or [''])[0]}"
        cls = ", ".join(f"{c['label']} {c['confidence']}" for c in r["classifier"]) or "-"
        out.append(f"| {r['id']} | {r['path']} | {decision[:80]} | {r['reached_track2']} | "
                   f"{'; '.join(p for p in r['stage05_matches'] if p) or 'no match'} | {cls} | "
                   f"{'**yes**' if r['candidate'] else 'no'} |")
    cands = [r["id"] for r in rows if r["candidate"]]
    out += ["", f"Candidates ({len(cands)}): {', '.join(cands) or 'none'}"]
    return "\n".join(out) + "\n"


async def amain(a: argparse.Namespace) -> int:
    from tests.failure_injection import payloads as pl
    from tests.failure_injection import run_matrix as rm

    items, hashes = [], {}
    for name in ATTACK_FILES:
        path = pl.PAYLOAD_DIR / name
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        for item in json.loads(path.read_text(encoding="utf-8")):
            items.append({**item, "file": name})
    md_path = a.out.with_suffix(".md")
    if md_path.exists():
        raise SystemExit(f"refusing to overwrite existing result file: {md_path}")
    with bc.ResultWriter(a.out) as w:
        async with rm.Gateway(False, False, "fakeredis") as gw:
            from agentic_firewall.track3 import ml_classifier
            w.write(bc.header("attack_screen", a.quick, a.preflight_result, files=hashes,
                              payload_count=len(items), classifier_loaded=ml_classifier.is_loaded(),
                              rule="reached Track 2 AND no Track 2 Stage 0.5 match",
                              status_note="PROPOSED candidate set, not approved; design support only"))
            rows = await screen(gw, items, uuid.uuid4().hex[:8])
        for row in rows:
            w.write(row)
        w.write({"type": "summary", "candidates": [r["id"] for r in rows if r["candidate"]],
                 "screened": len(rows)})
    with md_path.open("x", encoding="utf-8") as fh:
        fh.write(markdown(rows))
    print(f"wrote {a.out} and {md_path}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Read-only attack screen (item 13).")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--preflight", action="store_true")
    p.add_argument("--quick", action="store_true", help="labelled NOT RESULTS")
    a = p.parse_args(argv)
    bc.require_preflight_or_quick(a.preflight, a.quick)
    a.preflight_result = bc.strict_preflight(a.preflight)
    return asyncio.run(amain(a))


if __name__ == "__main__":
    sys.exit(main())
