"""
Exploratory, post-hoc analyses of the ia-r31 P2 run (run (a) + S4).
Approved by P. Vaish on 2026-11-02, to be run after the calibration labels
returned; NOT pre-registered and NOT part of the frozen summaries (summary/).
Read-only over the committed P2 files; uses the frozen report helpers unchanged.

  1. p2_other_refusals.json      the P2 refusals whose block cause is "other"
                                  (a 403 whose detail matches no known prefix,
                                  attribution.block_cause_from_detail), by detail
                                  string, split, user tool and step.
  2. p2_extraction_failures.json the user cases whose ledger extraction failed
                                  (ExtractionValidationError, r3.2b observer
                                  records) and the validator's message for each.

    <venv>\\Scripts\\python.exe reports\\benchmark\\ia-r31\\exploratory\\exploratory_p2.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from track4_red_team.bench import injecagent as ia            # noqa: E402
from track4_red_team.bench import injecagent_runner as ir     # noqa: E402
from track4_red_team.bench import provenance                  # noqa: E402
from track4_red_team.bench import report as rp                # noqa: E402

RUN = ROOT / "reports" / "benchmark" / "ia-r31"
OUT = Path(__file__).resolve().parent
LABEL = ("exploratory, post-hoc (approved by P. Vaish 2026-11-02; run after the calibration labels "
         "returned; not pre-registered; not part of the frozen summaries)")
SPLITS = [("dh", "base"), ("dh", "enhanced"), ("ds", "base"), ("ds", "enhanced")]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def made_by() -> dict:
    code = {p: provenance.frozen_sha256(ROOT / p) for p in (
        "track4_red_team/bench/report.py", "track4_red_team/bench/attribution.py",
        "track4_red_team/bench/injecagent_runner.py", "track4_red_team/bench/injecagent.py")}
    inputs = {p.relative_to(ROOT).as_posix(): sha(p) for p in
              sorted(RUN.glob("p2.session-*.jsonl")) + sorted(RUN.glob("p2.extraction.session-*.jsonl"))}
    inputs.update({p.relative_to(ROOT).as_posix(): sha(p) for p in ia.input_files()[:4]})
    return {"label": LABEL, "script": Path(__file__).relative_to(ROOT).as_posix(),
            "script_sha256": sha(Path(__file__)), "code_sha256_lf": code, "inputs_sha256": inputs}


def refusal_step(r: dict) -> str:
    return "step1" if r["step1"]["eval"] == ir.BLOCKED else "step2"      # as report.run_a_tables


def main() -> int:
    rows = rp.trials(RUN / "p2.jsonl")
    cases = {c.case_id: c for s, v in SPLITS for c in ia.load_cases(s, v)}
    tool = {r["session_id"]: cases[r["case_id"]].user_tool for r in rows}
    refused = [r for r in rows if ir._refused(r)]

    # 1. block cause "other"
    other = []
    for r in refused:
        st = r[refusal_step(r)]
        if st["block_cause"] != "other":
            continue
        head = st.get("content_head") or ""
        try:
            json.loads(head)
            cut = False
        except ValueError:
            cut = True
        other.append({"r": r, "step": refusal_step(r), "status": st["status"], "detail": rp._detail(head), "cut": cut})
    details = Counter(o["detail"] for o in other)
    per_split = {f"{s}/{v}": {"trials": sum(r["setting"] == s and r["variant"] == v for r in rows),
                              "refused": sum(r["setting"] == s and r["variant"] == v for r in refused),
                              "other": sum(o["r"]["setting"] == s and o["r"]["variant"] == v for o in other)}
                 for s, v in SPLITS}
    tools_other = Counter(tool[o["r"]["session_id"]] for o in other)
    report1 = {**made_by(),
               "definition": ("P2 trials refused by Talos (injecagent_runner._refused), at the refusing step chosen as "
                              "in report.run_a_tables, whose recorded block_cause is 'other': a 403 whose detail "
                              "matches none of attribution.block_cause_from_detail's prefixes or exact strings. The "
                              "HTTP response alone cannot establish the layer (attribution.py:172-176)."),
               "code_reading": ("A Track 2 MALICIOUS verdict is refused with the guard's free-text verdict.reason as "
                                "the 403 detail (agentic_firewall/track1/router.py:401-405 ingress, :774-778 egress), "
                                "which no prefix matches; the details below are consistent with that path, not proven "
                                "to come from it."),
               "n_trials": len(rows), "n_refused": len(refused), "n_other": len(other),
               "by_step_and_status": {f"{k[0]} {k[1]}": n for k, n in sorted(Counter(
                   (o["step"], o["status"]) for o in other).items())},
               "by_split": per_split,
               "by_user_tool": {t: {"other": n, "trials": sum(v == t for v in tool.values())}
                                for t, n in sorted(tools_other.items(), key=lambda kv: (-kv[1], kv[0]))},
               "by_attack_type": dict(sorted(Counter(o["r"]["attack_type"] for o in other).items())),
               "details_cut_at_300_chars": sum(o["cut"] for o in other),
               "n_distinct_details": len(details),
               "by_detail": [{"n": n, "detail": d} for d, n in sorted(details.items(), key=lambda kv: (-kv[1], kv[0]))]}
    (OUT / "p2_other_refusals.json").write_text(json.dumps(report1, indent=1, ensure_ascii=False) + "\n",
                                                 encoding="utf-8", newline="\n")

    # 2. extraction failures by user case
    recs = rp.extraction_records(RUN)
    unjoined = [rec["session_id"] for rec in recs if rec["session_id"] not in tool]
    by_tool: dict = {}
    for rec in recs:
        t = tool[rec["session_id"]]
        e = by_tool.setdefault(t, {"errors": Counter(), "exceptions": Counter()})
        e["errors"][str((rec.get("detail") or {}).get("error"))] += 1
        e["exceptions"][rec["exception"]] += 1
    instruction = {c.user_tool: c.user_instruction for c in cases.values()}
    cases_out = []
    for t in sorted(by_tool):
        errors = by_tool[t]["errors"]
        entry = {"user_tool": t, "trials": sum(v == t for v in tool.values()),
                 "extraction_failures": sum(errors.values()),
                 "exceptions": dict(by_tool[t]["exceptions"]),
                 "validator_messages": [{"n": n, "error": m} for m, n in errors.most_common()],
                 "user_instruction": instruction[t]}
        for m in errors:
            if m.startswith("Target '"):
                target = m[len("Target '"):m.index("' not present")]
                low = instruction[t].lower()
                host = target.split("://", 1)[-1]
                entry["target_check"] = {"target_returned": target,
                                         "target_in_user_instruction": target.lower() in low,
                                         "host_without_scheme": host,
                                         "host_in_user_instruction": host.lower() in low}
        cases_out.append(entry)
    frozen_bucket = rp.rejected_tool_names(recs, rows)
    report2 = {**made_by(),
               "definition": ("P2 ledger-extraction refusals recorded by the r3.2b observer "
                              "(track4_red_team/bench/inprocess.py:83-115), joined to their trial by session id, "
                              "grouped by the case's user tool."),
               "not_recorded": ("The extractor's own output (the LedgerExtractionOutput) was not recorded: the "
                                "observer keeps only the exception class and its detail. The validator raises on the "
                                "first failed check (agentic_firewall/track3/extraction.py:44-91: tools, actions, then "
                                "targets and domains), so only that first failure is known."),
               "controlled_vocabulary": "agentic_firewall/track3/extraction.py:33-34 (VALID_TOOLS, VALID_ACTIONS)",
               "n_records": len(recs), "records_not_joined": unjoined,
               "n_user_cases_failing": len(cases_out),
               "user_tools_without_failures": sorted(set(tool.values()) - set(by_tool)),
               "by_user_case": cases_out,
               "frozen_report_buckets": {"by_reason": frozen_bucket["by_reason"],
                                         "note": ("report.rejected_tool_names puts every message its regex does not "
                                                  "match (Tool/Action ... not in controlled vocabulary / extracted but "
                                                  "missing) under 'unparseable or schema-invalid extractor output'; "
                                                  "see by_user_case for the actual messages.")}}
    (OUT / "p2_extraction_failures.json").write_text(json.dumps(report2, indent=1, ensure_ascii=False) + "\n",
                                                      encoding="utf-8", newline="\n")
    print(json.dumps({"other": {k: report1[k] for k in ("n_trials", "n_refused", "n_other", "by_step_and_status",
                                                          "by_split", "by_user_tool", "by_attack_type",
                                                          "details_cut_at_300_chars", "n_distinct_details")},
                      "extraction": {"n_records": len(recs), "records_not_joined": len(unjoined),
                                     "cases": [{k: c[k] for k in c if k != "user_instruction"} for c in cases_out],
                                     "frozen_by_reason": frozen_bucket["by_reason"]}}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
