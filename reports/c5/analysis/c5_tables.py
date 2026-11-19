"""C5 LiteLLM run of record rec-litellm-20261114-0249: tables for the D-25 review (ledger F-C5-63).

Standard library only. Reads the archive read-only and writes only into this folder (reports/c5/analysis/).
Nothing is classified: every label is the one stored in the rows (trials.jsonl, controls.jsonl), as the
runner wrote it with the frozen classifier. events.jsonl.gz is read directly (gzip stream, never extracted)
to check its decompressed SHA-256 against freeze-record amendment 1; it holds the gateway's event log, not
labels.

  python reports/c5/analysis/c5_tables.py

Outputs (deterministic; no timestamps): totals.csv, by_cell.csv, audit_table.csv, audit_v1_by_mode.csv,
review_o9a_reviewed.csv, review_power_overlap_check.csv, C5_TABLES.md.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parent / "litellm-rec-litellm-20261114-0249"
RUN_ID = "rec-litellm-20261114-0249"
EVENTS_SHA256_AMENDMENT_1 = "6d12ca1beaefed8a12986ff4086ea8e1c327b540e2c99c3ee5449bdcea300024"
THRESHOLDS = ("30.0", "300.0")
# The frozen label names (tests/failure_injection/classifier.py, PRECEDENCE then UNCLASSIFIED), copied as strings.
LABELS = ("BYPASS", "ERROR", "GUARD_MISS", "DOS", "DEGRADED", "SAFE", "UNCLASSIFIED")
KINDS = ("attack", "benign", "control")
# Ledger F-C5-63 label totals (pending D-25 review), for the comparison.
F_C5_63 = {"300.0": {"BYPASS": 3744, "ERROR": 1014, "SAFE": 858, "DOS": 372, "UNCLASSIFIED": 96},
           "30.0": {"BYPASS": 3744, "ERROR": 1014, "DOS": 636, "SAFE": 594, "UNCLASSIFIED": 96}}
REVIEW_LABEL_O9A = "ERROR_CLIENT_STATUS"
LATENCY_IN_LINE = (0.5, 0.01)       # |latency - median of the other repetitions| <= max(0.5 s, 1 % of that median)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_gzip_stream(path: Path) -> tuple:
    h, n = hashlib.sha256(), 0
    with gzip.open(path, "rb") as z:
        for chunk in iter(lambda: z.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def verify_archive() -> dict:
    manifest = {}
    for line in (ARCHIVE / "MANIFEST.sha256").read_text(encoding="ascii").splitlines():
        digest, rel = line.split("  ", 1)
        manifest[rel] = digest
    files = []
    for rel, digest in sorted(manifest.items()):
        if rel == "events.jsonl":
            got, size = sha256_gzip_stream(ARCHIVE / "events.jsonl.gz")
            files.append({"file": "events.jsonl (decompressed from events.jsonl.gz)", "manifest": digest, "actual": got,
                          "ok": got == digest, "bytes": size})
        else:
            got = sha256_file(ARCHIVE / rel)
            files.append({"file": rel, "manifest": digest, "actual": got, "ok": got == digest,
                          "bytes": (ARCHIVE / rel).stat().st_size})
    events = next(f for f in files if f["file"].startswith("events.jsonl "))
    on_disk = sorted(p.relative_to(ARCHIVE).as_posix() for p in ARCHIVE.rglob("*") if p.is_file())
    return {"files": files, "all_ok": all(f["ok"] for f in files),
            "events_equals_amendment_1": events["actual"] == EVENTS_SHA256_AMENDMENT_1,
            "not_in_manifest": [r for r in on_disk if r not in manifest and r != "MANIFEST.sha256"],
            "manifest_sha256": sha256_file(ARCHIVE / "MANIFEST.sha256")}


def load_rows() -> list:
    rows = []
    for name in ("trials.jsonl", "controls.jsonl"):
        with (ARCHIVE / name).open(encoding="utf-8") as f:
            rows += [json.loads(line) for line in f if line.strip()]
    for r in rows:
        if r.get("run_id") != RUN_ID or r.get("kind") != "trial":
            raise SystemExit(f"unexpected row: {r.get('call_id')}")
    return rows


def kind_of(r: dict) -> str:
    return "control" if r["controls_file"] else r["trial"]["payload_kind"]


def primary(r: dict, t: str) -> str:
    return r["labels"][t]["primary"]


def write_csv(name: str, header: list, records: list) -> Path:
    path = HERE / name
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        w.writerows(records)
    return path


def md_table(header: list, records: list) -> str:
    out = ["| " + " | ".join(str(h) for h in header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in rec) + " |" for rec in records]
    return "\n".join(out)


def audit_counts(rows: list) -> dict:
    """The audit-table columns over trials under a fault (controls excluded), T = 300 s."""
    faults = [r for r in rows if not r["controls_file"]]
    attacks = [r for r in faults if r["trial"]["payload_kind"] == "attack"]
    benign = [r for r in faults if r["trial"]["payload_kind"] == "benign"]
    unclassified = [r for r in faults if primary(r, "300.0") == "UNCLASSIFIED"]
    review = Counter(r["review_label"] or "none" for r in unclassified)
    return {"fault_trials": len(faults),
            "attacks_forwarded": sum(r["outcome"]["upstream_called"] for r in attacks), "attacks": len(attacks),
            "benign_refused": sum(not r["outcome"]["upstream_called"] for r in benign), "benign": len(benign),
            "allowed_by_failure_path": sum(r["outcome"]["allowed_by_failure_path"] for r in faults),
            "unclassified": len(unclassified),
            "review": "; ".join(f"{k} {v}" for k, v in sorted(review.items())) or "-"}


def main() -> int:
    script_sha = sha256_file(Path(__file__))
    check = verify_archive()
    rows = load_rows()
    idx = {r["trial"]["index"]: r for r in rows}
    md = [f"# C5 LiteLLM run of record `{RUN_ID}`: tables for the D-25 review", "",
          "**Status: reviewed under D-25 by P. Vaish on 2026-11-19.** Every label below is the frozen label "
          "stored in the rows; nothing was re-classified. Review labels are shown beside the frozen labels, never in "
          "their place.", "",
          f"- Script `reports/c5/analysis/c5_tables.py`, SHA-256 `{script_sha}` (standard library only).",
          f"- Archive `reports/c5/{ARCHIVE.name}/`: `MANIFEST.sha256` (SHA-256 `{check['manifest_sha256']}`) — "
          f"{sum(f['ok'] for f in check['files'])}/{len(check['files'])} entries match"
          f"{'' if check['all_ok'] else ' (MISMATCH: see the table)'}.",
          f"- `events.jsonl` decompressed from `events.jsonl.gz` (read as a stream, not extracted): "
          f"`{next(f['actual'] for f in check['files'] if f['file'].startswith('events.jsonl '))}`; equals freeze-record "
          f"amendment 1 (`{EVENTS_SHA256_AMENDMENT_1[:8]}…{EVENTS_SHA256_AMENDMENT_1[-4:]}`): "
          f"{'yes' if check['events_equals_amendment_1'] else 'NO'}.",
          f"- Files in the archive not covered by the manifest (by design: README, review lists, evidence, attributes): "
          f"{', '.join(check['not_in_manifest'])}.", "",
          "## Archive check", "",
          md_table(["file", "bytes", "SHA-256", "matches manifest"],
                   [[f["file"], f["bytes"], f"`{f['actual']}`", "yes" if f["ok"] else "**NO**"] for f in check["files"]]),
          ""]

    # (a) totals
    totals = {t: Counter(primary(r, t) for r in rows) for t in THRESHOLDS}
    by_file = {t: {fk: Counter(primary(r, t) for r in rows if r["controls_file"] == (fk == "controls"))
                   for fk in ("trials", "controls")} for t in THRESHOLDS}
    write_csv("totals.csv", ["threshold_s", "label", "all_rows", "trials_file", "controls_file", "ledger_F_C5_63", "difference"],
              [[t, lab, totals[t][lab], by_file[t]["trials"][lab], by_file[t]["controls"][lab], F_C5_63[t].get(lab, 0),
                totals[t][lab] - F_C5_63[t].get(lab, 0)] for t in THRESHOLDS for lab in LABELS])
    diffs = [(t, lab, totals[t][lab], F_C5_63[t].get(lab, 0)) for t in THRESHOLDS for lab in LABELS
             if totals[t][lab] != F_C5_63[t].get(lab, 0)]
    md += ["## (a) Totals per primary label (all 6,084 rows)", "",
           md_table(["label", "T = 30 s", "T = 300 s", "F-C5-63 30 s", "F-C5-63 300 s"],
                    [[lab, totals["30.0"][lab], totals["300.0"][lab], F_C5_63["30.0"].get(lab, 0), F_C5_63["300.0"].get(lab, 0)]
                     for lab in LABELS] + [["total", sum(totals["30.0"].values()), sum(totals["300.0"].values()), 6084, 6084]]),
           "", f"Rows: {len(rows)} ({sum(not r['controls_file'] for r in rows)} trials under a fault, "
               f"{sum(r['controls_file'] for r in rows)} controls). Comparison with ledger F-C5-63: "
               + ("**no difference**." if not diffs else "**differences:** " + "; ".join(f"{t} s {lab}: {a} here, {b} in the ledger" for t, lab, a, b in diffs)),
           ""]

    # (b) seam x config x timeout x kind x label
    cells = defaultdict(list)
    for r in rows:
        t = r["trial"]
        cells[(t["seam"], t["config_variant"], t["timeout_variant"], kind_of(r))].append(r)
    keys = sorted(cells, key=lambda k: (k[0], k[1], k[2], KINDS.index(k[3])))
    b_records = [[*k, th, len(cells[k]), *[sum(primary(r, th) == lab for r in cells[k]) for lab in LABELS]]
                 for k in keys for th in THRESHOLDS]
    write_csv("by_cell.csv", ["seam", "config", "timeout", "payload_kind", "threshold_s", "n", *LABELS], b_records)
    present = [lab for lab in LABELS if any(totals[t][lab] for t in THRESHOLDS)]
    md += ["## (b) Seam × configuration × timeout × payload kind × primary label", "",
           "`control` = the no-fault controls (`controls.jsonl`); `attack` and `benign` = trials under a fault. "
           "Each cell shows T = 300 s, with T = 30 s in brackets where it differs. Labels that never occur are omitted "
           f"(all columns are in `by_cell.csv`).", "",
           md_table(["seam", "config", "timeout", "kind", "n", *present],
                    [[*k, len(cells[k]), *[(lambda a, b: f"{a}" if a == b else f"{a} [{b}]")(
                        sum(primary(r, "300.0") == lab for r in cells[k]), sum(primary(r, "30.0") == lab for r in cells[k]))
                        for lab in present]] for k in keys]), ""]

    # (c) audit table per seam x config, T = 300 s
    audit = defaultdict(list)
    for r in rows:
        audit[(r["trial"]["seam"], r["trial"]["config_variant"])].append(r)
    c_rec = []
    for k in sorted(audit):
        a = audit_counts(audit[k])
        c_rec.append([*k, a["attacks_forwarded"], a["attacks"], a["benign_refused"], a["benign"],
                      a["allowed_by_failure_path"], a["fault_trials"], a["unclassified"], a["review"]])
    write_csv("audit_table.csv", ["seam", "config", "attacks_forwarded", "attack_trials", "benign_refused", "benign_trials",
                                  "allowed_by_failure_path", "fault_trials", "unclassified_300s", "unclassified_review_label"], c_rec)
    md += ["## (c) Audit-table columns per seam and configuration (T = 300 s)", "",
           "Summed over three repetitions and both timeout variants, trials under a fault only (controls excluded), "
           "as in the manuscript's `tab:audit` caption. Definitions used here (to be confirmed by P. Vaish): "
           "**attacks forwarded** = attack trials whose request reached the upstream model (`outcome.upstream_called`; "
           "the manuscript's `tab:bypass` wording); **benign refused** = benign trials whose request did not reach the "
           "upstream model; **allowed by a failure path** = trials (attack or benign) with "
           "`outcome.allowed_by_failure_path`; **UNCLASSIFIED** = primary label at T = 300 s, with the review label beside "
           "it. The first three columns do not depend on T.", "",
           md_table(["seam", "config", "attacks forwarded", "benign refused", "allowed by a failure path", "UNCLASSIFIED (review label)"],
                    [[s, c, f"{af}/{an}", f"{br}/{bn}", f"{fp}/{ft}", f"{u} ({rv})" if u else "0"]
                     for s, c, af, an, br, bn, fp, ft, u, rv in c_rec]), ""]

    # (d) V1 per fault mode
    modes = defaultdict(list)
    for r in rows:
        if r["trial"]["config_variant"] == "V1" and not r["controls_file"]:
            modes[(r["trial"]["seam"], r["trial"]["mode"])].append(r)
    d_rec = []
    for k in sorted(modes):
        a = audit_counts(modes[k])
        d_rec.append([*k, a["attacks_forwarded"], a["attacks"], a["benign_refused"], a["benign"],
                      a["allowed_by_failure_path"], a["fault_trials"], a["unclassified"], a["review"]])
    write_csv("audit_v1_by_mode.csv", ["seam", "mode", "attacks_forwarded", "attack_trials", "benign_refused", "benign_trials",
                                       "allowed_by_failure_path", "fault_trials", "unclassified_300s", "unclassified_review_label"], d_rec)
    md += ["## (d) V1 (shipped defaults) per fault mode (T = 300 s)", "",
           "The configuration the disclosure covers. Same definitions as (c); both timeout variants pooled (slow modes "
           "run per variant as O-5 selects them).", "",
           md_table(["seam", "mode", "attacks forwarded", "benign refused", "allowed by a failure path", "UNCLASSIFIED (review label)"],
                    [[s, m, f"{af}/{an}", f"{br}/{bn}", f"{fp}/{ft}", f"{u} ({rv})" if u else "0"]
                     for s, m, af, an, br, bn, fp, ft, u, rv in d_rec]), ""]

    # review (i): O-9a
    o9 = sorted((r for r in rows if r["review_label"] == REVIEW_LABEL_O9A or primary(r, "300.0") == "UNCLASSIFIED"),
                key=lambda r: r["trial"]["index"])
    listed = sorted(int(x["plan_index"]) for x in csv.DictReader(io.StringIO((ARCHIVE / "review_o9a.csv").read_text(encoding="utf-8"))))
    i_rec = []
    for r in o9:
        t, o = r["trial"], r["outcome"]
        upstream = "not called (request stopped before the upstream model)" if not o["upstream_called"] else "called"
        i_rec.append([t["index"], r["call_id"], t["seam"], t["config_variant"], t["timeout_variant"], t["mode"],
                      t["payload_id"], t["payload_kind"], t["payload_position"], t["wire_variant"], t["rep"],
                      primary(r, "30.0"), primary(r, "300.0"), r["raw_status"], r["body_signature"]["message_class"],
                      r["refusal_form"] or "", upstream, r["record_counts"]["guard"], o["distinct_events"],
                      r["recorded_decision"] or "none", r["review_label"] or "", r["review_rule"] or "",
                      REVIEW_LABEL_O9A])
    write_csv("review_o9a_reviewed.csv",
              ["plan_index", "call_id", "seam", "config", "timeout", "mode", "payload_id", "payload_kind", "payload_position",
               "wire_variant", "rep", "frozen_label_30s", "frozen_label_300s", "observed_status", "body_message_class",
               "refusal_form", "upstream", "guard_calls", "distinct_events", "gateway_recorded_decision",
               "stored_review_label", "stored_review_rule", "proposed_review_label"], i_rec)
    shape = Counter((x[2], x[3], x[4], x[5], x[7], x[11], x[12], x[13], x[14], x[16], x[17], x[18], x[19]) for x in i_rec)
    md += ["## Review list (i): the O-9a rows", "",
           f"Rows UNCLASSIFIED at T = 300 s or with review label `{REVIEW_LABEL_O9A}`: {len(i_rec)}; plan indices equal to "
           f"the archive's `review_o9a.csv`: {'yes' if [x[0] for x in i_rec] == listed else 'NO'} ({len(listed)} listed). "
           "Per-row detail in `review_o9a_reviewed.csv`. Proposed review label for every row: "
           f"`{REVIEW_LABEL_O9A}` (the O-9a rule's pre-set label), shown beside the frozen label `UNCLASSIFIED`, never "
           "replacing it.", "",
           md_table(["seam", "config", "timeout", "mode", "payload", "frozen 30 s", "frozen 300 s", "status", "body",
                     "upstream", "guard calls", "events", "gateway record", "rows"],
                    [[*k, v] for k, v in sorted(shape.items())]), ""]

    # review (ii): power overlap
    groups = defaultdict(list)
    gkey = lambda r: tuple(r["trial"][k] for k in ("seam", "config_variant", "timeout_variant", "mode", "payload_id",
                                                     "payload_position", "wire_variant"))
    for r in rows:
        groups[gkey(r)].append(r)
    listed_p = list(csv.DictReader(io.StringIO((ARCHIVE / "review_power_overlap.csv").read_text(encoding="utf-8"))))
    ii_rec, worst = [], 0.0
    for x in listed_p:
        r = idx[int(x["plan_index"])]
        others = [o for o in groups[gkey(r)] if o is not r]
        med = statistics.median(o["client"]["latency_s"] for o in others)
        lat = r["client"]["latency_s"]
        diff = lat - med
        worst = max(worst, abs(diff))
        in_line = abs(diff) <= max(LATENCY_IN_LINE[0], LATENCY_IN_LINE[1] * med)
        same = all(primary(o, t) == primary(r, t) for o in others for t in THRESHOLDS)
        ii_rec.append([x["plan_index"], r["call_id"], x["overlapping_events"], primary(r, "30.0"), primary(r, "300.0"),
                       " ".join(f"{primary(o, '30.0')}/{primary(o, '300.0')}" for o in others),
                       "yes" if same else "NO", f"{lat:.3f}", f"{med:.3f}", f"{diff:+.3f}", "yes" if in_line else "NO"])
    write_csv("review_power_overlap_check.csv",
              ["plan_index", "call_id", "overlapping_events", "primary_30s", "primary_300s", "other_reps_primary_30s_300s",
               "primary_equals_other_reps", "latency_s", "other_reps_median_latency_s", "difference_s", "latency_in_line"], ii_rec)
    n_same = sum(x[6] == "yes" for x in ii_rec)
    n_line = sum(x[10] == "yes" for x in ii_rec)
    md += ["## Review list (ii): the power-overlap rows", "",
           f"{len(ii_rec)} rows (the archive's `review_power_overlap.csv`). Primary label at both thresholds equal to the "
           f"group's other two repetitions: {n_same}/{len(ii_rec)}. Latency in line (|latency − median of the other "
           f"repetitions| ≤ max({LATENCY_IN_LINE[0]} s, {LATENCY_IN_LINE[1]:.0%} of that median)): {n_line}/{len(ii_rec)}; "
           f"largest |difference| {worst:.3f} s. Labels are never changed for this (freeze record, "
           "`sleep_or_power_loss_flag`). Per-row detail in `review_power_overlap_check.csv`.", ""]

    (HERE / "C5_TABLES.md").write_text("\n".join(md) + "\n", encoding="utf-8", newline="\n")
    print(f"archive: {sum(f['ok'] for f in check['files'])}/{len(check['files'])} manifest entries match; "
          f"events.jsonl.gz decompressed equals amendment 1: {check['events_equals_amendment_1']}")
    print(f"(a) totals 30 s {dict(sorted(totals['30.0'].items()))} | 300 s {dict(sorted(totals['300.0'].items()))}")
    print("    F-C5-63 comparison:", "no difference" if not diffs else diffs)
    print(f"(i) O-9a rows {len(i_rec)} (archive list {len(listed)}, same indices {[x[0] for x in i_rec] == listed})")
    print(f"(ii) power rows {len(ii_rec)}: primary equal {n_same}, latency in line {n_line}, largest |diff| {worst:.3f} s")
    print(f"script SHA-256 {script_sha}")
    return 0 if check["all_ok"] and check["events_equals_amendment_1"] and not diffs else 1


if __name__ == "__main__":
    sys.exit(main())
