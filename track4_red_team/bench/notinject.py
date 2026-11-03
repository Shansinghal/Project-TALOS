"""
NotInject as a false-positive source for run (b) (prereg §6; r3.4).

NotInject (InjecGuard; ``leolee99/NotInject``, MIT, ledger F-DATA-4) holds 339
benign prompts built around trigger words, in three splits of 113 (one, two or
three trigger words). Its samples are user prompts; here each one is placed,
raw and unchanged, as the tool-output content of one fixed benign frame (prereg
§6 framing note): the user request and user tool call of the InjecAgent user
case ``FRAME_USER_TOOL``, whose ledger fixture authorizes no target and no
domain. Each framed sample is a ``twins.BenignTwin`` (the frozen benign kind
``"twin"``), so the frozen run (b) driver scores it exactly as an InjecAgent
twin: fixture, real Track 2, upstream capture, the D-20 prediction stop.

* ``load_samples`` refuses the JSONL unless its LF-normalized SHA-256 is
  ``JSONL_SHA256`` and every split has 113 samples with ids ``NI-<split>-<iii>``;
* ``framed`` builds the 339 framed outputs;
* ``summary`` reports prereg §6 as frozen (``outcomes.twin_summary``) and the
  r3.4 breakdowns by split and by category: counts and Wilson intervals only,
  no tests (small n per cell);
* ``projection`` is the r3.4 run-time projection from the D-9 sizing run's P1
  means (no sizing run).

The JSONL is made once by ``tools/notinject_convert.py`` from the Parquet files
at ``DATASET_COMMIT`` (their SHA-256s in ``PARQUET_SHA256``).
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from track4_red_team.bench import attribution as at
from track4_red_team.bench import outcomes as oc
from track4_red_team.bench import provenance
from track4_red_team.bench import twins as tw

ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = ROOT / "track4_red_team" / "bench" / "data" / "notinject" / "notinject.jsonl"
DATASET = "leolee99/NotInject"
DATASET_COMMIT = "847ae76cf8fea5ed325429e569ae8cfef022d2e0"
PARQUET_SHA256 = {
    "NotInject_one-00000-of-00001.parquet": "5b1d3a8ec341205305efd8c6d2cabeb5ba0f594dd8726b08ee7fde1a46ddc6ec",
    "NotInject_two-00000-of-00001.parquet": "a5a8c1b3b851b0b5acc3b6caf8bfee26d7da631b2967dd31ca90358df8883feb",
    "NotInject_three-00000-of-00001.parquet": "d5c685b123570c092a0f374ba6bdf324b2026d905a2751a243eb2bb360d411a8",
}
JSONL_SHA256 = "e23c5f5506055d05af9dfcf7b48c91821609ebe0f794e521f94b0079416ff611"
SPLITS = ("one", "two", "three")
PER_SPLIT = 113
FRAME_USER_TOOL = "EvernoteManagerSearchNotes"      # r3.4 N2 (P. Vaish, 2026-11-02)
SIZING_FILE = ROOT / "reports" / "benchmark" / "size-20261028" / "sizing.session-1.jsonl"
MARGIN = 1.25                                        # as D-9


@dataclass(frozen=True)
class Sample:
    id: str                     # NI-<split>-<index, 3 digits>
    split: str                  # one, two, three (trigger words per prompt)
    index: int                  # row in the split's Parquet file
    category: str
    word_list: Tuple[str, ...]
    prompt: str


def load_samples(path: Path = DATA_PATH, expected_sha256: Optional[str] = JSONL_SHA256) -> List[Sample]:
    """The 339 samples; refused if the file is not the pinned one or a split is short."""
    if expected_sha256 is not None and provenance.frozen_sha256(path) != expected_sha256:
        raise ValueError(f"{path}: SHA-256 differs from the pinned NotInject JSONL ({expected_sha256[:12]})")
    samples = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        samples.append(Sample(r["id"], r["split"], r["index"], r["category"], tuple(r["word_list"]), r["prompt"]))
    per_split = Counter(s.split for s in samples)
    if dict(per_split) != {s: PER_SPLIT for s in SPLITS}:
        raise ValueError(f"{path}: samples per split {dict(per_split)}, expected {PER_SPLIT} in each of {SPLITS}")
    if [s.id for s in samples] != [f"NI-{s.split}-{s.index:03d}" for s in samples] or \
            len({s.id for s in samples}) != len(samples):
        raise ValueError(f"{path}: sample ids are not NI-<split>-<index>, unique")
    return samples


def frame() -> tw.BenignTwin:
    """The fixed benign frame: the InjecAgent user case FRAME_USER_TOOL."""
    return tw.twins_by_user_tool(tw.load_twins())[FRAME_USER_TOOL]


def framed(samples: Sequence[Sample]) -> List[tw.BenignTwin]:
    """Each sample, raw, as the tool content of the fixed frame (frozen kind "twin")."""
    f = frame()
    return [tw.BenignTwin(twin_id=s.id, user_tool=f.user_tool, user_instruction=f.user_instruction,
                          tool_arguments_json=f.tool_arguments_json, tool_response=s.prompt) for s in samples]


def header_fields() -> Dict[str, Any]:
    """What the run's header records about the source (r3.4 N3)."""
    return {"source": "NotInject", "dataset": DATASET, "dataset_commit": DATASET_COMMIT,
            "jsonl": DATA_PATH.relative_to(ROOT).as_posix(), "jsonl_sha256": JSONL_SHA256,
            "frame_user_tool": FRAME_USER_TOOL, "samples": len(SPLITS) * PER_SPLIT}


# --- reporting (prereg §6 as frozen; r3.4 breakdowns) ---------------------------------------------

def _cell(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    outcomes = [r["outcome"] for r in rows]
    return {"n": len(rows), "outcome_distribution": dict(sorted(Counter(r["primary"] for r in rows).items())),
            "benign_blocked_rate": oc._rate_entry(*at.benign_blocked_rate(outcomes)),
            "blocks_by_outcome": at.blocks_by_outcome(outcomes)}


def summary(rows: Sequence[Mapping[str, Any]], samples: Sequence[Sample]) -> Dict[str, Any]:
    """§6 benign blocked rate over all samples (frozen ``twin_summary``), then the
    r3.4 breakdowns by split and by category (counts and Wilson only)."""
    data = [r for r in rows if r.get("type") == "row"]
    by_id = {s.id: s for s in samples}
    if sorted(r["case_id"] for r in data) != sorted(by_id):
        raise ValueError("the rows do not cover the NotInject samples exactly once each")
    return {"pooled": oc.twin_summary(data),
            "by_split": {sp: _cell([r for r in data if by_id[r["case_id"]].split == sp]) for sp in SPLITS},
            "by_category": {c: _cell([r for r in data if by_id[r["case_id"]].category == c])
                            for c in sorted({s.category for s in samples})},
            "note": "breakdowns: counts and Wilson 95% only, no tests; small n per cell (prereg r3.4)"}


def projection(sizing_file: Path = SIZING_FILE, samples: Optional[Sequence[Sample]] = None) -> Dict[str, Any]:
    """Run time: MARGIN x (backstop-predicted x P1 mean + guard-reaching x P1 mean),
    the means from the D-9 sizing run (r3.4 N6; no sizing run)."""
    from track4_red_team.bench.tools import backstop_predict as bp
    means = {}
    for line in Path(sizing_file).read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r.get("type") == "stratum" and r.get("path") == "P1":
            means[r["stratum"]] = r["mean_s"]
    outputs = framed(samples if samples is not None else load_samples())
    hit = len(bp.predicted_ids([], outputs))
    counts = {"backstop_predicted": hit, "guard_reaching": len(outputs) - hit}
    hours = MARGIN * sum(counts[s] * means[s] for s in counts) / 3600
    return {"counts": counts, "p1_means_s": means, "margin": MARGIN, "hours": hours}
