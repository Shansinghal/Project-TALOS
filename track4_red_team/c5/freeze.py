"""
C5 freeze record: the frozen state of the tree, the record's format, and the checker (design §9.1).

There is one record per gateway (FREEZE_RECORDS, record_path): docs/C5_FREEZE_RECORD_LITELLM.md
for LiteLLM; the TrustGate record is created when its adapter is built. A record's
machine-readable part is one JSON object between the markers BEGIN and END below. Nothing
here writes a record: at the freeze an author pastes the values that `--print-hashes`
prints, and fills every TODO.

A run of record is refused unless the record of the gateway being run exists, parses, names
that gateway, has status "frozen", holds no TODO anywhere, and every recorded hash equals
the current tree's.

Print the current tree's hashes (for the author, at the freeze; NOT final values):
  .venv-talos\\Scripts\\python.exe -m track4_red_team.c5.freeze --print-hashes
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Iterable, List, Mapping, Optional, Sequence

from track4_red_team.bench import provenance
from track4_red_team.c5 import header as hd

ROOT = provenance.ROOT
C5 = ROOT / "track4_red_team" / "c5"
# One freeze record per gateway. A gateway with no entry has no record: a run of record is refused.
FREEZE_RECORDS = {
    "litellm": ROOT / "docs" / "C5_FREEZE_RECORD_LITELLM.md",
}
BEGIN = "<!-- C5-FREEZE-JSON-BEGIN -->"
END = "<!-- C5-FREEZE-JSON-END -->"
FROZEN_STATUS = "frozen"
TODO = "TODO"


class FreezeError(ValueError):
    pass


def record_path(gateway: str) -> Path:
    """The freeze record of one gateway. Refused (FreezeError) for a gateway that has none."""
    if gateway not in FREEZE_RECORDS:
        raise FreezeError(f"no freeze record for gateway {gateway!r} (records: {sorted(FREEZE_RECORDS)})")
    return FREEZE_RECORDS[gateway]


# --- the frozen state --------------------------------------------------------------------------

def frozen_files() -> List[Path]:
    """Every file whose bytes are frozen: the C5 code, the generated configs, and the imported
    Talos files (classifier, set A modes, payload set). Hashed over LF-normalised bytes."""
    files = sorted(C5.glob("*.py")) + sorted(C5.glob("protocols/*.py")) + sorted(C5.glob("adapters/*.py"))
    files += sorted((C5 / "configs").glob("*.yaml"))
    files += [ROOT / "tests" / "failure_injection" / name for name in ("classifier.py", "fault_transport.py", "payloads.py")]
    return files


def trial_list_sha256(plan: Iterable[object]) -> dict:
    """SHA-256 of the trial list per seam. A trial is its index (which fixes its call id) and its cell."""
    by_seam: dict = {}
    for i in plan:
        by_seam.setdefault(i.seam, []).append(
            [i.index, i.seam, i.config_variant, i.timeout_variant, i.mode, i.wire_variant,
             i.payload_id, i.payload_kind, i.payload_position, i.rep])
    return {seam: hashlib.sha256(json.dumps(rows).encode("utf-8")).hexdigest()
            for seam, rows in sorted(by_seam.items())}


def current_state(plan: Iterable[object]) -> dict:
    """The frozen state of this tree for one plan."""
    return {
        "files": provenance.inputs_manifest(frozen_files(), hasher=provenance.frozen_sha256),
        "fault_table_sha256": hd.fault_table_sha256(),
        "payload_set_sha256": hd.payload_set_sha256(),
        "trial_list_sha256": trial_list_sha256(plan),
    }


def compare_state(recorded: Mapping, current: Mapping) -> List[str]:
    """The keys where a recorded state differs from the current one (empty: identical)."""
    problems: List[str] = []
    for key in ("fault_table_sha256", "payload_set_sha256"):
        if recorded.get(key) != current.get(key):
            problems.append(key)
    for group in ("files", "trial_list_sha256"):
        rec = recorded.get(group)
        cur = current.get(group) or {}
        if not isinstance(rec, Mapping):
            problems.append(f"{group} (not recorded)")
            continue
        for name in sorted(set(rec) | set(cur)):
            if cur.get(name) is None or rec.get(name) != cur.get(name):
                problems.append(f"{group}/{name}")
    return problems


# --- the record -----------------------------------------------------------------------------------

def wrap_json(record: Mapping) -> str:
    """The record's machine-readable block, as it appears in the markdown file."""
    return f"{BEGIN}\n```json\n{json.dumps(record, indent=2, sort_keys=True)}\n```\n{END}\n"


def load_record(path: Path) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise FreezeError(f"freeze record not readable: {type(e).__name__}") from None
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        raise FreezeError("freeze record has no single JSON block between the C5-FREEZE markers")
    block = text[text.index(BEGIN) + len(BEGIN):text.index(END)].strip()
    if block.startswith("```json") and block.endswith("```"):
        block = block[len("```json"):-3]
    try:
        record = json.loads(block)
    except ValueError as e:
        raise FreezeError(f"freeze record JSON does not parse: {e}") from None
    if not isinstance(record, dict):
        raise FreezeError("freeze record JSON is not an object")
    return record


def find_todos(value: object, where: str = "") -> List[str]:
    """Every place in the record still holding a TODO."""
    if isinstance(value, str):
        return [where or "(top)"] if value.strip().startswith(TODO) else []
    if isinstance(value, Mapping):
        return [t for k, v in value.items() for t in find_todos(v, f"{where}/{k}" if where else str(k))]
    if isinstance(value, list):
        return [t for n, v in enumerate(value) for t in find_todos(v, f"{where}[{n}]")]
    return []


def record_sha256(path: Path) -> str:
    return provenance.frozen_sha256(path)


def check_record(record: Mapping, current: Mapping, classifier: Optional[Mapping] = None,
                 gateway: Optional[str] = None) -> List[str]:
    """Why this record does not permit a run of record on this tree (empty: it does).

    `gateway`: the gateway being run; the record must name it (gateway/name).
    """
    problems: List[str] = []
    named = (record.get("gateway") or {}).get("name") if isinstance(record.get("gateway"), Mapping) else None
    if gateway is not None and named != gateway:
        problems.append(f"the record is for gateway {named!r}, not {gateway!r}")
    if record.get("status") != FROZEN_STATUS:
        problems.append(f"status is {record.get('status')!r}, not {FROZEN_STATUS!r}")
    todos = find_todos(record)
    if todos:
        problems.append(f"{len(todos)} TODO value(s): " + ", ".join(todos[:6]) + (" ..." if len(todos) > 6 else ""))
    state = record.get("state")
    if not isinstance(state, Mapping):
        problems.append("state is not recorded")
    else:
        problems += [f"hash differs: {p}" for p in compare_state(state, current)]
    wheel = (record.get("gateway") or {}).get("wheel_sha256") if isinstance(record.get("gateway"), Mapping) else None
    if not (isinstance(wheel, str) and len(wheel) == 64 and all(c in "0123456789abcdef" for c in wheel)):
        problems.append("gateway/wheel_sha256 is not a SHA-256")
    check = classifier if classifier is not None else hd.classifier_check()
    if check.get("equal_to_pin") is not True:
        problems.append(f"classifier.py is not identical to its blob at {hd.CLASSIFIER_PIN}")
    return problems


def print_hashes(plan: Sequence[object], out=print, gateway: str = "litellm") -> dict:
    """Print the current tree's state in the record's format. NOT final values."""
    state = current_state(plan)
    out(f"CURRENT TREE - NOT FROZEN. Paste into docs/{record_path(gateway).name} only at the freeze, "
        f"on the machine of record.")
    out(json.dumps({"state": state}, indent=2, sort_keys=True))
    return state


def main(argv: Optional[List[str]] = None, out=print) -> int:
    ap = argparse.ArgumentParser(description="C5 freeze record helper (prints only; never writes the record)")
    ap.add_argument("--print-hashes", action="store_true")
    args = ap.parse_args(argv)
    if not args.print_hashes:
        ap.print_help()
        return 2
    from track4_red_team.c5 import run_audit
    print_hashes(run_audit.build_plan(run_audit.OF_RECORD_REPS), out=out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
