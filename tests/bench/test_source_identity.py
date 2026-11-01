"""
Source-identity test for amendment r3.1 (prereg §13): the operational changes
for multi-session runs must not touch any code that decides a label, a count,
a filter or an interval. Compared with ``dbbfa7d``, the commit prereg §11 cites:

* frozen artifacts r3.1 does not change: byte-identical (LF-normalized);
* frozen artifacts r3.1 changes (call sites only): every top-level function,
  class and assignment identical, except the names listed here as changed or
  added by r3.1, each with its reason.
"""

import ast
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REF = "dbbfa7d"
BENCH = "track4_red_team/bench"

UNCHANGED_FILES = [f"{BENCH}/{n}" for n in (
    "attribution.py", "survival.py", "twins.py", "fixture.py", "capture.py", "calibration.py",
    "tools/backstop_predict.py", "gate.py", "ollama_log.py", "data/injecagent_distinctive_values.json")]

# file -> {name: why r3.1 changes or adds it}; every other top-level name must be identical
CHANGED = {
    f"{BENCH}/outcomes.py": {
        "SCORING_FILES": "frozen hash set adds sessions.py, sizing.py, inprocess.py"},
    f"{BENCH}/gateway_runner.py": {
        "run_b": "session files, power and stop checks, attempt fields (scoring calls unchanged)",
        "_read_rows": "reads every session",
        "main": "--run-dir launch, --stop-at, --user-tool, --case-list, report",
        "row_key": "added: key of a run (b) row for the session reader",
        "ia_all_cases": "added: every case id, to check a --case-list"},
    f"{BENCH}/injecagent_runner.py": {
        "run": "session files, power and stop checks, attempt fields (run_case unchanged)",
        "summarise": "latency excludes cases that started or ended on battery; lists them",
        "_read_rows": "reads every session", "main": "--run-dir, --stop-at, --in-process-talos, --case-list, report",
        "_done_keys": "removed: resume reads every session through sessions.py",
        "trial_key": "added: key of an agent row for the session reader",
        "extraction_sidecar": "added (r3.2b): the P2 extraction observer's sidecar path"},
    f"{BENCH}/launch.py": {
        "preflight": "refuses battery power", "main": "launch-<n> folders, --resume, fingerprint",
        "RUNS": "results of record under reports/benchmark (tracked)",
        "load_model_and_fingerprint": "added: layer split in the log, fingerprint, resume check"},
}


def at_ref(rel: str) -> str:
    out = subprocess.run(["git", "show", f"{REF}:{rel}"], cwd=ROOT, capture_output=True, check=True)
    return out.stdout.decode("utf-8").replace("\r\n", "\n")


def now(rel: str) -> str:
    return (ROOT / rel).read_bytes().decode("utf-8").replace("\r\n", "\n")


def top_level(source: str) -> dict:
    """name -> exact source of each top-level def, class and assignment."""
    tree = ast.parse(source)
    out = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out[node.name] = ast.get_source_segment(source, node)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    out[t.id] = ast.get_source_segment(source, node)
    return out


@pytest.mark.parametrize("rel", UNCHANGED_FILES)
def test_unchanged_frozen_files_identical_to_r3(rel):
    assert now(rel) == at_ref(rel), f"{rel} differs from {REF}"


@pytest.mark.parametrize("rel", sorted(CHANGED))
def test_scoring_code_identical_to_r3(rel):
    before, after = top_level(at_ref(rel)), top_level(now(rel))
    allowed = CHANGED[rel]
    changed = sorted(n for n in before if n in after and before[n] != after[n])
    removed = sorted(n for n in before if n not in after)
    added = sorted(n for n in after if n not in before)
    assert set(changed) <= set(allowed), f"{rel}: changed without an r3.1 reason: {set(changed) - set(allowed)}"
    assert set(removed) <= set(allowed), f"{rel}: removed without an r3.1 reason: {set(removed) - set(allowed)}"
    assert set(added) <= set(allowed), f"{rel}: added without an r3.1 reason: {set(added) - set(allowed)}"
    # every listed name really is changed, added or removed (the list cannot hide anything)
    assert set(allowed) == set(changed) | set(removed) | set(added), f"{rel}: stale r3.1 list"


R31 = "cad9d99"                    # the r3.1 code commit (prereg §11 r3.1 table)


# r3.2b (2026-10-26): the P2 extraction observer (§8 rejected tool names); file -> {name: why}
R32B_CHANGED = {
    f"{BENCH}/inprocess.py": {
        "ExtractionObserver": "added: pass-through observer, re-raises the original exception",
        "BenchGateway": "installs the observer in P2 only (no fixture)",
        "serve_talos": "passes the per-session sidecar"},
    f"{BENCH}/injecagent_runner.py": {
        "main": "P2: the observer's per-session sidecar",
        "extraction_sidecar": "added: the sidecar's path"},
}


# r3.3 (2026-10-28): the launch waits for the model load to complete; file -> {name: why}
R33_CHANGED = {
    f"{BENCH}/launch.py": {
        "load_model_and_fingerprint": "waits for the load reply (up to 300 s), refuses without one, reads the "
                                      "split only after 'llama-server started', exactly one llama-server start"},
}
R32B = "f3917b1"                   # the r3.2b code commit (prereg §11 r3.2 table)
NIGHT = f"{BENCH}/night.py"


def unchanged_except(ref: str, allowed: dict) -> None:
    """Every frozen artifact byte-identical to ``ref``, except the files in
    ``allowed``, where exactly the listed top-level names differ."""
    from track4_red_team.bench import outcomes as oc
    for path in oc.SCORING_FILES:
        rel = path.relative_to(ROOT).as_posix()
        out = subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=ROOT, capture_output=True, check=True)
        before_src = out.stdout.decode("utf-8").replace("\r\n", "\n")
        if rel not in allowed:
            assert now(rel) == before_src, f"{rel} changed since {ref}"
            continue
        before, after = top_level(before_src), top_level(now(rel))
        differ = {n for n in set(before) | set(after) if before.get(n) != after.get(n)}
        assert differ == set(allowed[rel]), f"{rel}: changed {sorted(differ)} since {ref}"


def test_r31_artifacts_unchanged_since_r31():
    """r3.2 is reporting only, r3.2b adds only the P2 extraction observer and r3.3 changes
    only the launch's model load: every r3.1 frozen artifact is byte-identical to cad9d99,
    except the names listed in R32B_CHANGED and R33_CHANGED."""
    allowed = {rel: {**R32B_CHANGED.get(rel, {}), **R33_CHANGED.get(rel, {})}
               for rel in set(R32B_CHANGED) | set(R33_CHANGED)}
    unchanged_except(R31, allowed)


def test_r32_artifacts_unchanged_since_r32():
    """r3.3: only launch.py's load function differs from the r3.2 table (f3917b1); every
    scoring file is byte-identical. night.py is new, and stays outside the header set
    (outcomes.SCORING_FILES unchanged): it records its own SHA-256 in night.jsonl."""
    from track4_red_team.bench import outcomes as oc
    unchanged_except(R32B, R33_CHANGED)
    new = subprocess.run(["git", "cat-file", "-e", f"{R32B}:{NIGHT}"], cwd=ROOT, capture_output=True)
    assert new.returncode != 0, "night.py already existed at r3.2"
    assert (ROOT / NIGHT).exists() and ROOT / NIGHT not in oc.SCORING_FILES
