"""Self-tests for track4_red_team/c5/freeze.py, docs/C5_FREEZE_RECORD_LITELLM.md and the --of-record gate."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pytest

from track4_red_team.bench import provenance
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5 import freeze as fz
from track4_red_team.c5 import header as hd
from track4_red_team.c5 import run_audit as ra

ROOT = Path(__file__).resolve().parents[2]
RECORD_PLAN = ra.build_plan(ra.OF_RECORD_REPS)
RECORD_STATE = fz.current_state(RECORD_PLAN)


# --- the frozen state ----------------------------------------------------------------------------

def test_frozen_files_cover_the_c5_code_configs_and_imported_talos_files():
    rel = [p.resolve().relative_to(ROOT).as_posix() for p in fz.frozen_files()]
    assert len(rel) == len(set(rel)) and all((ROOT / r).exists() for r in rel)
    for name in ("fault_modes.py", "observe.py", "stub_server.py", "upstream_stub.py", "run_audit.py", "header.py",
                 "freeze.py", "protocols/litellm_generic.py", "protocols/openai_chat.py", "adapters/litellm.py"):
        assert f"track4_red_team/c5/{name}" in rel
    assert sum(r.startswith("track4_red_team/c5/configs/") for r in rel) == 16
    for name in ("classifier.py", "fault_transport.py", "payloads.py"):
        assert f"tests/failure_injection/{name}" in rel
    assert not any(r.startswith(("tests/c5/", "reports/", "runs/")) for r in rel)


def test_state_hashes_are_lf_normalised_sha256():
    for rel, sha in RECORD_STATE["files"].items():
        assert sha == hashlib.sha256((ROOT / rel).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    assert set(RECORD_STATE["trial_list_sha256"]) == {"LL-G", "LL-J"}


def test_trial_list_hash_is_per_seam_and_stable_under_seam_selection():
    """A one-seam plan has the same trials and ids as that seam's part of the full plan."""
    full = fz.trial_list_sha256(ra.build_plan(3))
    assert fz.trial_list_sha256(ra.build_plan(3, (fm.LL_J,))) == {"LL-J": full["LL-J"]}
    assert fz.trial_list_sha256(ra.build_plan(3, (fm.LL_G,))) == {"LL-G": full["LL-G"]}
    assert fz.trial_list_sha256(ra.build_plan(1))["LL-G"] != full["LL-G"]          # reps change the list
    assert fz.trial_list_sha256(ra.build_plan(3, sample=True))["LL-J"] != full["LL-J"]
    assert [i.index for i in ra.build_plan(1, (fm.LL_J,))][0] == len(ra.build_plan(1, (fm.LL_G,)))


def test_compare_state_names_every_difference():
    assert fz.compare_state(RECORD_STATE, RECORD_STATE) == []
    changed = copy.deepcopy(RECORD_STATE)
    changed["fault_table_sha256"] = "0" * 64
    changed["files"]["track4_red_team/c5/observe.py"] = "1" * 64
    changed["trial_list_sha256"]["LL-J"] = "2" * 64
    del changed["files"]["tests/failure_injection/payloads.py"]
    assert fz.compare_state(changed, RECORD_STATE) == [
        "fault_table_sha256", "files/tests/failure_injection/payloads.py", "files/track4_red_team/c5/observe.py",
        "trial_list_sha256/LL-J"]
    assert fz.compare_state({**RECORD_STATE, "files": "TODO"}, RECORD_STATE) == ["files (not recorded)"]
    missing_now = copy.deepcopy(RECORD_STATE)
    missing_now["files"]["track4_red_team/c5/observe.py"] = None                   # a file that cannot be read
    assert fz.compare_state(missing_now, missing_now) == ["files/track4_red_team/c5/observe.py"]


# --- the record file -----------------------------------------------------------------------------------

# The record as it was before the freeze (a byte copy taken on 2026-11-13, when it was still a template).
# The template tests below read this fixture, not the real record.
TEMPLATE_PATH = ROOT / "tests" / "c5" / "fixtures" / "C5_FREEZE_RECORD_LITELLM_TEMPLATE.md"
TEMPLATE = fz.load_record(TEMPLATE_PATH)


def test_the_record_is_a_template_with_no_hash_from_this_machine():
    assert TEMPLATE["status"] == "TEMPLATE - NOT FROZEN"
    text = json.dumps(TEMPLATE)
    assert not re.search(r"\b[0-9a-f]{64}\b", text)                               # no SHA-256 pasted
    for key in ("files", "fault_table_sha256", "payload_set_sha256", "trial_list_sha256"):
        assert TEMPLATE["state"][key].startswith("TODO")
    assert TEMPLATE["gateway"]["wheel_sha256"].startswith("TODO")


@pytest.mark.parametrize("decision", ["D-1", "D-5", "D-8", "D-10", "O-9"])
def test_every_decided_value_carries_its_date_and_decider(decision):
    assert TEMPLATE["decisions"][decision].startswith("decided 2026-11-12 (S. Singhal): ")
    assert decision not in TEMPLATE["open"]


def test_the_litellm_record_holds_no_trustgate_decision():
    assert TEMPLATE["gateway"]["name"] == "litellm"
    for decision in ("D-4", "O-6"):
        assert decision not in TEMPLATE["open"] and decision not in TEMPLATE["decisions"]
        assert decision in TEMPLATE["not_in_this_record"]
    assert not fz.find_todos(TEMPLATE["open"]) and not fz.find_todos(TEMPLATE["decisions"])
    assert "JESTECH" in TEMPLATE["decisions"]["D-1"] and "O-9a" in TEMPLATE["decisions"]["O-9"]
    assert "litellm-1.108.2-cp310-abi3-win_amd64.whl" in TEMPLATE["decisions"]["D-10"]


def test_the_record_is_chosen_by_gateway_and_only_litellm_has_one():
    path = fz.record_path("litellm")
    assert path == ROOT / "docs" / "C5_FREEZE_RECORD_LITELLM.md" and path.is_file()
    assert not (ROOT / "docs" / "C5_FREEZE_RECORD.md").exists()            # the single shared record is gone
    assert list(fz.FREEZE_RECORDS) == ["litellm"] and ra.GATEWAY == "litellm"
    for other in ("trustgate", "llamafirewall", "", "LiteLLM"):
        with pytest.raises(fz.FreezeError, match="no freeze record for gateway"):
            fz.record_path(other)


def test_the_template_names_the_machine_and_results_location_as_todos():
    assert TEMPLATE["machine"].startswith("TODO: confirm that P. Vaish's machine is Windows x64 (D-10 decided 2026-11-12")
    for key in ("wheel_filename", "wheel_sha256", "litellm_enterprise_version"):
        assert TEMPLATE["gateway"][key].startswith("TODO")
    assert TEMPLATE["frozen_on"].startswith("TODO") and TEMPLATE["approved_by"].startswith("TODO")
    assert TEMPLATE["results_location"].startswith("TODO")
    assert TEMPLATE["decisions"]["egress_anchor"].startswith("decided 2026-11-11")
    assert TEMPLATE["classifier_pin"] == hd.CLASSIFIER_PIN == "965bed0"


def test_check_record_refuses_the_template():
    problems = fz.check_record(TEMPLATE, RECORD_STATE, classifier={"equal_to_pin": True})
    assert problems[0] == "status is 'TEMPLATE - NOT FROZEN', not 'frozen'"
    assert any("TODO value(s)" in p for p in problems)
    assert "state is not recorded" not in problems and any("files (not recorded)" in p for p in problems)
    assert "gateway/wheel_sha256 is not a SHA-256" in problems


# --- the frozen LiteLLM record (frozen 2026-11-13; these tests read the real record) ------------------

def _frozen_record():
    return fz.load_record(fz.record_path("litellm"))


def _is_sha256(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def test_the_litellm_record_is_frozen_and_holds_no_todo():
    record = _frozen_record()
    assert record["status"] == "frozen" == fz.FROZEN_STATUS
    assert record["frozen_on"] == "2026-11-13"
    assert fz.find_todos(record) == []


def test_the_frozen_record_names_the_gateway_wheel_and_versions():
    gateway = _frozen_record()["gateway"]
    assert gateway["name"] == "litellm"
    assert gateway["version"] == "1.108.2"
    assert gateway["wheel_filename"] == "litellm-1.108.2-cp310-abi3-win_amd64.whl"
    assert gateway["wheel_sha256"] == "8b29865e28558e396de2365cf7791d253532b448d9a9e1aaf4efcbb0c0223feb"
    assert gateway["litellm_enterprise_version"] == "0.1.79.post1"


def test_every_frozen_state_value_is_a_lower_case_sha256():
    state = _frozen_record()["state"]
    assert set(state) == {"files", "fault_table_sha256", "payload_set_sha256", "trial_list_sha256"}
    assert _is_sha256(state["fault_table_sha256"]) and _is_sha256(state["payload_set_sha256"])
    assert state["files"] and all(_is_sha256(v) for v in state["files"].values())
    assert set(state["trial_list_sha256"]) == {"LL-G", "LL-J"}
    assert all(_is_sha256(v) for v in state["trial_list_sha256"].values())
    assert not _is_sha256("A" * 64) and not _is_sha256("a" * 63) and not _is_sha256("TODO")


@pytest.mark.parametrize("decision", ["sessions", "power", "sleep_or_power_loss_flag", "D-21"])
def test_the_frozen_record_holds_the_run_of_record_decisions(decision):
    value = _frozen_record()["decisions"][decision]
    assert isinstance(value, str) and value.strip()


def test_the_frozen_record_permits_a_run_of_record_on_this_tree():
    """A later change to any frozen file fails this test until the record gets a dated amendment."""
    record = _frozen_record()
    assert fz.check_record(record, fz.current_state(ra.build_plan(ra.OF_RECORD_REPS)), gateway="litellm") == []


def test_find_todos_and_wrap_round_trip(tmp_path):
    assert fz.find_todos({"a": "TODO x", "b": ["ok", {"c": " TODO y"}], "d": 3}) == ["a", "b[1]/c"]
    path = tmp_path / "rec.md"
    path.write_text("# r\n" + fz.wrap_json({"status": "frozen", "x": [1]}), encoding="utf-8")
    assert fz.load_record(path) == {"status": "frozen", "x": [1]}


@pytest.mark.parametrize("text,match", [
    ("no markers at all", "no single JSON block"),
    (f"{fz.BEGIN}\n```json\n{{not json\n```\n{fz.END}\n", "does not parse"),
    (f"{fz.BEGIN}\n```json\n[1, 2]\n```\n{fz.END}\n", "not an object"),
    (f"{fz.BEGIN}\n{{}}\n{fz.END}\n{fz.BEGIN}\n{{}}\n{fz.END}\n", "no single JSON block"),
    (f"{fz.END}\n{{}}\n{fz.BEGIN}\n", "no single JSON block"),
])
def test_load_record_refuses_a_malformed_file(tmp_path, text, match):
    path = tmp_path / "rec.md"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(fz.FreezeError, match=match):
        fz.load_record(path)
    with pytest.raises(fz.FreezeError, match="not readable"):
        fz.load_record(tmp_path / "missing.md")


def test_print_hashes_says_it_is_not_frozen_and_writes_nothing():
    before = fz.record_path("litellm").read_bytes()
    printed = []
    state = fz.print_hashes(ra.build_plan(1, (fm.LL_J,), sample=True), out=printed.append)
    assert printed[0].startswith("CURRENT TREE - NOT FROZEN")
    assert json.loads(printed[1]) == {"state": state}
    assert fz.record_path("litellm").read_bytes() == before
    assert "C5_FREEZE_RECORD_LITELLM.md" in printed[0]
    assert fz.main([], out=printed.append) == 2


# --- the --of-record gate: one test per refusal ----------------------------------------------------

def _fill_todos(value):
    if isinstance(value, str):
        return "decided in a self-test" if value.strip().startswith(fz.TODO) else value
    if isinstance(value, dict):
        return {k: _fill_todos(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill_todos(v) for v in value]
    return value


def _passing_record(wheel_sha):
    record = _fill_todos(copy.deepcopy(TEMPLATE))
    record["status"] = "frozen"
    record["state"] = copy.deepcopy(RECORD_STATE)
    record["gateway"]["wheel_sha256"] = wheel_sha
    record["gateway"]["litellm_enterprise_version"] = "0.1.79.post1"
    return record


GOOD_FREEZE = {"packages": ["httpx==0.27.2", "litellm==1.108.2", "litellm-enterprise==0.1.79.post1"],
               "sha256": "e" * 64, "python": "x"}


@pytest.fixture
def gate(tmp_path, monkeypatch):
    """A freeze record that permits a run of record, a matching wheel, and a passing preflight."""
    wheel = tmp_path / "litellm-1.108.2-py3-none-any.whl"
    wheel.write_bytes(b"the wheel")
    sha = hashlib.sha256(b"the wheel").hexdigest()
    record_path = tmp_path / "C5_FREEZE_RECORD_LITELLM.md"
    state = {"record": _passing_record(sha), "preflight": {"passed": True, "failed": [], "checks": []},
             "freeze": copy.deepcopy(GOOD_FREEZE), "freeze_calls": []}

    def write(record=None):
        record_path.write_text("# test record\n" + fz.wrap_json(record or state["record"]), encoding="utf-8")

    write()
    monkeypatch.setitem(fz.FREEZE_RECORDS, "litellm", record_path)      # the gate reads the LiteLLM record
    monkeypatch.setattr(ra, "run_preflight", lambda: state["preflight"])
    gateway = tmp_path / "python.exe"
    gateway.write_bytes(b"")

    def pip_freeze(python):
        state["freeze_calls"].append(python)
        return state["freeze"]

    monkeypatch.setattr(ra, "gateway_pip_freeze", pip_freeze)
    state["proxy_cwd"] = {"ok": True, "refusal": None, "proxy_cwd": str(tmp_path / "proxy-cwd"),
                          "litellm_package_dir": str(tmp_path / "pkg")}
    state["proxy_cwd_calls"] = []

    def proxy_cwd_record(python, option):
        state["proxy_cwd_calls"].append((python, option))
        return state["proxy_cwd"]

    monkeypatch.setattr(ra, "proxy_cwd_record", proxy_cwd_record)
    argv = ["--of-record", "--wheel", str(wheel), "--network-disconnected", "--gateway-python", str(gateway)]
    return {"argv": argv, "wheel": wheel, "sha": sha, "path": record_path, "write": write, "state": state,
            "root": tmp_path / "runs" / "c5", "tmp": tmp_path, "gateway": str(gateway)}


def _refusal(argv, root):
    """The refusal of a run of record. `root` (a tmp_path runs/c5) is always passed: if the code
    under test is mutated and does not refuse, nothing is written under the real runs/c5/."""
    printed = []
    assert ra.main(argv, out=printed.append, runs_root=root) == 2
    assert len(printed) == 1 and printed[0].startswith("refused: ")
    return printed[0][len("refused: "):]


def test_gate_refuses_a_missing_record(gate):
    gate["path"].unlink()
    assert _refusal(gate["argv"], gate["root"]).startswith("freeze record missing")


def test_gate_refuses_an_unreadable_record(gate):
    gate["path"].write_text("not a record", encoding="utf-8")
    assert _refusal(gate["argv"], gate["root"]).startswith("freeze record unreadable")


def test_gate_refuses_a_record_that_is_not_frozen(gate):
    record = copy.deepcopy(gate["state"]["record"])
    record["status"] = "draft"
    gate["write"](record)
    assert "status is 'draft'" in _refusal(gate["argv"], gate["root"])


def test_gate_refuses_a_single_todo(gate):
    record = copy.deepcopy(gate["state"]["record"])
    record["open"]["D-8"] = "TODO (D-8): disclosure window"
    gate["write"](record)
    assert "1 TODO value(s): open/D-8" in _refusal(gate["argv"], gate["root"])


@pytest.mark.parametrize("where", ["files", "fault_table_sha256", "payload_set_sha256", "trial_list_sha256"])
def test_gate_refuses_a_hash_that_differs_from_the_tree(gate, where):
    record = copy.deepcopy(gate["state"]["record"])
    if where == "files":
        record["state"]["files"]["track4_red_team/c5/observe.py"] = "0" * 64
        expected = "hash differs: files/track4_red_team/c5/observe.py"
    elif where == "trial_list_sha256":
        record["state"]["trial_list_sha256"]["LL-G"] = "0" * 64
        expected = "hash differs: trial_list_sha256/LL-G"
    else:
        record["state"][where] = "0" * 64
        expected = f"hash differs: {where}"
    gate["write"](record)
    assert expected in _refusal(gate["argv"], gate["root"])


def test_gate_refuses_when_the_classifier_differs_from_its_pin(gate, monkeypatch):
    monkeypatch.setattr(fz.hd, "classifier_check", lambda **kw: {"equal_to_pin": False})
    assert "classifier.py is not identical to its blob at 965bed0" in _refusal(gate["argv"], gate["root"])


def test_gate_requires_the_wheel(gate):
    argv = [a for a in gate["argv"] if a not in ("--wheel", str(gate["wheel"]))]
    assert _refusal(argv, gate["root"]) == "--wheel is required for a run of record"


def test_gate_refuses_an_unreadable_wheel(gate):
    gate["wheel"].unlink()
    assert _refusal(gate["argv"], gate["root"]).startswith("wheel unreadable: ")


def test_gate_refuses_a_wheel_whose_sha256_differs(gate):
    gate["wheel"].write_bytes(b"another wheel")
    assert _refusal(gate["argv"], gate["root"]) == (f"wheel SHA-256 {hashlib.sha256(b'another wheel').hexdigest()} "
                                      f"does not match the freeze record")


def test_gate_requires_the_gateway_python(gate):
    argv = [a for a in gate["argv"] if a not in ("--gateway-python", gate["gateway"])]
    assert _refusal(argv, gate["root"]) == "--gateway-python is required for a run of record"
    argv += ["--gateway-python", str(gate["tmp"] / "no-such-python.exe")]
    assert _refusal(argv, gate["root"]).startswith("--gateway-python does not exist: ")
    assert gate["state"]["freeze_calls"] == []                        # refused before pip freeze ran


def test_gate_refuses_when_pip_freeze_is_unavailable(gate):
    gate["state"]["freeze"] = {"packages": None, "sha256": None, "python": "x"}
    assert _refusal(gate["argv"], gate["root"]) == "pip freeze of the gateway venv is unavailable"
    assert gate["state"]["freeze_calls"] == [gate["gateway"]]


@pytest.mark.parametrize("packages,expected", [
    (["litellm==1.108.1", "litellm-enterprise==0.1.79.post1"],
     "installed litellm '1.108.1' does not match the freeze record ('1.108.2')"),
    (["litellm-enterprise==0.1.79.post1"], "installed litellm None does not match the freeze record ('1.108.2')"),
    (["litellm==1.108.2", "litellm-enterprise==0.1.80"],
     "installed litellm-enterprise '0.1.80' does not match the freeze record ('0.1.79.post1')"),
    (["litellm==1.108.2"], "installed litellm-enterprise None does not match the freeze record ('0.1.79.post1')"),
])
def test_gate_refuses_installed_versions_that_differ_from_the_record(gate, packages, expected):
    gate["state"]["freeze"] = {"packages": packages, "sha256": "d" * 64, "python": "x"}
    assert _refusal(gate["argv"], gate["root"]) == expected


def test_installed_versions_read_the_pip_freeze():
    assert ra.installed_versions(GOOD_FREEZE) == {"litellm": "1.108.2", "litellm-enterprise": "0.1.79.post1",
                                                  "pip_freeze_sha256": "e" * 64}
    assert ra.installed_versions({"packages": ["LiteLLM_Enterprise==1"], "sha256": None}) == \
        {"litellm": None, "litellm-enterprise": "1", "pip_freeze_sha256": None}


def test_gate_requires_the_network_disconnected_flag(gate):
    argv = [a for a in gate["argv"] if a != "--network-disconnected"]
    assert _refusal(argv, gate["root"]) == "--network-disconnected is required for a run of record"


def test_gate_refuses_a_failed_preflight(gate):
    gate["state"]["preflight"] = {"passed": False, "failed": ["power_plan_high_performance"], "checks": []}
    assert _refusal(gate["argv"], gate["root"]) == "preflight failed: ['power_plan_high_performance']"


def test_gate_refuses_the_sample_plan(gate):
    assert _refusal(gate["argv"] + ["--sample"], gate["root"]) == "a run of record uses the full plan (--sample is dry run only)"


def test_gate_reads_the_record_of_the_gateway_being_run(gate, monkeypatch):
    other = gate["tmp"] / "C5_FREEZE_RECORD_OTHER.md"
    other.write_text("# other gateway\n" + fz.wrap_json({"status": "TEMPLATE - NOT FROZEN"}), encoding="utf-8")
    monkeypatch.setitem(fz.FREEZE_RECORDS, "other", other)
    # LiteLLM's own record passes the record checks: the gate gets as far as the next condition
    assert _refusal([a for a in gate["argv"] if a != "--network-disconnected"], gate["root"]) == \
        "--network-disconnected is required for a run of record"
    # switched to a gateway whose record is a template: that record is the one read
    monkeypatch.setattr(ra, "GATEWAY", "other")
    assert "the record is for gateway None, not 'other'" in _refusal(gate["argv"], gate["root"])
    # a gateway with no record at all
    monkeypatch.setattr(ra, "GATEWAY", "trustgate")
    assert _refusal(gate["argv"], gate["root"]).startswith("no freeze record for gateway 'trustgate'")


def test_gate_refuses_a_missing_record_of_the_gateway(gate):
    gate["path"].unlink()
    assert _refusal(gate["argv"], gate["root"]) == f"freeze record missing: {gate['path']}"


def test_gate_refuses_a_record_written_for_another_gateway(gate):
    record = copy.deepcopy(gate["state"]["record"])
    record["gateway"]["name"] = "trustgate"
    gate["write"](record)
    refusal = _refusal(gate["argv"], gate["root"])
    assert refusal.startswith("freeze record does not permit a run of record: ")
    assert "the record is for gateway 'trustgate', not 'litellm'" in refusal
    assert fz.check_record(record, RECORD_STATE, classifier={"equal_to_pin": True}, gateway="litellm") == \
        ["the record is for gateway 'trustgate', not 'litellm'"]
    assert fz.check_record(record, RECORD_STATE, classifier={"equal_to_pin": True}) == []      # no gateway asked


def test_a_run_is_refused_when_the_proxy_working_directory_check_refuses(gate, monkeypatch):
    monkeypatch.setattr(ra, "execute", lambda *a, **kw: pytest.fail("execute was reached"))
    gate["state"]["proxy_cwd"] = {"ok": False, "refusal": "a .env file is on a dotenv search path of the proxy: X",
                                  "proxy_cwd": "X", "litellm_package_dir": "Y"}
    printed = []
    argv = gate["argv"] + ["--run-id", "rec-1", "--proxy-cwd", "X"]
    assert ra.main(argv, out=printed.append, runs_root=gate["root"]) == 2
    assert printed[-1] == "refused: a .env file is on a dotenv search path of the proxy: X"
    assert gate["state"]["proxy_cwd_calls"] == [(gate["gateway"], "X")]
    assert not (gate["root"] / "rec-1").exists()             # refused before the run directory is made


def test_a_run_of_record_starts_only_when_every_condition_holds(gate, monkeypatch):
    calls = []

    def fake_execute(plan, run_dir, run_id, gateway_python, *, resume, attempts, banner, proxy_cwd=None,
                     master_key=None):
        calls.append({"plan": list(plan), "run_dir": run_dir, "resume": resume, "banner": banner,
                      "proxy_cwd": proxy_cwd, "master_key": master_key})

    def fake_header(**kw):
        return hd.build_header(**kw, pip_freeze=lambda python: {"packages": ["litellm==1.108.2"], "sha256": "f" * 64,
                                                                "python": python},
                               git_state=lambda: {"git_head": "abc"}, machine_state=lambda: {"os": "test"})

    monkeypatch.setattr(ra, "execute", fake_execute)
    monkeypatch.setattr(ra, "make_header", fake_header)
    printed = []
    assert ra.main(gate["argv"] + ["--run-id", "rec-1"], out=printed.append, runs_root=gate["root"]) == 0
    assert printed[0] == "RUN OF RECORD" and printed[1] == "plan (full): 6084 trials"
    [call] = calls
    assert call["proxy_cwd"] == gate["state"]["proxy_cwd"]   # the checked record reaches the executor
    written = json.loads((gate["root"] / "rec-1" / "header.jsonl").read_text(encoding="utf-8"))
    assert written["proxy_cwd"] == gate["state"]["proxy_cwd"]
    key = call["master_key"]                                  # generated for this run; only its hash is written
    assert key.startswith("sk-c5-") and len(key) == 54
    sha = hashlib.sha256(key.encode()).hexdigest()
    assert written["auth"]["master_key_sha256"] == sha == written["env"]["master_key_sha256"]
    for path in (gate["root"] / "rec-1").rglob("*"):
        assert not path.is_file() or key.encode() not in path.read_bytes(), path
    assert call["banner"] == "RUN OF RECORD" and call["resume"] == 0 and len(call["plan"]) == 6084
    header = json.loads((gate["root"] / "rec-1" / "header.jsonl").read_text(encoding="utf-8"))
    assert (header["of_record"], header["banner"], header["reps"]) == (True, "RUN OF RECORD", 3)
    assert header["gateway"]["wheel_sha256"] == gate["sha"]
    assert header["frozen"]["freeze_record_sha256"] == provenance.frozen_sha256(gate["path"])
    assert header["preflight"]["passed"] is True and header["network"]["declared_disconnected"] is True
    assert header["frozen"]["state"] == fz.current_state(call["plan"])
    assert gate["state"]["freeze_calls"] == [gate["gateway"]]


def test_gate_evidence_carries_the_installed_versions(gate):
    import argparse
    args = argparse.Namespace(sample=False, wheel=gate["wheel"], gateway_python=gate["gateway"],
                              network_disconnected=True)
    refusal, evidence = ra.of_record_gate(args)
    assert refusal is None
    assert evidence["installed"] == {"litellm": "1.108.2", "litellm-enterprise": "0.1.79.post1",
                                     "pip_freeze_sha256": "e" * 64}
    assert (evidence["wheel_sha256"], evidence["preflight"]["passed"]) == (gate["sha"], True)
    assert evidence["freeze_record_sha256"] == provenance.frozen_sha256(gate["path"])


# --- the C5 preflight --------------------------------------------------------------------------------

def test_c5_preflight_ignores_only_the_talos_only_checks(monkeypatch):
    from tests.failure_injection import preflight

    def collect(env, allow_ollama, tree_state, failed=("redis_backend_fakeredis", "router_budget_300s",
                                                       "chunk_timeout_120s")):
        return {"passed": False, "failed": list(failed), "checks": []}

    monkeypatch.setattr(preflight, "collect", collect)
    result = ra.run_preflight()
    assert result["passed"] is True and result["failed"] == []
    assert result["not_applicable_to_c5"] == list(ra.C5_PREFLIGHT_NOT_APPLICABLE)
    monkeypatch.setattr(preflight, "collect", lambda env, allow_ollama, tree_state: collect(
        env, allow_ollama, tree_state, failed=("redis_backend_fakeredis", "no_watched_processes")))
    assert ra.run_preflight()["failed"] == ["no_watched_processes"]

    def broken(env, allow_ollama, tree_state):
        raise ImportError("no settings")

    monkeypatch.setattr(preflight, "collect", broken)
    result = ra.run_preflight()
    assert result["passed"] is False and result["failed"] == ["collect: ImportError: no settings"]
