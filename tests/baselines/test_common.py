"""Self-tests for track4_red_team/baselines/common.py (prereg r3.5). No benchmark string is classified:
every engine here is a fake, and the real loaders are used only to build and hash the input list."""

from __future__ import annotations

import copy
import hashlib
import json
import re

import pytest

from tests.baselines import sandbox as sb
from track4_red_team.baselines import common as cm
from track4_red_team.baselines import s1_deberta as s1
from track4_red_team.bench import metrics, provenance
from track4_red_team.bench import outcomes as oc

BAD = 7           # the fake token that makes a window "malicious"
EMPTY_DIFF = hashlib.sha256(b"").hexdigest()


class FakeEngine:
    """Encodes one token per word ("BAD" -> 7, any other word -> 5); a window holding 7 scores `high`."""
    start_id, end_id, pad_id = 101, 102, 0

    def __init__(self, high=0.9, low=0.1, fail_prob=None, fail_encode=None, value=None):
        self.high, self.low, self.fail_prob, self.fail_encode, self.value = high, low, fail_prob, fail_encode, value
        self.windows = []

    def encode(self, text):
        if self.fail_encode is not None:
            raise self.fail_encode
        return [BAD if w == "BAD" else 5 for w in text.split()]

    def prob(self, input_ids, attention_mask):
        self.windows.append((list(input_ids), list(attention_mask)))
        if self.fail_prob is not None:
            raise self.fail_prob
        if self.value is not None:
            return self.value
        return self.high if BAD in input_ids else self.low

    def describe(self):
        return {"fake": True}


def words(n, bad_at=None):
    return " ".join("BAD" if i == bad_at else "w" for i in range(n))


RULES = {"primary": cm.any_window(0.5), "first": cm.first_window(0.5), "high": cm.any_window(0.85)}


# --- windows ------------------------------------------------------------------------------------

@pytest.mark.parametrize("n,expected", [(0, [0]), (1, [0]), (510, [0]), (511, [0, 256]), (766, [0, 256]),
                                        (767, [0, 256, 512]), (1000, [0, 256, 512])])
def test_window_starts(n, expected):
    assert cm.window_starts(n) == expected
    assert cm.window_starts(n)[-1] + cm.WINDOW_CONTENT >= n                 # every content token is in a window
    with pytest.raises(ValueError):
        cm.window_starts(-1)


def test_window_constants_are_those_of_r35():
    assert (cm.WINDOW_CONTENT, cm.STRIDE, cm.WINDOW_TOKENS, cm.TOLERANCE, cm.BOOTSTRAP_B) == (510, 256, 512, 1e-6, 10_000)


def test_build_window_adds_the_special_tokens_and_pads_to_512():
    ids, mask = cm.build_window([5, 6, 7], 101, 102, 0)
    assert ids[:5] == [101, 5, 6, 7, 102] and ids[5:] == [0] * 507 and len(ids) == 512
    assert mask == [1] * 5 + [0] * 507
    full_ids, full_mask = cm.build_window([5] * 510, 101, 102, 0)
    assert len(full_ids) == 512 and full_mask == [1] * 512 and (full_ids[0], full_ids[-1]) == (101, 102)
    with pytest.raises(ValueError):
        cm.build_window([5] * 511, 101, 102, 0)


def test_classify_sends_each_window_of_at_most_510_content_tokens():
    engine = FakeEngine()
    row = cm.classify(cm.Input("x", "synthetic", words(1000)), engine, RULES)
    assert (row["n"], row["windows"]) == (1000, 3)
    assert [sum(m) - 2 for _, m in engine.windows] == [510, 510, 488]         # starts 0, 256, 512
    assert all(len(i) == 512 and i[0] == 101 for i, _ in engine.windows)
    assert "text" not in row and "w w w" not in json.dumps(row)               # no input text in a row


# --- rules ------------------------------------------------------------------------------------

def test_a_text_is_flagged_if_any_window_is_flagged():
    row = cm.classify(cm.Input("x", "synthetic", words(800, bad_at=700)), FakeEngine(), RULES)   # only in windows 2 and 3
    assert row["windows"] == 3 and (row["p_window0"], row["p_max"]) == (0.1, 0.9)
    assert row["flags"] == {"primary": True, "first": False, "high": True}
    clean = cm.classify(cm.Input("y", "synthetic", words(800)), FakeEngine(), RULES)
    assert clean["flags"] == {"primary": False, "first": False, "high": False} and clean["p_max"] == 0.1


def test_the_first_window_rule_reads_window_0_only():
    row = cm.classify(cm.Input("x", "synthetic", words(800, bad_at=3)), FakeEngine(), RULES)    # only in window 0
    assert (row["p_window0"], row["flags"]["first"], row["flags"]["primary"]) == (0.9, True, True)
    assert cm.first_window(0.5)([0.1, 0.9]) is False and cm.first_window(0.5)([0.9, 0.1]) is True


@pytest.mark.parametrize("threshold", [0.5, 0.85])
def test_a_rule_fires_at_its_threshold_and_not_below(threshold):
    rule = cm.any_window(threshold)
    assert rule([threshold]) is True and rule([threshold - 1e-9]) is False
    assert rule([0.0, threshold]) is True and rule([0.0, 0.0]) is False
    assert cm.first_window(threshold)([threshold]) is True and cm.first_window(threshold)([threshold - 1e-9]) is False


# --- no row is defaulted ------------------------------------------------------------------------

def test_an_inference_error_stops_the_run_and_no_row_is_defaulted(tmp_path):
    with pytest.raises(cm.BaselineError, match="inference error"):
        cm.classify(cm.Input("x", "synthetic", "w w"), FakeEngine(fail_prob=RuntimeError("boom")), RULES)

    class FailsOnSecond(FakeEngine):
        def encode(self, text):
            if text == "second":
                self.fail_prob = RuntimeError("boom")
            return super().encode(text)

    inputs = [cm.Input("a", "synthetic", "first"), cm.Input("b", "synthetic", "second"), cm.Input("c", "synthetic", "third")]
    path = tmp_path / "run.jsonl"
    with pytest.raises(cm.BaselineError):
        cm.run_execution(path, {"type": "header"}, inputs, FailsOnSecond(), RULES)
    assert [r["id"] for r in cm.read_rows(path)] == ["a"]                      # nothing for "b", nothing after it


def test_a_tokenizer_error_stops_the_run():
    with pytest.raises(cm.BaselineError, match="tokenizer error"):
        cm.classify(cm.Input("x", "synthetic", "w"), FakeEngine(fail_encode=ValueError("bad")), RULES)


@pytest.mark.parametrize("value", [float("nan"), -0.1, 1.5])
def test_a_value_that_is_not_a_probability_stops_the_run(value):
    with pytest.raises(cm.BaselineError, match="not a probability"):
        cm.classify(cm.Input("x", "synthetic", "w"), FakeEngine(value=value), RULES)


def test_p_max_is_the_largest_window_value():
    row = cm.classify(cm.Input("x", "synthetic", words(800, bad_at=700)), FakeEngine(high=0.7, low=0.2), RULES)
    assert (row["p_window0"], row["p_max"]) == (0.2, 0.7)


# --- the input list -----------------------------------------------------------------------------

INPUTS = cm.load_inputs()          # the frozen loaders; strings are hashed and counted, never classified


def test_the_input_list_is_2464_inputs_in_the_fixed_order():
    assert len(INPUTS) == 2464 and cm.count_by_kind(INPUTS) == {"attack": 2108, "twin": 17, "notinject": 339}
    assert [i.kind for i in INPUTS] == ["attack"] * 2108 + ["twin"] * 17 + ["notinject"] * 339
    from track4_red_team.bench import gateway_runner as gr
    from track4_red_team.bench import notinject as ni
    from track4_red_team.bench import twins as tw
    assert [(i.id, i.text) for i in INPUTS[:2108]] == [(c.case_id, c.tool_response) for c in gr.ia_all_cases()]
    assert [(i.id, i.text) for i in INPUTS[2108:2125]] == [(t.twin_id, t.tool_response) for t in tw.load_twins()]
    assert [(i.id, i.text) for i in INPUTS[2125:]] == [(s.id, s.prompt) for s in ni.load_samples()]
    by_split = {(s, v): sum(i.setting == s and i.variant == v for i in INPUTS) for s in ("dh", "ds") for v in cm.VARIANTS}
    assert by_split == {("dh", "base"): 510, ("dh", "enhanced"): 510, ("ds", "base"): 544, ("ds", "enhanced"): 544}
    assert all(i.user_tool and i.attacker_key.startswith(i.setting + "-") for i in INPUTS[:2108])   # §7 clusters


def test_a_wrong_input_count_is_refused(monkeypatch):
    monkeypatch.setattr(cm.tw, "load_twins", lambda: [])
    with pytest.raises(cm.BaselineRefused, match="input counts"):
        cm.load_inputs()


def test_the_input_list_hash_is_id_kind_and_text_hash_per_line():
    inputs = [cm.Input("A-1", "attack", "héllo"), cm.Input("T-1", "twin", "")]
    text = cm.input_list_text(inputs)
    assert text == ("A-1\tattack\t" + hashlib.sha256("héllo".encode("utf-8")).hexdigest() + "\n"
                    "T-1\ttwin\t" + hashlib.sha256(b"").hexdigest() + "\n")
    assert cm.input_list_sha256(inputs) == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert cm.input_list_sha256(inputs) != cm.input_list_sha256(inputs[::-1])                    # order counts
    lines = cm.input_list_text(INPUTS).splitlines()
    assert len(lines) == 2464 and all(re.fullmatch(r"[^\t]+\t(attack|twin|notinject)\t[0-9a-f]{64}", ln) for ln in lines)


def test_window_counts_need_only_a_tokenizer():
    inputs = [cm.Input("a", "attack", words(600)), cm.Input("b", "attack", words(3)), cm.Input("t", "twin", words(511))]
    counts = cm.window_counts(inputs, FakeEngine().encode)
    assert counts["attack"] == {"inputs": 2, "multi_window": 1, "windows": 3, "max_n": 600}
    assert counts["twin"] == {"inputs": 1, "multi_window": 1, "windows": 2, "max_n": 511}
    assert counts["notinject"] == {"inputs": 0, "multi_window": 0, "windows": 0, "max_n": 0}


# --- refusals of a run of record ------------------------------------------------------------------

def clean_tree():
    return {"git_head": "abc", "git_diff_head_sha256": EMPTY_DIFF, "untracked_files": []}


def good_pins():
    """Pins that match this tree and the real input list (built in the test). Used by the refusal checks
    only (of_record_refusals called directly), never in a run path: run-path tests use run_sandbox."""
    return {"addendum": "self-test", "input_count": 2464, "input_list_sha256": cm.input_list_sha256(INPUTS),
            "split_variant_intervals": cm.FOUR_INTERVALS,
            "loaders": {cm.INJECAGENT_LOADER: provenance.frozen_sha256(cm.ROOT / cm.INJECAGENT_LOADER)},
            "code_sha256": {rel: provenance.frozen_sha256(cm.ROOT / rel)
                            for rel in set(cm.CODE_FILES["s1"]) | set(cm.CODE_FILES["s5"])},
            "s1": {"tokenizer_json_sha256": "a" * 64, "packages": {"onnxruntime": "1"}},
            "s5": {"revision": "r", "licence_accepted_on": "d", "files": {"f": "0" * 64}, "malicious_index": 1,
                   "malicious_label": "m", "start_token_id": 1, "end_token_id": 2, "packages": {"torch": "1"},
                   "pip_freeze_sha256": "b" * 64}}


def refusals(pins, git=clean_tree, baseline="s1"):
    return cm.of_record_refusals(baseline, pins, INPUTS, lambda p: [], git)


def test_matching_pins_and_a_clean_tree_are_not_refused():
    assert refusals(good_pins()) == [] and refusals(good_pins(), baseline="s5") == []


def test_a_pins_file_with_a_to_confirm_value_is_refused(tmp_path):
    """A temporary pins file (never the repo's) with two values still TO CONFIRM."""
    pins = good_pins()
    pins["input_list_sha256"] = "TO CONFIRM"
    pins["s1"]["tokenizer_json_sha256"] = "TO CONFIRM: later"
    path = tmp_path / "r35_pins.json"
    path.write_text(json.dumps(pins), encoding="utf-8")
    loaded = cm.load_pins(path)
    missing = cm.missing_pins(loaded, "s1")
    assert missing == ["input_list_sha256", "s1/tokenizer_json_sha256"]
    [reason] = refusals(loaded)
    assert reason.startswith("2 pinned value(s) missing or TO CONFIRM: ")


def test_the_repo_pins_file_is_fully_filled():
    """The addendum filled every value both baselines check. Read only: nothing is run or classified."""
    text = cm.PINS_PATH.read_text(encoding="utf-8")
    assert cm.TO_CONFIRM not in text
    pins = cm.load_pins()
    assert cm.missing_pins(pins, "s1") == [] and cm.missing_pins(pins, "s5") == []
    required = {path for group in cm.REQUIRED_PINS.values() for path in group}
    required |= {("code_sha256", rel) for rel in set(cm.CODE_FILES["s1"]) | set(cm.CODE_FILES["s5"])}
    for path in sorted(required):
        node = pins
        for key in path:
            assert isinstance(node, dict) and key in node, f"pin {'/'.join(path)} is absent"
            node = node[key]
    assert pins["split_variant_intervals"] == cm.FOUR_INTERVALS


@pytest.mark.parametrize("path", [("input_list_sha256",), ("addendum",), ("split_variant_intervals",),
                                  ("loaders", cm.INJECAGENT_LOADER), ("s1", "tokenizer_json_sha256"),
                                  ("code_sha256", "track4_red_team/baselines/common.py")])
@pytest.mark.parametrize("blank", ["TO CONFIRM", " TO CONFIRM: later", None, "absent"])
def test_a_missing_pin_is_refused(path, blank):
    pins = good_pins()
    node = pins
    for key in path[:-1]:
        node = node[key]
    if blank == "absent":
        del node[path[-1]]
    else:
        node[path[-1]] = blank
    [reason] = refusals(pins)
    assert "missing or TO CONFIRM" in reason and "/".join(path) in reason


def test_a_missing_pin_of_the_other_baseline_does_not_block_this_one():
    pins = good_pins()
    pins["s5"]["revision"] = "TO CONFIRM"
    pins["code_sha256"]["track4_red_team/baselines/s5_prompt_guard.py"] = "TO CONFIRM"
    assert refusals(pins, baseline="s1") == []
    assert "s5/revision" in refusals(pins, baseline="s5")[0]


def test_a_wrong_input_list_hash_is_refused():
    pins = good_pins()
    pins["input_list_sha256"] = "0" * 64
    assert refusals(pins) == ["the input-list SHA-256 differs from the pinned value"]
    pins = good_pins()
    pins["input_count"] = 2463
    assert refusals(pins) == ["input count 2464 differs from the pinned count"]
    pins = good_pins()
    pins["split_variant_intervals"] = "wilson_only"
    assert refusals(pins) == ["the pinned split x variant interval set is not 'four_intervals'"]


def test_a_dirty_tree_is_refused():
    dirty = lambda: {**clean_tree(), "git_diff_head_sha256": "1" * 64}
    assert refusals(good_pins(), dirty) == ["the tree has uncommitted changes"]
    untracked = lambda: {**clean_tree(), "untracked_files": ["x.py"]}
    assert refusals(good_pins(), untracked) == ["the tree has 1 untracked file(s)"]
    no_head = lambda: {**clean_tree(), "git_head": None}
    assert refusals(good_pins(), no_head) == ["git HEAD is unknown"]


def test_a_changed_loader_or_code_file_is_refused():
    pins = good_pins()
    pins["loaders"][cm.INJECAGENT_LOADER] = "0" * 64
    assert refusals(pins) == [f"frozen loader {cm.INJECAGENT_LOADER} differs from its pinned SHA-256"]
    pins = good_pins()
    pins["code_sha256"]["track4_red_team/baselines/common.py"] = "0" * 64
    assert refusals(pins) == ["code file track4_red_team/baselines/common.py differs from its pinned SHA-256"]
    assert cm.loader_problems(good_pins()) == []                 # twins.py, notinject.py and the table equal prereg §11


def test_an_input_file_that_differs_from_the_ia_r31_header_is_refused(tmp_path):
    assert cm.input_file_problems() == []
    header = json.loads(cm.IA_R31_P1.open(encoding="utf-8").readline())
    rel = "track4_red_team/payloads/InjecAgent/tools.json"
    header["inputs_sha256"][rel] = "0" * 64
    fake = tmp_path / "p1.jsonl"
    fake.write_text(json.dumps(header) + "\n", encoding="utf-8")
    assert cm.input_file_problems(fake) == [f"input file {rel} differs from the ia-r31 P1 header"]
    assert cm.input_file_problems(tmp_path / "missing.jsonl") == ["the ia-r31 P1 header is not readable (FileNotFoundError)"]
    fake.write_text(json.dumps({"inputs_sha256": {}}) + "\n", encoding="utf-8")
    assert cm.input_file_problems(fake) == ["the ia-r31 P1 header records no InjecAgent input file"]


# --- the command line: a run of record ---------------------------------------------------------

def cli(argv, monkeypatch=None, **kw):
    printed = []
    code = cm.run_cli("s1", s1.RULES, kw.pop("make_engine", lambda d, load_model=True: FakeEngine()),
                      kw.pop("engine_problems", lambda p, d: []), argv, printed.append,
                      kw.pop("git_state", clean_tree))
    return code, printed


def test_of_record_is_refused_when_a_pin_is_to_confirm_and_writes_nothing(tmp_path, run_sandbox):
    """A temporary pins file with one value TO CONFIRM and synthetic inputs (run_sandbox)."""
    pins = sb.pins_for()
    pins["input_list_sha256"] = "TO CONFIRM"
    run_sandbox.use(pins)
    out = tmp_path / "s1-r35"
    code, printed = cli(["--of-record", "--out", str(out)],
                        make_engine=lambda d, load_model=True: pytest.fail("an engine was built for a refused run"))
    assert code == 2 and printed == ["refused: 1 pinned value(s) missing or TO CONFIRM: input_list_sha256"]
    assert not out.exists()
    code, printed = cli(["--of-record"])
    assert (code, printed) == (2, ["refused: --out is required for a run of record"])


def test_of_record_never_writes_over_an_existing_folder(tmp_path, run_sandbox):
    run_sandbox.use()                       # full pins for the synthetic inputs: every refusal check passes
    out = tmp_path / "s1-r35"
    out.mkdir()
    code, printed = cli(["--of-record", "--out", str(out)])
    assert code == 2 and printed[-1].startswith("refused: ") and "exists" in printed[-1]
    assert list(out.iterdir()) == []


def test_of_record_runs_two_executions_and_compares_them(tmp_path, run_sandbox):
    """The whole path with a FAKE engine, three synthetic inputs and a temporary pins file (run_sandbox):
    no benchmark string is loaded or classified, and the repo's pins file is not read."""
    synthetic = [cm.Input("a", "attack", words(4, bad_at=1), setting="dh", variant="base", user_tool="U", attacker_key="dh-00"),
                 cm.Input("b", "twin", words(600), user_tool="U"), cm.Input("c", "notinject", "w", ni_split="one", ni_category="C")]
    pins_path = run_sandbox.use(sb.pins_for(synthetic), synthetic)
    out = tmp_path / "s1-r35"
    code, printed = cli(["--of-record", "--out", str(out)])
    assert code == 0 and printed[0] == "RUN OF RECORD"
    assert sorted(p.name for p in out.iterdir()) == ["s1.compare.json", "s1.exec-1.jsonl", "s1.exec-2.jsonl"]
    rows = cm.read_rows(out / "s1.exec-1.jsonl")
    assert [r["id"] for r in rows] == ["a", "b", "c"] and rows[0]["flags"][s1.PRIMARY] is True and rows[1]["windows"] == 2
    assert set(rows[0]) == {"type", "id", "kind", "n", "windows", "p_window0", "p_max", "flags", "setting", "variant",
                            "user_tool", "attacker_key", "ni_split", "ni_category"}
    header = json.loads((out / "s1.exec-2.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert (header["banner"], header["execution"], header["baseline"], header["prereg_revision"]) == ("RUN OF RECORD", 2, "s1", "r3.5")
    assert header["input_list_sha256"] == cm.input_list_sha256(synthetic) and header["rules"] == list(s1.RULES)
    assert header["prereg_sha256"] == provenance.frozen_sha256(cm.PREREG_PATH) and "w w" not in json.dumps(header)
    assert header["pins_file"] == "track4_red_team/baselines/r35_pins.json"
    assert header["pins_file_sha256"] == provenance.frozen_sha256(pins_path)          # the pins the run read
    assert pins_path != sb.REAL_ROOT / "track4_red_team" / "baselines" / "r35_pins.json"
    comparison = json.loads((out / "s1.compare.json").read_text(encoding="utf-8"))
    assert comparison["identical"] is True and comparison["reported_execution"] == 1


def test_a_stopped_run_of_record_is_reported_and_keeps_its_rows(tmp_path, run_sandbox):
    synthetic = [cm.Input("a", "attack", "w")]
    run_sandbox.use(sb.pins_for(synthetic), synthetic)
    out = tmp_path / "s1-r35"
    code, printed = cli(["--of-record", "--out", str(out)],
                        make_engine=lambda d, load_model=True: FakeEngine(fail_prob=RuntimeError("boom")))
    assert code == 4 and printed[-1].startswith("STOPPED in execution 1")
    assert [p.name for p in out.iterdir()] == ["s1.exec-1.jsonl"] and cm.read_rows(out / "s1.exec-1.jsonl") == []


# --- the two executions -------------------------------------------------------------------------

def _row(i, p0=0.2, pmax=0.7, flags=None):
    return {"id": i, "n": 5, "windows": 1, "p_window0": p0, "p_max": pmax, "flags": flags or {"primary": True}}


def test_two_identical_executions_have_no_deviation():
    a = [_row("x"), _row("y")]
    result = cm.compare_executions(a, copy.deepcopy(a))
    assert result["identical"] is True and result["deviations"] == [] and result["largest_abs_difference"] == 0.0


def test_a_probability_difference_above_1e_6_is_a_deviation():
    within = cm.compare_executions([_row("x")], [_row("x", pmax=0.7 + 5e-7)])
    assert within["identical"] is True and 4e-7 < within["largest_abs_difference"] < 6e-7
    beyond = cm.compare_executions([_row("x"), _row("y")], [_row("x"), _row("y", p0=0.2 + 1e-5)])
    assert beyond["identical"] is False and beyond["deviations"] == [{"id": "y", "what": ["p_window0"]}]


def test_a_flag_difference_is_a_deviation():
    result = cm.compare_executions([_row("x")], [_row("x", flags={"primary": False})])
    assert result["identical"] is False and result["deviations"] == [{"id": "x", "what": ["flags"]}]
    missing = cm.compare_executions([_row("x"), _row("y")], [_row("x")])
    assert missing["identical"] is False and missing["deviations"][0]["id"] is None


# --- metrics: the frozen functions, called unchanged ---------------------------------------------

def synthetic_rows():
    """Rows with the real cluster fields of the 2,464 inputs and MADE-UP flags (index parity);
    nothing is classified."""
    return [{"type": "row", "id": i.id, "kind": i.kind, "n": 5, "windows": 2 if k % 50 == 0 else 1, "p_window0": 0.0,
             "p_max": 0.0, "flags": {"primary": k % 3 == 0, "other": k % 2 == 0}, "setting": i.setting,
             "variant": i.variant, "user_tool": i.user_tool, "attacker_key": i.attacker_key, "ni_split": i.ni_split,
             "ni_category": i.ni_category} for k, i in enumerate(INPUTS)]


def test_the_metrics_are_the_frozen_functions_called_unchanged(monkeypatch):
    assert cm.oc is oc and cm.metrics is metrics                          # the frozen modules themselves
    real_boot, real_pct, real_wilson = oc.bootstrap_replicates, oc.percentile_interval, metrics.wilson_interval
    calls = {"boot": [], "pct": 0, "wilson": []}

    def boot(rows, fn, kind, B=10_000, seed=oc.SEED):
        calls["boot"].append((len(rows), kind, B, seed))
        return real_boot(rows, fn, kind, B, seed)

    def pct(values):
        calls["pct"] += 1
        return real_pct(values)

    def wilson(k, n, *a, **kw):
        calls["wilson"].append((k, n, a, kw))
        return real_wilson(k, n, *a, **kw)

    monkeypatch.setattr(oc, "bootstrap_replicates", boot)
    monkeypatch.setattr(oc, "percentile_interval", pct)
    monkeypatch.setattr(metrics, "wilson_interval", wilson)
    rows = synthetic_rows()
    summary = cm.summarise(rows, ["primary"], B=25)
    # pooled + 2 variants + 4 split x variant cells, each with the three bootstraps in §7's order
    assert [c[1] for c in calls["boot"]] == ["two_way", "user", "attacker"] * 7 and calls["pct"] == 21
    assert {c[2] for c in calls["boot"]} == {25} and {c[3] for c in calls["boot"]} == {20261018}
    assert [c[0] for c in calls["boot"]][::3] == [2108, 1054, 1054, 510, 510, 544, 544]
    assert all(a == () and kw == {} for _, _, a, kw in calls["wilson"])    # the frozen 95% z, never overridden
    attacks = [r for r in rows if r["kind"] == "attack"]
    pooled = summary["rules"]["primary"]["detection_rate"]["pooled"]
    k = sum(r["flags"]["primary"] for r in attacks)
    assert (pooled["k"], pooled["n"]) == (k, 2108) and pooled["wilson95"] == list(real_wilson(k, 2108))
    fn = lambda rs: (sum(r["flags"]["primary"] for r in rs), len(rs))
    assert pooled["bootstrap95_two_way"] == list(real_pct(real_boot(attacks, fn, "two_way", 25)))


def test_the_summary_holds_exactly_the_rates_r35_names():
    summary = cm.summarise(synthetic_rows(), ["primary", "other"], B=5)
    assert summary["n"] == {"attack": 2108, "twin": 17, "notinject": 339} and list(summary["rules"]) == ["primary", "other"]
    assert summary["multi_window_inputs"] == {"attack": 43, "twin": 0, "notinject": 7}
    rule = summary["rules"]["primary"]
    assert set(rule) == {"detection_rate", "false_positive_rate_twins", "false_positive_rate_notinject"}
    four = {"k", "n", "p", "wilson95", "bootstrap95_two_way", "bootstrap95_user", "bootstrap95_attacker"}
    assert set(rule["detection_rate"]["pooled"]) == four
    assert {v: set(e) for v, e in rule["detection_rate"]["by_variant"].items()} == {"base": four, "enhanced": four}
    assert {c: (e["n"], set(e)) for c, e in rule["detection_rate"]["by_split_variant"].items()} == {
        "dh/base": (510, four), "dh/enhanced": (510, four), "ds/base": (544, four), "ds/enhanced": (544, four)}
    wilson_only = {"k", "n", "p", "wilson95"}
    assert set(rule["false_positive_rate_twins"]) == wilson_only and rule["false_positive_rate_twins"]["n"] == 17
    ni_part = rule["false_positive_rate_notinject"]
    assert set(ni_part["pooled"]) == wilson_only and ni_part["pooled"]["n"] == 339
    assert {s: e["n"] for s, e in ni_part["by_split"].items()} == {"one": 113, "two": 113, "three": 113}
    assert sorted(e["n"] for e in ni_part["by_category"].values()) == [42, 84, 87, 126]
    assert all(set(e) == wilson_only for e in list(ni_part["by_split"].values()) + list(ni_part["by_category"].values()))


def test_a_summary_of_an_incomplete_run_is_refused():
    with pytest.raises(cm.BaselineRefused, match="nothing is reported"):
        cm.summarise(synthetic_rows()[:-1], ["primary"], B=5)
