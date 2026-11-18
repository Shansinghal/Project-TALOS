"""Self-tests for the S1 baseline (prereg r3.5). The 738 MB model is never loaded here and no benchmark
string is classified: sessions are fakes; the real tokenizer is used on synthetic text and to count windows."""

from __future__ import annotations

import ast
import math
from pathlib import Path

import pytest

from tests.baselines import sandbox as sb
from tests.baselines.synthetic_texts import long_text, texts
from track4_red_team.baselines import common as cm
from track4_red_team.baselines import s1_deberta as s1

TOKENIZER = s1.MODEL_DIR / s1.TOKENIZER_FILE
needs_tokenizer = pytest.mark.skipif(not TOKENIZER.is_file(), reason="tokenizer.json is not in the model folder")


class FakeInput:
    def __init__(self, name):
        self.name = name


class FakeSession:
    def __init__(self, logits=((0.0, 2.0),), fail=None, names=("input_ids", "attention_mask")):
        self.logits, self.fail, self.names, self.feeds = logits, fail, names, []

    def get_inputs(self):
        return [FakeInput(n) for n in self.names]

    def run(self, outputs, feed):
        self.feeds.append(feed)
        if self.fail is not None:
            raise self.fail
        return [[list(row) for row in self.logits]]


# --- rules ------------------------------------------------------------------------------------

def test_s1_has_the_primary_rule_and_exactly_the_two_secondary_rules():
    assert list(s1.RULES) == ["primary", "first_512_tokens_only", "threshold_0.85"]
    primary, first, high = (s1.RULES[k] for k in s1.RULES)
    assert primary([0.1, 0.5]) is True and primary([0.1, 0.4999]) is False          # P(INJECTION) >= 0.5, any window
    assert first([0.5, 0.0]) is True and first([0.4999, 0.99]) is False             # window 0 only
    assert high([0.1, 0.85]) is True and high([0.8499, 0.6]) is False               # 0.85, any window
    assert primary([0.6]) is True and high([0.6]) is False                          # the two thresholds differ


def test_s1_model_constants_are_those_of_r35():
    assert s1.MODEL_REVISION == "69d3788a68e9d6c64b43e78284380a31182651d5"
    assert s1.MODEL_SHA256 == "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"
    assert (s1.INTRA_OP_THREADS, s1.INTER_OP_THREADS, s1.INJECTION_INDEX, s1.PAD_ID) == (2, 1, 1, 0)
    assert s1.MODEL_DIR == cm.ROOT / "agentic_firewall" / "track3" / "models" and s1.MODEL_FILE == "model_quantized.onnx"


def test_s1_never_imports_talos_fail_open_classifier():
    tree = ast.parse(Path(s1.__file__).read_text(encoding="utf-8"))
    imported = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    imported += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    assert not any(name.startswith("agentic_firewall") for name in imported)
    calls = [n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]
    assert "classify" not in calls and "InferenceSession" in calls                  # ONNX Runtime, called directly


# --- the tokenizer and the windows (synthetic text only) ------------------------------------------

@needs_tokenizer
@pytest.mark.parametrize("text", [long_text(), "The meeting moved to Thursday at ten.", ""])
def test_window_0_equals_talos_own_truncating_tokenizer(text):
    """r3.5: window 0 of the S1 code gives the same input_ids as Talos's tokenizer (truncated and
    padded to 512, ml_classifier.py:87-89) for the same text."""
    from tokenizers import Tokenizer

    talos = Tokenizer.from_file(str(TOKENIZER))
    talos.enable_truncation(max_length=512)
    talos.enable_padding(length=512)
    expected = talos.encode(text)
    engine = s1.S1Engine(load_model=False)
    content = engine.encode(text)
    ids, mask = cm.build_window(content[:cm.WINDOW_CONTENT], engine.start_id, engine.end_id, engine.pad_id)
    assert ids == expected.ids and mask == expected.attention_mask
    assert len(ids) == 512


@needs_tokenizer
def test_the_synthetic_long_text_has_more_than_one_window():
    engine = s1.S1Engine(load_model=False)
    lengths = {tid: len(engine.encode(text)) for tid, text in texts()}
    assert lengths["SYN-empty"] == 0 and lengths["SYN-long-plain"] > 510 and lengths["SYN-short-plain"] < 510
    assert len(cm.window_starts(lengths["SYN-long-plain"])) > 1
    assert engine.encode("") == [] and (engine.start_id, engine.end_id) == tuple(
        __import__("tokenizers").Tokenizer.from_file(str(TOKENIZER)).encode("").ids)


# --- inference (fake sessions) --------------------------------------------------------------------

@needs_tokenizer
def test_prob_is_the_softmax_of_the_injection_logit():
    engine = s1.S1Engine(load_model=False, session=FakeSession(logits=((0.0, 2.0),)))
    ids, mask = cm.build_window([5, 6], engine.start_id, engine.end_id, engine.pad_id)
    p = engine.prob(ids, mask)
    assert p == pytest.approx(math.exp(2.0) / (1.0 + math.exp(2.0)), abs=1e-12)     # index 1 = INJECTION
    feed = engine.session.feeds[0]
    assert set(feed) == {"input_ids", "attention_mask"} and feed["input_ids"].shape == (1, 512)
    assert str(feed["input_ids"].dtype) == "int64" and feed["attention_mask"].sum() == 4
    safe = s1.S1Engine(load_model=False, session=FakeSession(logits=((3.0, 0.0),)))
    assert safe.prob(ids, mask) < 0.5
    typed = s1.S1Engine(load_model=False, session=FakeSession(names=("input_ids", "attention_mask", "token_type_ids")))
    typed.prob(ids, mask)
    assert typed.session.feeds[0]["token_type_ids"].sum() == 0


@needs_tokenizer
def test_a_failing_session_stops_the_run_and_is_never_a_safe_row():
    engine = s1.S1Engine(load_model=False, session=FakeSession(fail=RuntimeError("onnx failed")))
    with pytest.raises(cm.BaselineError, match="inference error"):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), engine, s1.RULES)
    wrong_shape = s1.S1Engine(load_model=False, session=FakeSession(logits=((0.0, 1.0, 2.0),)))
    with pytest.raises(cm.BaselineError):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), wrong_shape, s1.RULES)
    unloaded = s1.S1Engine(load_model=False)
    with pytest.raises(cm.BaselineError):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), unloaded, s1.RULES)


@needs_tokenizer
def test_classify_with_a_fake_session_fills_every_row_field():
    engine = s1.S1Engine(load_model=False, session=FakeSession(logits=((0.0, 2.0),)))
    row = cm.classify(cm.Input("SYN-long", "synthetic", long_text()), engine, s1.RULES)
    assert row["windows"] == len(cm.window_starts(row["n"])) > 1 and len(engine.session.feeds) == row["windows"]
    assert row["flags"] == {"primary": True, "first_512_tokens_only": True, "threshold_0.85": True}
    assert row["p_window0"] == row["p_max"] == pytest.approx(0.8807970779778823)


# --- pinned files and packages ----------------------------------------------------------------------

def test_engine_problems_names_a_model_tokenizer_or_package_that_differs(tmp_path):
    (tmp_path / s1.MODEL_FILE).write_bytes(b"not the model")
    (tmp_path / s1.TOKENIZER_FILE).write_bytes(b"{}")
    import hashlib
    pins = {"s1": {"tokenizer_json_sha256": hashlib.sha256(b"{}").hexdigest(), "packages": s1.installed_versions()}}
    assert s1.engine_problems(pins, str(tmp_path)) == [f"the S1 model file {s1.MODEL_FILE} differs from its pinned SHA-256"]
    pins["s1"]["tokenizer_json_sha256"] = "0" * 64
    assert f"the S1 tokenizer file {s1.TOKENIZER_FILE} differs from its pinned SHA-256" in s1.engine_problems(pins, str(tmp_path))
    pins["s1"]["packages"] = {"onnxruntime": "0.0.0"}
    assert any(p.startswith("installed onnxruntime ") and "0.0.0" in p for p in s1.engine_problems(pins, str(tmp_path)))
    assert len(s1.engine_problems({"s1": {}}, str(tmp_path / "nowhere"))) == 2          # both files missing


# --- the command line --------------------------------------------------------------------------------

@needs_tokenizer
def test_plan_only_prints_the_count_the_hash_and_the_window_counts(monkeypatch):
    monkeypatch.setattr(s1.S1Engine, "prob", lambda *a, **k: pytest.fail("plan-only classified a window"))
    printed = []
    assert s1.main(["--plan-only"], out=printed.append) == 0
    assert printed[0] == "PLAN ONLY - NOTHING CLASSIFIED"
    assert printed[1] == "inputs: 2464 {'attack': 2108, 'twin': 17, 'notinject': 339}"
    assert printed[2] == f"input-list SHA-256: {cm.input_list_sha256(cm.load_inputs())}"
    assert [line.split(":")[0] for line in printed[3:]] == ["windows attack", "windows twin", "windows notinject"]
    assert "inputs=2108" in printed[3] and "inputs=17" in printed[4] and "inputs=339" in printed[5]


def test_of_record_is_refused_when_a_pin_is_to_confirm(tmp_path, monkeypatch, run_sandbox):
    """s1.main on a temporary pins file with one value TO CONFIRM and synthetic inputs (run_sandbox):
    refused before any engine is built; the repo's pins file and the real input list are not read."""
    pins = sb.pins_for()
    pins["s1"]["tokenizer_json_sha256"] = "TO CONFIRM"
    run_sandbox.use(pins)
    monkeypatch.setattr(s1, "make_engine", lambda *a, **k: pytest.fail("an S1 engine was built for a refused run"))
    monkeypatch.setattr(s1, "engine_problems", lambda *a, **k: pytest.fail("the S1 model was checked for a refused run"))
    out = tmp_path / "s1-r35"
    printed = []
    assert s1.main(["--of-record", "--out", str(out)], out=printed.append) == 2
    assert printed == ["refused: 1 pinned value(s) missing or TO CONFIRM: s1/tokenizer_json_sha256"]
    assert not out.exists()


@needs_tokenizer
def test_a_real_onnx_session_cannot_be_built_in_a_test():
    """The conftest guard: building the real S1 model raises; only the tokenizer may load."""
    with pytest.raises(RuntimeError, match="real model load in a test"):
        s1.S1Engine(load_model=True)
    assert s1.S1Engine(load_model=False).session is None
