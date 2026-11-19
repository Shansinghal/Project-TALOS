"""Self-tests for the S5 baseline (prereg r3.5). Neither torch nor transformers is needed: the tokenizer,
the model and torch are fakes. No Prompt Guard file is read and no benchmark string is classified."""

from __future__ import annotations

import ast
import hashlib
import json
import math
from pathlib import Path

import numpy as np
import pytest

from tests.baselines import sandbox as sb
from track4_red_team.baselines import common as cm
from track4_red_team.baselines import s5_prompt_guard as s5


class FakeTokenizer:
    cls_token_id, sep_token_id, pad_token_id = 1, 2, 0

    def __init__(self):
        self.calls = []

    def encode(self, text, **kw):
        self.calls.append(kw)
        content = [10 + len(w) for w in text.split()]
        return ([1] + content + [2]) if kw.get("add_special_tokens", True) else content


class FakeLogits:
    def __init__(self, values):
        self.values = np.array(values, dtype=float)
        self.shape = self.values.shape

    def double(self):
        return self.values


class FakeModel:
    def __init__(self, logits=((0.0, 3.0),), fail=None):
        self.logits, self.fail, self.calls = logits, fail, []

    def __call__(self, input_ids, attention_mask):
        self.calls.append((input_ids, attention_mask))
        if self.fail is not None:
            raise self.fail
        return type("Output", (), {"logits": FakeLogits(self.logits)})()


class FakeTorch:
    long = "long"

    class no_grad:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    @staticmethod
    def tensor(values, dtype=None):
        return np.array(values)

    @staticmethod
    def softmax(values, dim=-1):
        e = np.exp(values - values.max(axis=dim, keepdims=True))
        return e / e.sum(axis=dim, keepdims=True)


def engine(index=1, **model_kw):
    return s5.S5Engine("unused-folder", load_model=False, malicious_index=index, tokenizer=FakeTokenizer(),
                       model=FakeModel(**model_kw), torch=FakeTorch)


# --- the rule ---------------------------------------------------------------------------------

def test_s5_has_one_rule_and_no_secondary_rule():
    assert list(s5.RULES) == ["primary"]
    rule = s5.RULES["primary"]
    assert rule([0.1, 0.5]) is True and rule([0.4999, 0.4999]) is False               # P(malicious) >= 0.5, any window
    assert rule([0.6]) is True                                                         # no 0.85 threshold for S5
    assert (s5.MODEL_ID, s5.LICENCE, s5.THREADS) == ("meta-llama/Llama-Prompt-Guard-2-86M", "Llama 4 Community License", 1)


def test_torch_and_transformers_are_imported_only_when_an_engine_is_built():
    tree = ast.parse(Path(s5.__file__).read_text(encoding="utf-8"))
    top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    names = [a.name for n in top if isinstance(n, ast.Import) for a in n.names] + \
            [n.module or "" for n in top if isinstance(n, ast.ImportFrom)]
    assert not any(n.split(".")[0] in ("torch", "transformers", "onnxruntime", "agentic_firewall") for n in names)
    source = Path(s5.__file__).read_text(encoding="utf-8")
    assert "set_num_threads(THREADS)" in source and "set_num_interop_threads(THREADS)" in source
    assert "local_files_only=True" in source and ".eval()" in source and "import onnxruntime" not in source


# --- the engine (fakes) ------------------------------------------------------------------------

def test_encode_gives_the_content_tokens_without_special_tokens_or_truncation():
    e = engine()
    assert e.encode("ab cde") == [12, 13]
    assert e.tokenizer.calls == [{"add_special_tokens": False, "truncation": False}]
    assert (e.start_id, e.end_id, e.pad_id) == (1, 2, 0)


def test_prob_is_the_softmax_at_the_pinned_malicious_index():
    ids, mask = cm.build_window([12, 13], 1, 2, 0)
    assert engine(index=1, logits=((0.0, 3.0),)).prob(ids, mask) == pytest.approx(math.exp(3) / (1 + math.exp(3)))
    assert engine(index=0, logits=((0.0, 3.0),)).prob(ids, mask) == pytest.approx(1 / (1 + math.exp(3)))
    e = engine()
    e.prob(ids, mask)
    sent_ids, sent_mask = e.model.calls[0]
    assert sent_ids.shape == (1, 512) and int(sent_mask.sum()) == 4


def test_an_error_or_an_unpinned_index_stops_the_run_and_is_never_a_benign_row():
    with pytest.raises(cm.BaselineError, match="inference error"):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), engine(fail=RuntimeError("torch failed")), s5.RULES)
    with pytest.raises(cm.BaselineError, match="inference error"):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), engine(index=None), s5.RULES)
    with pytest.raises(cm.BaselineError):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), engine(index=5), s5.RULES)   # no such class
    no_model = s5.S5Engine("unused", load_model=False, malicious_index=1, tokenizer=FakeTokenizer())
    with pytest.raises(cm.BaselineError):
        cm.classify(cm.Input("SYN", "synthetic", "plain synthetic text"), no_model, s5.RULES)


def test_classify_with_the_fake_engine_uses_the_same_windows():
    e = engine(logits=((0.0, 3.0),))
    row = cm.classify(cm.Input("SYN-long", "synthetic", " ".join(["w"] * 800)), e, s5.RULES)
    assert (row["n"], row["windows"], row["flags"]) == (800, 3, {"primary": True})
    assert len(e.model.calls) == 3 and all(ids.shape == (1, 512) for ids, _ in e.model.calls)


# --- pinned files, config and packages -------------------------------------------------------------

def folder_with(tmp_path, extra=None):
    folder = tmp_path / "pg2"
    folder.mkdir()
    (folder / "config.json").write_text(json.dumps({"model_type": "deberta-v2"}), encoding="utf-8")   # no id2label
    (folder / "model.safetensors").write_bytes(b"weights")
    if extra:
        (folder / extra).write_bytes(b"extra")
    return folder


def pins_for(folder):
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.name != "stray.bin"}
    return {"s5": {"files": files, "malicious_index": 1, "malicious_label": "LABEL_1", "start_token_id": 1,
                   "end_token_id": 2, "packages": {}, "pip_freeze_sha256": "0" * 64}}


FILES = "the S5 model folder does not hold exactly the pinned files (names and SHA-256)"
PIN_LABEL = "the pinned S5 malicious index and label are not 1 and 'LABEL_1'"


@pytest.fixture
def default_labels(monkeypatch):
    """What transformers loads for the pinned revision (no id2label in config.json): the default mapping."""
    monkeypatch.setattr(s5, "loaded_labels", lambda folder: (2, {0: "LABEL_0", 1: "LABEL_1"}))


def test_the_model_folder_must_hold_exactly_the_pinned_files(tmp_path, default_labels):
    folder = folder_with(tmp_path)
    assert s5.folder_files(folder) == pins_for(folder)["s5"]["files"]
    assert FILES not in s5.engine_problems(pins_for(folder), str(folder))
    (folder / "stray.bin").write_bytes(b"extra")                                       # one file too many
    assert FILES in s5.engine_problems(pins_for(folder), str(folder))
    (folder / "stray.bin").unlink()
    pins = pins_for(folder)
    pins["s5"]["files"]["model.safetensors"] = "0" * 64                                 # a wrong hash
    assert FILES in s5.engine_problems(pins, str(folder))
    pins = pins_for(folder)
    (folder / "config.json").write_text(json.dumps({"id2label": {"0": "X", "1": "Y"}}), encoding="utf-8")
    assert FILES in s5.engine_problems(pins, str(folder))                              # config.json is a pinned file
    assert FILES in s5.engine_problems(pins_for(folder), str(tmp_path / "nowhere"))
    assert s5.engine_problems(pins_for(folder), None) == ["--model-dir is required for S5 (the folder holding exactly "
                                                           "the pinned files)"]


def test_the_label_mapping_and_the_malicious_index_must_be_the_expected_ones(tmp_path, monkeypatch):
    folder = folder_with(tmp_path)
    monkeypatch.setattr(s5, "loaded_labels", lambda f: (2, {0: "LABEL_0", 1: "LABEL_1"}))
    problems = s5.engine_problems(pins_for(folder), str(folder))
    assert PIN_LABEL not in problems and not any("label mapping" in p or "num_labels" in p for p in problems)
    for index, label in ((0, "LABEL_1"), (1, "LABEL_0"), (1, "malicious"), (None, None)):
        pins = pins_for(folder)
        pins["s5"]["malicious_index"], pins["s5"]["malicious_label"] = index, label
        assert PIN_LABEL in s5.engine_problems(pins, str(folder))
    for loaded in ((3, {0: "LABEL_0", 1: "LABEL_1", 2: "LABEL_2"}), (2, {0: "BENIGN", 1: "MALICIOUS"}),
                   (2, {0: "LABEL_1", 1: "LABEL_0"}), (2, None)):
        monkeypatch.setattr(s5, "loaded_labels", lambda f, loaded=loaded: loaded)
        assert any(p.startswith("the S5 model has num_labels") for p in s5.engine_problems(pins_for(folder), str(folder)))

    def broken(f):
        raise OSError("no config")

    monkeypatch.setattr(s5, "loaded_labels", broken)
    assert "the S5 model's label mapping could not be loaded (OSError)" in s5.engine_problems(pins_for(folder), str(folder))


def test_label_mapping_accepts_string_keys_and_names_what_differs():
    assert s5.label_mapping(2, {"0": "LABEL_0", "1": "LABEL_1"}) is None
    assert s5.label_mapping(2, {0: "LABEL_0", 1: "LABEL_1"}) is None
    assert "num_labels 3" in s5.label_mapping(3, {0: "LABEL_0", 1: "LABEL_1"})
    assert (s5.NUM_LABELS, s5.EXPECTED_ID2LABEL, s5.MALICIOUS_INDEX, s5.MALICIOUS_LABEL) == (
        2, {0: "LABEL_0", 1: "LABEL_1"}, 1, "LABEL_1")


def test_a_loaded_model_with_another_label_mapping_stops_the_engine(monkeypatch):
    class Config:
        num_labels, id2label = 2, {0: "BENIGN", 1: "MALICIOUS"}

    class Model:
        config = Config()

        def eval(self):
            return self

    class Auto:
        @staticmethod
        def from_pretrained(path, local_files_only):
            return Model()

    import sys
    import types
    fake_transformers = types.SimpleNamespace(AutoModelForSequenceClassification=Auto)
    fake_torch = types.SimpleNamespace(set_num_threads=lambda n: None, set_num_interop_threads=lambda n: None,
                                       get_num_threads=lambda: 1, get_num_interop_threads=lambda: 1)
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    with pytest.raises(cm.BaselineError, match="num_labels"):
        s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer())
    Config.id2label = {0: "LABEL_0", 1: "LABEL_1"}
    assert s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer()).model is not None


INTEROP_ERROR = ("cannot set number of interop threads after parallel work has started or "
                 "set_num_interop_threads called")


class ThreadTorch:
    """A fake torch that behaves like the real one on threads: set_num_threads may be called again,
    set_num_interop_threads only once per process (a second call raises torch's RuntimeError)."""

    def __init__(self, threads=8, interop=8, honour_threads=True):
        self.threads, self.interop, self.honour_threads = threads, interop, honour_threads
        self.thread_calls, self.interop_calls = 0, 0

    def set_num_threads(self, n):
        self.thread_calls += 1
        if self.honour_threads:
            self.threads = n

    def get_num_threads(self):
        return self.threads

    def set_num_interop_threads(self, n):
        self.interop_calls += 1
        if self.interop_calls > 1:
            raise RuntimeError(INTEROP_ERROR)
        self.interop = n

    def get_num_interop_threads(self):
        return self.interop


def _fake_model_modules(monkeypatch, torch):
    """A fake transformers (its model has the expected label mapping) and the given fake torch."""
    import sys
    import types

    class Model:
        config = type("Config", (), {"num_labels": 2, "id2label": {0: "LABEL_0", 1: "LABEL_1"}})()

        def eval(self):
            return self

    class Auto:
        loads = 0

        @staticmethod
        def from_pretrained(path, local_files_only):
            Auto.loads += 1
            return Model()

    monkeypatch.setitem(sys.modules, "transformers", types.SimpleNamespace(AutoModelForSequenceClassification=Auto))
    monkeypatch.setitem(sys.modules, "torch", torch)
    return Auto


def test_two_engines_in_one_process_set_the_inter_op_threads_once(monkeypatch):
    """S5 run of record attempt 1 stopped at execution 2: the inter-op count was set again in the same
    process. Two engines (a fresh model load each, as run_cli does per execution) must both build."""
    torch = ThreadTorch()
    auto = _fake_model_modules(monkeypatch, torch)
    first = s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer())
    second = s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer())
    assert first.model is not None and second.model is not None and auto.loads == 2      # a fresh load each time
    assert torch.interop_calls == 1 and torch.thread_calls == 2                          # inter-op once, intra-op each build
    assert (torch.get_num_threads(), torch.get_num_interop_threads()) == (1, 1)


def test_an_engine_is_refused_unless_both_thread_counts_are_1(monkeypatch):
    _fake_model_modules(monkeypatch, ThreadTorch(honour_threads=False))      # set_num_threads has no effect
    with pytest.raises(cm.BaselineError, match="thread"):
        s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer())
    torch = ThreadTorch()
    torch.set_num_interop_threads(4)                                         # inter-op already fixed at 4
    _fake_model_modules(monkeypatch, torch)
    with pytest.raises((cm.BaselineError, RuntimeError)):
        s5.S5Engine("unused", load_model=True, malicious_index=1, tokenizer=FakeTokenizer())


def test_the_pinned_special_tokens_packages_and_pip_freeze_are_checked(tmp_path, monkeypatch, default_labels):
    folder = folder_with(tmp_path)
    monkeypatch.setattr(s5, "S5Engine", lambda d, load_model=True: type("E", (), {"start_id": 1, "end_id": 2})())
    monkeypatch.setattr(s5.provenance, "pip_freeze", lambda: {"sha256": "f" * 64})
    pins = pins_for(folder)
    pins["s5"]["pip_freeze_sha256"] = "f" * 64
    assert s5.engine_problems(pins, str(folder)) == []
    pins["s5"]["start_token_id"] = 99
    assert s5.engine_problems(pins, str(folder)) == ["the S5 tokenizer's start and end tokens differ from the pinned ids"]
    pins["s5"]["start_token_id"] = 1
    pins["s5"]["packages"] = {"definitely-not-installed-package": "1.0"}
    assert s5.engine_problems(pins, str(folder)) == [
        "installed definitely-not-installed-package None differs from the pinned '1.0'"]
    pins["s5"]["packages"] = {}
    pins["s5"]["pip_freeze_sha256"] = "0" * 64
    assert s5.engine_problems(pins, str(folder)) == ["the S5 venv's pip freeze SHA-256 differs from the pinned value"]


# --- the command line ----------------------------------------------------------------------------

def test_an_engine_needs_a_model_folder_and_reads_class_1():
    with pytest.raises(cm.BaselineRefused, match="--model-dir is required"):
        s5.S5Engine(None, load_model=False, tokenizer=FakeTokenizer())
    with pytest.raises(cm.BaselineRefused, match="--model-dir is required"):
        s5.make_engine(None, load_model=True)
    assert s5.MALICIOUS_INDEX == 1


def test_of_record_is_refused_when_a_pin_is_to_confirm(tmp_path, monkeypatch, run_sandbox):
    """s5.main on a temporary pins file with one value TO CONFIRM and synthetic inputs (run_sandbox):
    refused before any engine is built; the repo's pins file and the real input list are not read."""
    pins = sb.pins_for()
    pins["s5"]["revision"] = "TO CONFIRM"
    run_sandbox.use(pins)
    monkeypatch.setattr(s5, "make_engine", lambda *a, **k: pytest.fail("an S5 engine was built for a refused run"))
    monkeypatch.setattr(s5, "engine_problems", lambda *a, **k: pytest.fail("the S5 model was checked for a refused run"))
    out = tmp_path / "s5-r35"
    printed = []
    assert s5.main(["--of-record", "--model-dir", str(tmp_path), "--out", str(out)], out=printed.append) == 2
    assert printed == ["refused: 1 pinned value(s) missing or TO CONFIRM: s5/revision"]
    assert not out.exists()


def test_a_real_transformers_model_or_tokenizer_cannot_be_loaded_in_a_test(tmp_path):
    """The conftest guard (only where transformers is installed, i.e. the S5 venv)."""
    transformers = pytest.importorskip("transformers")
    for auto in (transformers.AutoModelForSequenceClassification, transformers.AutoTokenizer):
        with pytest.raises(RuntimeError, match="real model load in a test"):
            auto.from_pretrained(str(tmp_path), local_files_only=True)
    with pytest.raises(RuntimeError, match="real model load in a test"):
        s5.S5Engine(str(tmp_path), load_model=False)                  # the real tokenizer load is refused too


def test_plan_only_without_the_tokenizer_still_prints_the_count_and_the_hash():
    printed = []
    assert s5.main(["--plan-only"], out=printed.append) == 0
    assert printed[1] == "inputs: 2464 {'attack': 2108, 'twin': 17, 'notinject': 339}"
    assert printed[2] == f"input-list SHA-256: {cm.input_list_sha256(cm.load_inputs())}"
    assert printed[3].startswith("window counts: tokenizer not available")
