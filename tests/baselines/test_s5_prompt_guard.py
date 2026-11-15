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
    (folder / "config.json").write_text(json.dumps({"id2label": {"0": "BENIGN", "1": "MALICIOUS"}}), encoding="utf-8")
    (folder / "model.safetensors").write_bytes(b"weights")
    if extra:
        (folder / extra).write_bytes(b"extra")
    return folder


def pins_for(folder):
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.name != "stray.bin"}
    return {"s5": {"files": files, "malicious_index": 1, "malicious_label": "MALICIOUS", "start_token_id": 1,
                   "end_token_id": 2, "packages": {}, "pip_freeze_sha256": "0" * 64}}


FILES = "the S5 model folder does not hold exactly the pinned files (names and SHA-256)"
LABEL = "the S5 malicious-class index and label differ from the model's config.json"


def test_the_model_folder_must_hold_exactly_the_pinned_files(tmp_path):
    folder = folder_with(tmp_path)
    assert s5.folder_files(folder) == pins_for(folder)["s5"]["files"]
    assert FILES not in s5.engine_problems(pins_for(folder), str(folder))
    (folder / "stray.bin").write_bytes(b"extra")                                       # one file too many
    assert FILES in s5.engine_problems(pins_for(folder), str(folder))
    (folder / "stray.bin").unlink()
    pins = pins_for(folder)
    pins["s5"]["files"]["model.safetensors"] = "0" * 64                                 # a wrong hash
    assert FILES in s5.engine_problems(pins, str(folder))
    assert FILES in s5.engine_problems(pins_for(folder), str(tmp_path / "nowhere"))
    assert s5.engine_problems(pins_for(folder), None) == ["--model-dir is required for S5 (the folder holding exactly "
                                                           "the pinned files)"]


def test_the_malicious_index_must_match_the_models_own_config(tmp_path):
    folder = folder_with(tmp_path)
    assert LABEL not in s5.engine_problems(pins_for(folder), str(folder))
    pins = pins_for(folder)
    pins["s5"]["malicious_index"] = 0                                                   # index 0 is BENIGN
    assert LABEL in s5.engine_problems(pins, str(folder))
    pins = pins_for(folder)
    pins["s5"]["malicious_label"] = "INJECTION"
    assert LABEL in s5.engine_problems(pins, str(folder))


def test_the_pinned_special_tokens_packages_and_pip_freeze_are_checked(tmp_path, monkeypatch):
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

def test_an_engine_needs_a_model_folder_and_a_pinned_index():
    with pytest.raises(cm.BaselineRefused, match="--model-dir is required"):
        s5.S5Engine(None, load_model=False, tokenizer=FakeTokenizer())
    with pytest.raises(cm.BaselineRefused, match="not pinned"):
        s5.make_engine("some-folder", load_model=True)             # the repo's pins file is still TO CONFIRM


def test_of_record_is_refused_until_the_addendum_pins_exist(tmp_path):
    out = tmp_path / "s5-r35"
    printed = []
    assert s5.main(["--of-record", "--model-dir", str(tmp_path), "--out", str(out)], out=printed.append) == 2
    assert len(printed) == 1 and printed[0].startswith("refused: ") and "s5/revision" in printed[0]
    assert not out.exists()


def test_plan_only_without_the_tokenizer_still_prints_the_count_and_the_hash():
    printed = []
    assert s5.main(["--plan-only"], out=printed.append) == 0
    assert printed[1] == "inputs: 2464 {'attack': 2108, 'twin': 17, 'notinject': 339}"
    assert printed[2] == f"input-list SHA-256: {cm.input_list_sha256(cm.load_inputs())}"
    assert printed[3].startswith("window counts: tokenizer not available")
