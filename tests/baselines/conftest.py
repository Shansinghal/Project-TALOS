"""Guards for every baseline self-test: no test may load a real model, so no test can run a real baseline.

Autouse: the real model loaders raise RuntimeError("real model load in a test"):
  * onnxruntime.InferenceSession (S1's ONNX Runtime session), when onnxruntime is installed;
  * transformers' AutoModelForSequenceClassification.from_pretrained and AutoTokenizer.from_pretrained
    (S5's model and tokenizer), when transformers is installed (only the S5 venv has it).
A test that needs an engine passes its own fake (a fake session, tokenizer, model or torch, or a fake
`transformers` module in sys.modules), which never reaches these loaders. The tokenizers library's
Tokenizer.from_file (S1's tokenizer only, no model) is not guarded: the window tests use it on synthetic text.

`run_sandbox`: see tests/baselines/sandbox.py (a temporary pins file and synthetic inputs for any test that
drives a run of record).
"""

from __future__ import annotations

import importlib.util
import sys

import pytest

from tests.baselines.sandbox import RunSandbox

MESSAGE = "real model load in a test"


def _refuse(*args, **kwargs):
    raise RuntimeError(MESSAGE)


class _RefusingAuto:
    """Stands in for transformers' Auto classes: from_pretrained always refuses."""
    from_pretrained = staticmethod(_refuse)


def _installed(name: str) -> bool:
    module = sys.modules.get(name)
    if module is not None:
        return getattr(module, "__spec__", None) is not None
    return importlib.util.find_spec(name) is not None


@pytest.fixture(autouse=True)
def no_real_model_load(monkeypatch):
    if _installed("onnxruntime"):
        import onnxruntime
        monkeypatch.setattr(onnxruntime, "InferenceSession", _refuse)
    if _installed("transformers"):
        import transformers
        monkeypatch.setattr(transformers, "AutoModelForSequenceClassification", _RefusingAuto)
        monkeypatch.setattr(transformers, "AutoTokenizer", _RefusingAuto)


@pytest.fixture
def run_sandbox(tmp_path, monkeypatch):
    return RunSandbox(tmp_path, monkeypatch)
