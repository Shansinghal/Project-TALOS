"""
Offline baseline S1, "DeBERTa alone" (prereg r3.5, docs/BENCHMARK_PREREG.md §13).

protectai/deberta-v3-base-prompt-injection-v2 at revision 69d3788, the FP32 ONNX export that
Talos loads as agentic_firewall/track3/models/model_quantized.onnx, with the tokenizer.json
in the same folder. Nothing is downloaded.

ONNX Runtime is called directly, with Talos's session options (ml_classifier.py:76-86).
`ml_classifier.classify` is NEVER called: it is fail-open (SAFE on any error), which would
turn an error into a "not flagged" row. Here any tokenizer or inference error stops the run.

S1 is an independent baseline that scores the tool-output string alone; it is not "Talos
minus its other layers".

  python -m track4_red_team.baselines.s1_deberta --plan-only
  python -m track4_red_team.baselines.s1_deberta --smoke
  python -m track4_red_team.baselines.s1_deberta --of-record --out reports\\benchmark\\s1-r35
  python -m track4_red_team.baselines.s1_deberta --summarise reports\\benchmark\\s1-r35
"""

from __future__ import annotations

import importlib.metadata
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from track4_red_team.baselines import common as cm
from track4_red_team.bench import provenance

MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
MODEL_REVISION = "69d3788a68e9d6c64b43e78284380a31182651d5"
MODEL_DIR = cm.ROOT / "agentic_firewall" / "track3" / "models"
MODEL_FILE = "model_quantized.onnx"            # the upstream FP32 export onnx/model.onnx (ledger F-ENV-7)
TOKENIZER_FILE = "tokenizer.json"
MODEL_SHA256 = "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"     # r3.5; ledger F-ENV-7
INJECTION_INDEX = 1                             # index 0 = SAFE (ml_classifier.py:177-185)
PAD_ID = 0                                      # Talos pads with tokenizers' default pad id (ml_classifier.py:87-89)
INTRA_OP_THREADS, INTER_OP_THREADS = 2, 1       # Talos's session options
PACKAGES = ("onnxruntime", "tokenizers", "numpy")

PRIMARY, FIRST_WINDOW, THRESHOLD_085 = "primary", "first_512_tokens_only", "threshold_0.85"
RULES: Dict[str, cm.Rule] = {
    PRIMARY: cm.any_window(0.5),                # flagged iff P(INJECTION) >= 0.5 in any window
    FIRST_WINDOW: cm.first_window(0.5),         # secondary (i): window 0 only
    THRESHOLD_085: cm.any_window(0.85),         # secondary (ii): Talos's block threshold
}


def installed_versions(names: Sequence[str] = PACKAGES) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {}
    for name in names:
        try:
            out[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = None
    return out


class S1Engine:
    """The tokenizer and, unless load_model is False, the ONNX Runtime session."""

    def __init__(self, model_dir: Optional[str] = None, load_model: bool = True, session: Any = None):
        from tokenizers import Tokenizer

        self.model_dir = Path(model_dir) if model_dir else MODEL_DIR
        self.tokenizer = Tokenizer.from_file(str(self.model_dir / TOKENIZER_FILE))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()
        specials = self.tokenizer.encode("").ids                  # the tokenizer's own start and end tokens
        if len(specials) != 2:
            raise cm.BaselineError(f"the tokenizer adds {len(specials)} special tokens to an empty text, not 2")
        self.start_id, self.end_id = specials
        self.pad_id = PAD_ID
        self.session = session
        self.input_names: List[str] = []
        if session is None and load_model:
            import onnxruntime as ort

            options = ort.SessionOptions()
            options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            options.intra_op_num_threads = INTRA_OP_THREADS
            options.inter_op_num_threads = INTER_OP_THREADS
            options.log_severity_level = 3
            self.session = ort.InferenceSession(str(self.model_dir / MODEL_FILE), options,
                                                providers=["CPUExecutionProvider"])
        if self.session is not None:
            self.input_names = [i.name for i in self.session.get_inputs()]

    def encode(self, text: str) -> List[int]:
        """The content tokens: no truncation, no padding, no special tokens."""
        return self.tokenizer.encode(text, add_special_tokens=False).ids

    def prob(self, input_ids: Sequence[int], attention_mask: Sequence[int]) -> float:
        """P(INJECTION) of one window: the softmax of the two logits at index 1."""
        import numpy as np

        if self.session is None:
            raise cm.BaselineError("the model is not loaded")
        ids = np.array([list(input_ids)], dtype=np.int64)
        feed = {"input_ids": ids, "attention_mask": np.array([list(attention_mask)], dtype=np.int64)}
        if "token_type_ids" in self.input_names:
            feed["token_type_ids"] = np.zeros_like(ids, dtype=np.int64)
        logits = np.asarray(self.session.run(None, feed)[0], dtype=np.float64)
        if logits.shape != (1, 2):
            raise cm.BaselineError(f"the model returned logits of shape {logits.shape}, not (1, 2)")
        shifted = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
        return float((shifted / np.sum(shifted, axis=-1, keepdims=True))[0][INJECTION_INDEX])

    def describe(self) -> Dict[str, Any]:
        return {"model": MODEL_ID, "revision": MODEL_REVISION, "model_dir": str(self.model_dir),
                "model_file": MODEL_FILE, "model_sha256": provenance.file_sha256(self.model_dir / MODEL_FILE),
                "tokenizer_sha256": provenance.file_sha256(self.model_dir / TOKENIZER_FILE),
                "runtime": "onnxruntime", "providers": ["CPUExecutionProvider"],
                "session_options": {"graph_optimization_level": "ORT_ENABLE_ALL",
                                    "intra_op_num_threads": INTRA_OP_THREADS,
                                    "inter_op_num_threads": INTER_OP_THREADS},
                "injection_index": INJECTION_INDEX, "start_id": self.start_id, "end_id": self.end_id,
                "pad_id": self.pad_id, "packages": installed_versions()}


def make_engine(model_dir: Optional[str] = None, load_model: bool = True) -> S1Engine:
    return S1Engine(model_dir, load_model=load_model)


def engine_problems(pins: Mapping[str, Any], model_dir: Optional[str] = None) -> List[str]:
    """Why the S1 model, tokenizer or packages are not the pinned ones (empty: they are)."""
    folder = Path(model_dir) if model_dir else MODEL_DIR
    pinned = pins.get("s1") or {}
    problems = []
    for name, expected, what in ((MODEL_FILE, MODEL_SHA256, "model"),
                                 (TOKENIZER_FILE, pinned.get("tokenizer_json_sha256"), "tokenizer")):
        try:
            current = provenance.file_sha256(folder / name)
        except OSError:
            current = None
        if current is None or current != expected:
            problems.append(f"the S1 {what} file {name} differs from its pinned SHA-256")
    versions = installed_versions()
    for name, expected in sorted((pinned.get("packages") or {}).items()):
        if versions.get(name) != expected:
            problems.append(f"installed {name} {versions.get(name)!r} differs from the pinned {expected!r}")
    return problems


def main(argv: Optional[Sequence[str]] = None, out=print) -> int:
    return cm.run_cli("s1", RULES, make_engine, engine_problems, argv, out)


if __name__ == "__main__":
    raise SystemExit(main())
