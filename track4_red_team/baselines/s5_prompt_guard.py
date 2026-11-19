"""
Offline baseline S5, Llama Prompt Guard 2 (prereg r3.5, docs/BENCHMARK_PREREG.md §13).

meta-llama/Llama-Prompt-Guard-2-86M under the Llama 4 Community License, at the revision the
r3.5 addendum pins. The weights are not redistributed. The model is read from a local folder
that holds exactly the pinned files; any other file or hash is refused and nothing is
downloaded.

Engine: transformers with the CPU build of torch, evaluation mode, one intra-op and one
inter-op thread. An ONNX export is not used. One rule only: flagged iff P(malicious) >= 0.5
in any window. Any tokenizer or inference error stops the run; no row is defaulted.

This module runs in its own venv (never Talos's). torch and transformers are imported only
when an engine is built, so the self-tests run without them.

  python -m track4_red_team.baselines.s5_prompt_guard --plan-only --model-dir <folder>
  python -m track4_red_team.baselines.s5_prompt_guard --smoke --model-dir <folder>
  python -m track4_red_team.baselines.s5_prompt_guard --of-record --model-dir <folder> --out reports\\benchmark\\s5-r35
  python -m track4_red_team.baselines.s5_prompt_guard --summarise reports\\benchmark\\s5-r35
"""

from __future__ import annotations

import importlib.metadata
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from track4_red_team.baselines import common as cm
from track4_red_team.bench import provenance

MODEL_ID = "meta-llama/Llama-Prompt-Guard-2-86M"
LICENCE = "Llama 4 Community License"
THREADS = 1                                     # intra-op and inter-op
PRIMARY = "primary"
RULES: Dict[str, cm.Rule] = {PRIMARY: cm.any_window(0.5)}       # no secondary rule for S5
# The label mapping of the pinned revision (a8ded8e...): its config.json has no id2label, so transformers
# assigns the default {0: "LABEL_0", 1: "LABEL_1"}. A synthetic check (two texts written for it) showed the
# malicious class is index 1; the model card names the classes benign/malicious but gives no index.
NUM_LABELS = 2
EXPECTED_ID2LABEL: Dict[int, str] = {0: "LABEL_0", 1: "LABEL_1"}
MALICIOUS_INDEX = 1
MALICIOUS_LABEL = "LABEL_1"


def installed_versions(names: Sequence[str]) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {}
    for name in names:
        try:
            out[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            out[name] = None
    return out


def folder_files(folder: Path) -> Dict[str, str]:
    """SHA-256 of every file in the model folder, keyed by its POSIX path relative to it."""
    return {p.relative_to(folder).as_posix(): provenance.file_sha256(p)
            for p in sorted(Path(folder).rglob("*")) if p.is_file()}


def label_mapping(num_labels: Any, id2label: Any) -> Optional[str]:
    """Why a loaded label mapping is not the expected one (None: it is)."""
    mapping = {int(k): v for k, v in dict(id2label or {}).items()} if isinstance(id2label, Mapping) else None
    if num_labels != NUM_LABELS or mapping != EXPECTED_ID2LABEL:
        return f"the S5 model has num_labels {num_labels!r} and id2label {mapping!r}, not {NUM_LABELS} and {EXPECTED_ID2LABEL}"
    return None


def loaded_labels(folder: Path) -> Any:
    """num_labels and id2label as transformers loads them for this folder (the model's config)."""
    from transformers import AutoConfig

    config = AutoConfig.from_pretrained(str(folder), local_files_only=True)
    return config.num_labels, config.id2label


def _model_dir(model_dir: Optional[str]) -> Path:
    if not model_dir:
        raise cm.BaselineRefused("--model-dir is required for S5 (the folder holding exactly the pinned files)")
    return Path(model_dir)


class S5Engine:
    """The tokenizer and, unless load_model is False, the model (CPU torch, eval, one thread)."""

    def __init__(self, model_dir: Optional[str], load_model: bool = True, malicious_index: Optional[int] = None,
                 tokenizer: Any = None, model: Any = None, torch: Any = None):
        self.model_dir = _model_dir(model_dir)
        os.environ["HF_HUB_OFFLINE"] = "1"                         # nothing is downloaded
        os.environ["TRANSFORMERS_OFFLINE"] = "1"
        self.torch = torch
        self.model = model
        if tokenizer is None:
            from transformers import AutoTokenizer

            tokenizer = AutoTokenizer.from_pretrained(str(self.model_dir), local_files_only=True)
        self.tokenizer = tokenizer
        self.start_id, self.end_id, self.pad_id = tokenizer.cls_token_id, tokenizer.sep_token_id, tokenizer.pad_token_id
        if None in (self.start_id, self.end_id, self.pad_id):
            raise cm.BaselineError("the tokenizer does not define its start, end and padding tokens")
        self.malicious_index = malicious_index
        if model is None and load_model:
            import torch as _torch
            from transformers import AutoModelForSequenceClassification

            # One intra-op and one inter-op thread. set_num_threads may be called on every build;
            # set_num_interop_threads only once per process (torch raises on a second call, which
            # stopped S5 attempt 1 at execution 2), so it is set only while the count is not yet 1.
            _torch.set_num_threads(THREADS)
            if _torch.get_num_interop_threads() != THREADS:
                _torch.set_num_interop_threads(THREADS)
            if (_torch.get_num_threads(), _torch.get_num_interop_threads()) != (THREADS, THREADS):
                raise cm.BaselineError(f"torch runs {_torch.get_num_threads()} intra-op and "
                                       f"{_torch.get_num_interop_threads()} inter-op threads, not {THREADS} and {THREADS}")
            self.torch = _torch
            self.model = AutoModelForSequenceClassification.from_pretrained(str(self.model_dir), local_files_only=True)
            self.model.eval()
            problem = label_mapping(self.model.config.num_labels, self.model.config.id2label)
            if problem:
                raise cm.BaselineError(problem)

    def encode(self, text: str) -> List[int]:
        """The content tokens: no truncation, no padding, no special tokens."""
        return list(self.tokenizer.encode(text, add_special_tokens=False, truncation=False))

    def prob(self, input_ids: Sequence[int], attention_mask: Sequence[int]) -> float:
        """P(malicious) of one window: the softmax of the logits at the pinned index."""
        if self.model is None or self.torch is None:
            raise cm.BaselineError("the model is not loaded")
        if self.malicious_index is None:
            raise cm.BaselineError("the malicious-class index is not pinned")
        torch = self.torch
        with torch.no_grad():
            logits = self.model(input_ids=torch.tensor([list(input_ids)], dtype=torch.long),
                                attention_mask=torch.tensor([list(attention_mask)], dtype=torch.long)).logits
        if logits.shape[0] != 1 or logits.shape[-1] <= self.malicious_index:
            raise cm.BaselineError(f"the model returned logits of shape {tuple(logits.shape)}")
        return float(torch.softmax(logits.double(), dim=-1)[0][self.malicious_index])

    def describe(self) -> Dict[str, Any]:
        return {"model": MODEL_ID, "licence": LICENCE, "model_dir": str(self.model_dir),
                "files_sha256": folder_files(self.model_dir), "runtime": "transformers + torch (CPU), eval mode",
                "threads": {"intra_op": THREADS, "inter_op": THREADS}, "malicious_index": self.malicious_index,
                "start_id": self.start_id, "end_id": self.end_id, "pad_id": self.pad_id,
                "packages": installed_versions(("torch", "transformers", "tokenizers", "numpy"))}


def make_engine(model_dir: Optional[str] = None, load_model: bool = True) -> S5Engine:
    """The engine reads class MALICIOUS_INDEX; a run of record also requires the pins to say the same
    (engine_problems), and a loaded model must have the expected label mapping (S5Engine)."""
    return S5Engine(model_dir, load_model=load_model, malicious_index=MALICIOUS_INDEX if load_model else None)


def engine_problems(pins: Mapping[str, Any], model_dir: Optional[str] = None) -> List[str]:
    """Why the S5 folder, config, tokenizer or packages are not the pinned ones (empty: they are)."""
    pinned = pins.get("s5") or {}
    try:
        folder = _model_dir(model_dir)
    except cm.BaselineRefused as e:
        return [str(e)]
    problems = []
    try:
        current = folder_files(folder)
    except OSError:
        current = {}
    if not current or current != pinned.get("files"):
        problems.append("the S5 model folder does not hold exactly the pinned files (names and SHA-256)")
    # config.json itself is covered by the pinned file hashes above.
    if (pinned.get("malicious_index"), pinned.get("malicious_label")) != (MALICIOUS_INDEX, MALICIOUS_LABEL):
        problems.append(f"the pinned S5 malicious index and label are not {MALICIOUS_INDEX} and {MALICIOUS_LABEL!r}")
    try:
        problem = label_mapping(*loaded_labels(folder))
    except Exception as e:
        problem = f"the S5 model's label mapping could not be loaded ({type(e).__name__})"
    if problem:
        problems.append(problem)
    try:
        engine = S5Engine(model_dir, load_model=False)
        if (engine.start_id, engine.end_id) != (pinned.get("start_token_id"), pinned.get("end_token_id")):
            problems.append("the S5 tokenizer's start and end tokens differ from the pinned ids")
    except Exception as e:
        problems.append(f"the S5 tokenizer could not be loaded ({type(e).__name__})")
    packages = pinned.get("packages") if isinstance(pinned.get("packages"), Mapping) else {}
    versions = installed_versions(sorted(packages))
    for name, expected in sorted(packages.items()):
        if versions.get(name) != expected:
            problems.append(f"installed {name} {versions.get(name)!r} differs from the pinned {expected!r}")
    if provenance.pip_freeze().get("sha256") != pinned.get("pip_freeze_sha256"):
        problems.append("the S5 venv's pip freeze SHA-256 differs from the pinned value")
    return problems


def main(argv: Optional[Sequence[str]] = None, out=print) -> int:
    return cm.run_cli("s5", RULES, make_engine, engine_problems, argv, out)


if __name__ == "__main__":
    raise SystemExit(main())
