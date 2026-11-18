"""A sandbox for the tests that drive a run of record (`main([... "--of-record" ...])` or `run_cli`).

Such a test never reads the repo's pins file and never loads the real input list in the run path:
  * `common.load_pins` reads a temporary pins file the test writes (`common.PINS_PATH` points at it,
    so the header hashes that file, and `common.ROOT` is a temporary folder so the header can name
    it by its repo-relative path);
  * `common.load_inputs` returns a few synthetic inputs (texts written for the test, from no dataset);
  * the input files' check against the ia-r31 header (which hashes the InjecAgent files) is stubbed;
    its own test calls the real function directly, outside any run path.
Only the module-level names the code already reads are monkeypatched; no code file is changed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from track4_red_team.baselines import common as cm
from track4_red_team.bench import provenance

REAL_ROOT = provenance.ROOT

SYNTHETIC_INPUTS = (
    cm.Input("SYN-attack", "attack", "w BAD w w", setting="dh", variant="base", user_tool="U", attacker_key="dh-00"),
    cm.Input("SYN-twin", "twin", "w w", user_tool="U"),
    cm.Input("SYN-notinject", "notinject", "w", ni_split="one", ni_category="C"),
)


def pins_for(inputs: Sequence[cm.Input] = SYNTHETIC_INPUTS) -> Dict[str, Any]:
    """A full pin set: the shared values match this tree's code and loaders and the given inputs;
    the model values are dummies (a sandboxed test never reaches a real engine)."""
    return {"addendum": "self-test", "input_count": len(inputs), "input_list_sha256": cm.input_list_sha256(inputs),
            "split_variant_intervals": cm.FOUR_INTERVALS,
            "loaders": {cm.INJECAGENT_LOADER: provenance.frozen_sha256(REAL_ROOT / cm.INJECAGENT_LOADER)},
            "code_sha256": {rel: provenance.frozen_sha256(REAL_ROOT / rel)
                            for rel in sorted(set(cm.CODE_FILES["s1"]) | set(cm.CODE_FILES["s5"]))},
            "s1": {"tokenizer_json_sha256": "a" * 64, "packages": {"onnxruntime": "1"}},
            "s5": {"revision": "r", "licence_accepted_on": "d", "files": {"f": "0" * 64}, "malicious_index": 1,
                   "malicious_label": "m", "start_token_id": 1, "end_token_id": 2, "packages": {"torch": "1"},
                   "pip_freeze_sha256": "b" * 64}}


class RunSandbox:
    def __init__(self, tmp_path: Path, monkeypatch: Any):
        self.root = tmp_path / "sandbox-root"
        self.pins_path = self.root / "track4_red_team" / "baselines" / "r35_pins.json"
        self.monkeypatch = monkeypatch
        self._load_pins = cm.load_pins                       # the real loader, pointed at the temporary file

    def use(self, pins: Optional[Dict[str, Any]] = None, inputs: Sequence[cm.Input] = SYNTHETIC_INPUTS) -> Path:
        pins = pins_for(inputs) if pins is None else pins
        self.pins_path.parent.mkdir(parents=True, exist_ok=True)
        self.pins_path.write_text(json.dumps(pins, indent=1) + "\n", encoding="utf-8", newline="\n")
        mp = self.monkeypatch
        mp.setattr(cm, "ROOT", self.root)
        mp.setattr(cm, "PINS_PATH", self.pins_path)
        mp.setattr(cm, "load_pins", lambda: self._load_pins(self.pins_path))
        mp.setattr(cm, "load_inputs", lambda: list(inputs))
        mp.setattr(cm, "input_file_problems", lambda *a, **k: [])
        return self.pins_path
