"""Shared fixtures for the bench self-tests."""

import json

import pytest

from track4_red_team.bench import sessions as ss

CODE = {"git_head": "c0de", "code_trees": {"agentic_firewall": "a1", "track4_red_team": "b2", "tests": "c3",
                                         "requirements.txt": "d4"},
        "git_diff_head_sha256": "d1ff", "untracked_files_sha256": "un7r",
        "frozen_sha256": {"track4_red_team/bench/attribution.py": "f00d"}}
FINGERPRINT = {**CODE, "d16_server_settings": {"OLLAMA_NUM_PARALLEL": "2"}, "cuda_backend": "ollama,cuda_v13",
               "cuda_driver": "13.4", "display_driver": "617.14",
               "layer_split": {"gpu_layers": 19, "total_layers": 33},
               "llama_server_args": {"c": 8192, "np": 2, "context_shift_enabled": True},
               "ollama_exe_sha256": "ab" * 32, "talos_settings": {"Track2Settings": {"ollama_num_ctx": 4096}}}


@pytest.fixture(autouse=True)
def on_ac_power(monkeypatch):
    """Tests never depend on the laptop's real power state; power tests pass their own."""
    monkeypatch.setattr(ss, "ac_online", lambda: True)


@pytest.fixture
def run_dir(tmp_path, monkeypatch):
    """A run folder with one launch whose fingerprint matches the (faked) live code."""
    monkeypatch.setattr(ss, "code_state", lambda: dict(CODE))
    d = tmp_path / "run"
    launch = d / "launch-1"
    launch.mkdir(parents=True)
    (launch / ss.FINGERPRINT).write_text(json.dumps(FINGERPRINT), encoding="utf-8")
    (launch / "ollama_serve.log").write_text("", encoding="utf-8")
    return d
