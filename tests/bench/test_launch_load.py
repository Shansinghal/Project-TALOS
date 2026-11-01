"""
The launch's model load (prereg r3.3). In size-20261028 the load request gave
up after 5 s, Ollama aborted the load after it had logged the layer split, and
the launch wrote its fingerprint anyway; the model then loaded on the session's
first call. The load must be waited for, confirmed by Ollama's reply and by
"llama-server started", and happen exactly once.
"""

import json

import pytest

from track4_red_team.bench import launch as la
from track4_red_team.bench import sessions as ss

# serve-log lines as Ollama 0.34.2 writes them (size-20261028, launch-1)
START = ('time=2026-10-28T13:05:54.849+05:30 level=INFO source=llama_server.go:434 msg="starting llama-server" '
         'cmd="D:\\\\Ollama\\\\lib\\\\ollama\\\\llama-server.exe --model x --port 51158 -c 8192 -np 2"')
SPLIT = "load_tensors: offloaded 19/33 layers to GPU"
ABORTED = ('time=2026-10-28T13:05:31.460+05:30 level=WARN source=llama_server.go:1311 '
           'msg="client connection closed before llama-server finished loading, aborting load"')
STARTED = ('time=2026-10-28T13:05:58.628+05:30 level=INFO source=llama_server.go:1372 '
           'msg="llama-server started in 3.78 seconds"')
REPLY = {"model": "phi4-mini:3.8b", "response": "", "done": True, "done_reason": "load"}
COLD_LOAD_S = 30.0          # longer than the old 5 s client timeout


def launch_dir(tmp_path, *lines):
    d = tmp_path / "run" / "launch-1"
    d.mkdir(parents=True)
    (d / "ollama_serve.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


def ollama(load_s=COLD_LOAD_S, reply=REPLY):
    """A fake /api/generate: the reply comes only to a client that waits for the load."""
    calls = []

    def post(url, payload, timeout=5.0):
        calls.append({"url": url, "payload": payload, "timeout": timeout})
        return reply if timeout >= load_s else None
    post.calls = calls
    return post


@pytest.fixture(autouse=True)
def no_real_fingerprint(monkeypatch):
    monkeypatch.setattr(ss, "launch_fingerprint", lambda d: {"layer_split": {"gpu_layers": 19, "total_layers": 33}})
    monkeypatch.setattr(ss, "check_launch", lambda run_dir, d: None)


def test_waits_for_the_load_and_takes_one_completed_load(tmp_path):
    d = launch_dir(tmp_path, START, SPLIT, STARTED)
    post = ollama()
    fp = la.load_model_and_fingerprint(d, d.parent, "phi4-mini:3.8b", post=post)
    assert post.calls[0]["timeout"] == 300.0                         # not the 5 s default of _get_json
    assert post.calls[0]["payload"] == {"model": "phi4-mini:3.8b", "prompt": "", "keep_alive": -1}
    assert json.loads((d / ss.FINGERPRINT).read_text(encoding="utf-8")) == fp


def test_no_reply_refuses_even_if_the_log_looks_complete(tmp_path):
    d = launch_dir(tmp_path, START, SPLIT, STARTED)
    with pytest.raises(la.LaunchRefused, match="no reply"):
        la.load_model_and_fingerprint(d, d.parent, "phi4-mini:3.8b", post=ollama(reply=None))
    assert not (d / ss.FINGERPRINT).exists()


def test_an_aborted_load_is_refused_although_its_split_was_logged(tmp_path):
    """size-20261028: the split line is logged before the abort; it must not count."""
    d = launch_dir(tmp_path, START, SPLIT, ABORTED)
    with pytest.raises(la.LaunchRefused, match="did not finish loading"):
        la.load_model_and_fingerprint(d, d.parent, "phi4-mini:3.8b", wait_s=1.0, post=ollama(load_s=0))
    assert not (d / ss.FINGERPRINT).exists()


def test_a_second_load_in_the_serve_run_is_refused(tmp_path):
    """The size-20261028 serve run: an aborted load, then a completed one."""
    d = launch_dir(tmp_path, START, SPLIT, ABORTED, START, SPLIT, STARTED)
    with pytest.raises(la.LaunchRefused, match="loaded 2 times"):
        la.load_model_and_fingerprint(d, d.parent, "phi4-mini:3.8b", post=ollama())
    assert not (d / ss.FINGERPRINT).exists()
