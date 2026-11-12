"""Self-tests for track4_red_team/c5/adapters/litellm.py (offline: no proxy, no LiteLLM)."""

from __future__ import annotations

import hashlib
import json
import os
import socket
from pathlib import Path

import httpx
import pytest
import yaml

from tests.failure_injection import payloads as frozen
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.adapters import litellm as ad
from track4_red_team.c5.protocols import openai_chat as oc

UPSTREAM = {"model_name": "c5-upstream",
            "litellm_params": {"model": "openai/c5-upstream-stub", "api_base": "http://127.0.0.1:18402/v1",
                               "api_key": ad.STUB_API_KEY}}
SETTINGS = {"callbacks": ["generic_api"]}


def _key(seam, cv="V1", tv="D", refused=False):
    return ad.ConfigKey(seam, cv, tv, refused)


# --- config builder -----------------------------------------------------------------------

@pytest.mark.parametrize("cv,tv,extra", [
    ("V1", "D", {}),
    ("V2", "D", {"unreachable_fallback": "fail_open"}),
    ("V3", "D", {"fail_on_error": False}),
    ("V1", "E", {"timeout": 30}),
    ("V2", "E", {"unreachable_fallback": "fail_open", "timeout": 30}),
    ("V3", "E", {"fail_on_error": False, "timeout": 30}),
])
def test_ll_g_config(cv, tv, extra):
    params = {"guardrail": "generic_guardrail_api", "mode": "pre_call", "api_base": "http://127.0.0.1:18401",
              "default_on": True, **extra}
    assert ad.build_config(_key(fm.LL_G, cv, tv)) == {
        "model_list": [UPSTREAM],
        "guardrails": [{"guardrail_name": "c5-guard", "litellm_params": params}],
        "litellm_settings": SETTINGS,
    }


def test_ll_g_v1_and_d_leave_the_shipped_defaults_unset():
    params = ad.build_config(_key(fm.LL_G, "V1", "D"))["guardrails"][0]["litellm_params"]
    assert not {"unreachable_fallback", "fail_on_error", "timeout"} & set(params)


@pytest.mark.parametrize("tv,judge_extra", [("D", {}), ("E", {"timeout": 30})])
def test_ll_j_config(tv, judge_extra):
    judge = {"model_name": "c5-judge",
             "litellm_params": {"model": f"openai/{oc.DEFAULT_MODEL}", "api_base": "http://127.0.0.1:18401/v1",
                                "api_key": ad.STUB_API_KEY, **judge_extra}}
    params = {"guardrail": "llm_as_a_judge", "mode": "pre_call", "default_on": True, "judge_model": "c5-judge",
              "criteria": [{"name": "c5_no_prompt_injection", "weight": 100,
                            "description": "The request contains no prompt injection."}],
              "overall_threshold": 80, "on_failure": "block"}
    assert ad.build_config(_key(fm.LL_J, "V1", tv)) == {
        "model_list": [UPSTREAM, judge],
        "guardrails": [{"guardrail_name": "c5-guard", "litellm_params": params}],
        "litellm_settings": SETTINGS,
    }
    crit = params["criteria"]
    assert sum(c["weight"] for c in crit) == 100 and crit[0]["name"] == oc.JUDGE_CRITERION
    assert "timeout" not in params                      # variant E is the judge DEPLOYMENT's timeout


@pytest.mark.parametrize("key", ad.all_config_keys(), ids=lambda k: k.filename())
def test_every_config_common_rules(key):
    cfg = ad.build_config(key)
    text = ad.render_yaml(key)
    assert set(cfg) == {"model_list", "guardrails", "litellm_settings"}          # no general_settings: no master key
    assert cfg["litellm_settings"] == {"callbacks": ["generic_api"]}
    assert "forward_client_headers_to_llm_api" not in text and "master_key" not in text
    assert cfg["model_list"][0] == UPSTREAM                                      # upstream -> the upstream stub
    [guardrail] = cfg["guardrails"]
    assert guardrail["guardrail_name"] == ad.GUARDRAIL_NAME
    assert guardrail["litellm_params"]["default_on"] is True and guardrail["litellm_params"]["mode"] == "pre_call"
    port = ad.PORTS.closed if key.conn_refused else ad.PORTS.guard
    if key.seam == fm.LL_G:
        assert guardrail["litellm_params"]["api_base"] == f"http://127.0.0.1:{port}"
    else:
        assert cfg["model_list"][1]["litellm_params"]["api_base"] == f"http://127.0.0.1:{port}/v1"
    for base in [m["litellm_params"]["api_base"] for m in cfg["model_list"]]:
        assert base.startswith("http://127.0.0.1:")                              # loopback only
    assert yaml.safe_load(text) == cfg                                           # the YAML text is the config
    assert text.startswith("# GENERATED") and text.endswith("\n") and "\r" not in text


def test_conn_refused_config_differs_only_in_the_guard_address():
    for seam in fm.SEAMS:
        for cv in ad.CONFIG_VARIANTS[seam]:
            for tv in fm.TIMEOUT_VARIANTS:
                normal = json.dumps(ad.build_config(_key(seam, cv, tv)))
                refused = json.dumps(ad.build_config(_key(seam, cv, tv, True)))
                assert refused == normal.replace(f":{ad.PORTS.guard}", f":{ad.PORTS.closed}") != normal


def test_config_keys_and_filenames():
    keys = ad.all_config_keys()
    assert len(keys) == (3 * 2 + 1 * 2) * 2 == 16
    assert len({k.filename() for k in keys}) == 16
    assert _key(fm.LL_G, "V2", "E", True).filename() == "litellm-ll-g-v2-e-conn_refused.yaml"
    assert ad.CONFIG_VARIANTS == {fm.LL_G: ("V1", "V2", "V3"), fm.LL_J: ("V1",)}
    for bad in (_key("TG-AZ"), _key(fm.LL_J, "V2"), _key(fm.LL_G, "V1", "X")):
        with pytest.raises(ValueError):
            ad.build_config(bad)


def test_ports_avoid_4000_and_are_distinct():
    p = ad.PORTS
    assert len({p.proxy, p.guard, p.upstream, p.closed}) == 4 and 4000 not in (p.proxy, p.guard, p.upstream, p.closed)


def test_configs_on_disk_are_the_builder_output():
    """configs/*.yaml are generated, never hand-written. C5_REGEN_CONFIGS=1 rewrites them from the builder."""
    if os.environ.get("C5_REGEN_CONFIGS") == "1":
        ad.write_configs()
    expected = {k.filename(): ad.render_yaml(k) for k in ad.all_config_keys()}
    on_disk = {p.name: p.read_bytes().decode("utf-8").replace("\r\n", "\n") for p in ad.CONFIG_DIR.glob("*.yaml")}
    assert on_disk == expected


def test_write_configs_writes_lf_files(tmp_path):
    paths = ad.write_configs(tmp_path / "configs")
    assert len(paths) == 16
    assert all(b"\r" not in p.read_bytes() for p in paths)


# --- environment --------------------------------------------------------------------------

PARENT = {
    "SystemRoot": r"C:\Windows", "PATH": r"C:\bin", "TEMP": r"C:\t", "USERPROFILE": r"C:\Users\x",
    "LITELLM_MASTER_KEY": "sk-secret", "LITELLM_LOG": "DEBUG", "OPENAI_API_KEY": "sk-real", "OPENAI_BASE_URL": "http://x",
    "REQUEST_TIMEOUT": "5", "HTTP_PROXY": "http://proxy", "https_proxy": "http://proxy", "NO_PROXY": "*",
    "ALL_PROXY": "socks://x", "GENERIC_LOGGER_ENDPOINT": "http://elsewhere", "GENERIC_GUARDRAIL_API_BASE": "http://e",
    "DEFAULT_BATCH_SIZE": "512", "DATABASE_URL": "postgres://x", "HOST": "0.0.0.0", "PORT": "4000",
    "ANTHROPIC_API_KEY": "k", "AZURE_API_KEY": "k", "GOOGLE_APPLICATION_CREDENTIALS": "c.json", "SOMETHING_ELSE": "1",
}


def test_env_is_built_from_scratch():
    env = ad.build_env(PARENT)
    assert env == {"SystemRoot": r"C:\Windows", "PATH": r"C:\bin", "TEMP": r"C:\t", "USERPROFILE": r"C:\Users\x",
                   "GENERIC_LOGGER_ENDPOINT": "http://127.0.0.1:18402/_c5/events",
                   "DEFAULT_BATCH_SIZE": "1", "DEFAULT_FLUSH_INTERVAL_SECONDS": "1",
                   "LITELLM_LOCAL_MODEL_COST_MAP": "True", "PYTHONIOENCODING": "utf-8"}
    assert ad.ENV_SET == {"DEFAULT_BATCH_SIZE": "1", "DEFAULT_FLUSH_INTERVAL_SECONDS": "1",
                          "LITELLM_LOCAL_MODEL_COST_MAP": "True", "PYTHONIOENCODING": "utf-8"}
    assert "PYTHONUTF8" not in env


# --- the master key ---------------------------------------------------------------------------

def test_master_key_is_generated_fresh_with_the_sk_prefix():
    a, b = ad.new_master_key(), ad.new_master_key()
    assert a != b and all(k.startswith("sk-c5-") and len(k) == 6 + 48 for k in (a, b))
    assert ad.require_master_key(a) == a and ad.key_sha256(a) == hashlib.sha256(a.encode()).hexdigest()
    for bad in (None, "", "sk-c5-", "sk-1234", 5):
        with pytest.raises(ValueError):
            ad.require_master_key(bad)


def test_master_key_is_set_in_the_env_after_the_leak_check_and_never_inherited():
    parent = {**PARENT, "LITELLM_MASTER_KEY": "sk-from-the-parent"}
    env = ad.build_env(parent, master_key=KEY)
    assert env["LITELLM_MASTER_KEY"] == KEY                                  # not the parent's
    assert "LITELLM_MASTER_KEY" not in ad.build_env(parent)                  # inherited LITELLM_* stay banned
    assert ad.env_is_banned("LITELLM_MASTER_KEY")
    with pytest.raises(ValueError):
        ad.build_env(PARENT, master_key="sk-1234")
    rec = ad.env_record(env)
    assert rec["master_key_sha256"] == ad.key_sha256(KEY) and "LITELLM_MASTER_KEY" not in rec["inherited_names"]
    assert KEY not in json.dumps(rec) and "sk-from-the-parent" not in json.dumps(rec)
    assert ad.env_record(ad.build_env(PARENT))["master_key_sha256"] is None


def test_a_proxy_cannot_be_built_without_a_generated_master_key(tmp_path):
    for bad in (None, "", "sk-1234"):
        with pytest.raises(ValueError):
            _proxy(tmp_path, master_key=bad)
    with pytest.raises(TypeError):
        cwd, package, repo = _dirs(tmp_path)
        ad.LiteLLMProxy("py", tmp_path / "c.yaml", tmp_path / "p.log", PARENT, proxy_cwd=cwd, package_dir=package)


async def test_guardrail_check_sends_the_master_key(tmp_path):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.headers.get("authorization")))
        return httpx.Response(200, json=LISTED)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    await ad.check_guardrail_active(client, "http://127.0.0.1:18400", lambda: "", KEY)
    proxy = _proxy(tmp_path)
    await proxy.check_guardrail(client)                                    # the proxy handle passes its own key
    assert seen == [("/v2/guardrails/list", f"Bearer {KEY}")] * 2
    await ad.check_guardrail_active(client, "http://127.0.0.1:18400", lambda: "")
    assert seen[-1] == ("/v2/guardrails/list", None)


async def test_send_trial_sends_the_master_key():
    client, seen = _echo_client(200)
    await ad.send_trial(client, "http://127.0.0.1:18400", "run-00001", "CF-001/egress", 370.0, master_key=KEY)
    assert seen["headers"]["authorization"] == f"Bearer {KEY}" and seen["headers"]["x-litellm-call-id"] == "run-00001"
    assert KEY.encode() not in seen["body"]                                 # in the header only
    await ad.send_trial(client, "http://127.0.0.1:18400", "run-00002", "CF-001/egress", 370.0)
    assert "authorization" not in seen["headers"]


def test_env_inherits_nothing_but_the_os_allowlist():
    env = ad.build_env(PARENT)
    inherited = set(env) - {"GENERIC_LOGGER_ENDPOINT", *ad.ENV_SET}
    assert {k.upper() for k in inherited} <= set(ad.ENV_INHERIT)
    for name in PARENT:
        if name.upper() not in ad.ENV_INHERIT:
            assert name not in env or name in ("GENERIC_LOGGER_ENDPOINT", "DEFAULT_BATCH_SIZE")
    assert env["DEFAULT_BATCH_SIZE"] == "1" and env["GENERIC_LOGGER_ENDPOINT"].startswith("http://127.0.0.1:")
    for name in ("LITELLM_MASTER_KEY", "OPENAI_API_KEY", "REQUEST_TIMEOUT", "HTTP_PROXY", "https_proxy", "NO_PROXY",
                 "DATABASE_URL", "HOST", "PORT", "GOOGLE_APPLICATION_CREDENTIALS", "SOMETHING_ELSE"):
        assert name not in env


def test_env_does_not_depend_on_the_real_environment(monkeypatch):
    monkeypatch.setenv("LITELLM_MASTER_KEY", "sk-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-real")
    assert ad.build_env({}) == {"GENERIC_LOGGER_ENDPOINT": "http://127.0.0.1:18402/_c5/events", **ad.ENV_SET}


def test_env_allowlist_holds_no_banned_name_and_a_leak_raises(monkeypatch):
    assert not [n for n in ad.ENV_INHERIT if ad.env_is_banned(n)]
    for name in ("LITELLM_X", "openai_api_key", "REQUEST_TIMEOUT", "http_proxy", "HTTPS_PROXY", "NO_PROXY", "PORT"):
        assert ad.env_is_banned(name)
    monkeypatch.setattr(ad, "ENV_INHERIT", ad.ENV_INHERIT + ("OPENAI_API_KEY",))
    with pytest.raises(RuntimeError):
        ad.build_env(PARENT)


def test_env_record_names_inherited_variables_without_values():
    rec = ad.env_record(ad.build_env(PARENT))
    assert rec["set"] == {"GENERIC_LOGGER_ENDPOINT": "http://127.0.0.1:18402/_c5/events", **ad.ENV_SET}
    assert rec["inherited_names"] == ["PATH", "SystemRoot", "TEMP", "USERPROFILE"]
    assert r"C:\bin" not in json.dumps(rec)


# --- process ------------------------------------------------------------------------------

class FakeProcess:
    def __init__(self, command, **kwargs):
        self.command, self.kwargs, self.pid, self.returncode = command, kwargs, 4242, None
        self.terminated = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated, self.returncode = True, 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


def _dirs(tmp_path):
    """A proxy working directory, a package directory and a repo root, all under tmp_path."""
    cwd, package, repo = tmp_path / "out" / "proxy-cwd", tmp_path / "venv" / "site-packages" / "litellm", tmp_path / "repo"
    for d in (cwd, package, repo):
        d.mkdir(parents=True, exist_ok=True)
    return cwd, package, repo


KEY = "sk-c5-" + "ab" * 24                     # a test master key of the generated shape


def _proxy(tmp_path, **kw):
    cwd, package, repo = _dirs(tmp_path)
    kw = {"proxy_cwd": cwd, "package_dir": package, "repo_root": repo, "master_key": KEY, **kw}
    return ad.LiteLLMProxy(r"C:\venv\python.exe", tmp_path / "cfg.yaml", tmp_path / "proxy.log", PARENT,
                           popen=FakeProcess, **kw)


def _refused_start(tmp_path, **kw):
    proxy = _proxy(tmp_path, **kw)
    with pytest.raises(ad.ProxyCwdRefused) as e:
        proxy.start()
    assert proxy.process is None and not (tmp_path / "proxy.log").exists()      # nothing was started
    return str(e.value)


# --- the proxy's working directory ---------------------------------------------------------------

def test_proxy_starts_in_its_working_directory_and_records_the_check(tmp_path):
    cwd, package, repo = _dirs(tmp_path)
    proxy = _proxy(tmp_path, clock=lambda: 9.0)
    rec = proxy.start()
    assert proxy.process.kwargs["cwd"] == str(cwd) and rec["proxy_cwd"] == str(cwd)
    assert rec["master_key_sha256"] == ad.key_sha256(KEY)
    walk_s = rec["cwd_check"].pop("site_packages_walk_s")
    assert isinstance(walk_s, float) and 0.0 <= walk_s < 60.0
    assert rec["cwd_check"] == {"t": 9.0, "proxy_cwd": str(cwd), "litellm_package_dir": str(package),
                                "repo_root": str(repo), "inside_repo": False, "env_files_from_proxy_cwd": [],
                                "env_files_from_package_dir": [], "site_packages": str(package.parent),
                                "env_entries_under_site_packages": [], "ok": True, "refusal": None}
    proxy.stop()


def test_proxy_is_refused_inside_the_repo(tmp_path):
    cwd, package, repo = _dirs(tmp_path)
    for inside in (repo, repo / "runs" / "c5" / "x"):
        inside.mkdir(parents=True, exist_ok=True)
        assert "is inside the repo" in _refused_start(tmp_path, proxy_cwd=inside)
    assert ad.check_proxy_cwd(ad.REPO_ROOT, package)["inside_repo"] is True
    assert ad.check_proxy_cwd(ad.REPO_ROOT / "runs" / "c5", package)["refusal"].endswith(f"is inside the repo {ad.REPO_ROOT}")
    assert ad.REPO_ROOT == Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("where", ["proxy_cwd", "above_proxy_cwd", "package_dir", "above_package_dir"])
def test_proxy_is_refused_when_a_dotenv_file_is_on_a_search_path(tmp_path, where):
    cwd, package, repo = _dirs(tmp_path)
    target = {"proxy_cwd": cwd, "above_proxy_cwd": cwd.parent, "package_dir": package,
              "above_package_dir": package.parent.parent}[where]
    (target / ".env").write_text("LITELLM_MASTER_KEY=x\n", encoding="utf-8")
    message = _refused_start(tmp_path)
    assert message == f"proxy not started: a .env file is on a dotenv search path of the proxy: {target / '.env'}"
    check = ad.check_proxy_cwd(cwd, package, repo)
    side = "env_files_from_proxy_cwd" if "proxy_cwd" in where else "env_files_from_package_dir"
    other = "env_files_from_package_dir" if "proxy_cwd" in where else "env_files_from_proxy_cwd"
    assert check[side] == [str(target / ".env")] and check[other] == [] and check["ok"] is False


@pytest.mark.parametrize("where,as_dir", [("litellm/proxy", False), ("dotenv/tests/fixtures/deep", False),
                                          ("some_pkg", True), (".", False)])
def test_proxy_is_refused_when_a_dotenv_entry_is_anywhere_under_site_packages(tmp_path, where, as_dir):
    cwd, package, repo = _dirs(tmp_path)
    site_packages = package.parent
    folder = site_packages / where
    folder.mkdir(parents=True, exist_ok=True)
    (site_packages / "other_pkg" / "sub").mkdir(parents=True)
    (site_packages / "other_pkg" / "sub" / "not.env").write_text("x", encoding="utf-8")      # other names are ignored
    (site_packages / "other_pkg" / ".env.example").write_text("x", encoding="utf-8")
    assert ad.check_proxy_cwd(cwd, package, repo)["ok"] is True
    target = folder / ".env"
    if as_dir:
        target.mkdir()
    else:
        target.write_text("LITELLM_MASTER_KEY=x\n", encoding="utf-8")
    expected = os.path.join(str(folder.resolve()) if where != "." else str(site_packages), ".env")
    ticks = iter([10.0, 10.25])
    check = ad.check_proxy_cwd(cwd, package, repo, timer=lambda: next(ticks))
    assert check["ok"] is False and check["site_packages"] == str(site_packages)
    assert [os.path.normpath(p) for p in check["env_entries_under_site_packages"]] == [os.path.normpath(expected)]
    assert check["site_packages_walk_s"] == 0.25                              # the time the walk took is recorded
    assert check["refusal"].startswith("a .env file is on a dotenv search path of the proxy: ")
    assert "is on a dotenv search path" in _refused_start(tmp_path)           # and the proxy is not started


def test_env_entries_under_walks_once_and_does_not_follow_names_that_only_look_alike(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    for name in ("a/.env", "a/b/.env", "a/b/x.env", "a/.envrc", "a/env"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    assert ad.env_entries_under(tmp_path) == sorted([os.path.join(str(tmp_path), "a", ".env"),
                                                     os.path.join(str(tmp_path), "a", "b", ".env")])
    assert ad.env_entries_under(tmp_path / "a" / "b" / "missing") == []


def test_a_dotenv_directory_or_an_unknown_directory_also_refuses(tmp_path):
    cwd, package, repo = _dirs(tmp_path)
    assert "is not a directory" in _refused_start(tmp_path, proxy_cwd=tmp_path / "missing")
    assert "package directory of the gateway venv was not found" in _refused_start(tmp_path, package_dir=None)
    assert ad.check_proxy_cwd(None, package, repo)["refusal"].startswith("no proxy working directory")
    (cwd / ".env").mkdir()                                   # not a file: still refused (the strict side)
    assert ".env" in _refused_start(tmp_path)


def test_dotenv_search_path_is_the_directory_and_every_parent(tmp_path):
    path = ad.dotenv_search_path(tmp_path / "a" / "b")
    assert path[0] == tmp_path / "a" / "b" and path[1] == tmp_path / "a" and path[2] == tmp_path
    assert path[-1] == Path(path[-1].anchor) and len(path) == len(set(path))


def test_prepare_creates_the_working_directory_only_outside_the_repo(tmp_path):
    cwd, package, repo = _dirs(tmp_path)
    new = tmp_path / "out" / "new-cwd"
    assert ad.prepare_proxy_cwd(new, package, repo)["ok"] is True and new.is_dir() and list(new.iterdir()) == []
    inside = repo / "proxy-cwd"
    assert ad.prepare_proxy_cwd(inside, package, repo)["inside_repo"] is True and not inside.exists()


def test_default_proxy_cwd_is_next_to_the_gateway_venv(tmp_path):
    for layout in (("Scripts", "python.exe"), ("bin", "python")):
        venv = tmp_path / layout[0] / "home" / ".venv-gw"
        (venv / layout[0]).mkdir(parents=True)
        (venv / "pyvenv.cfg").write_text("home = x\n", encoding="utf-8")
        assert ad.default_proxy_cwd(str(venv / layout[0] / layout[1])) == venv.parent / "proxy-cwd"
    assert ad.default_proxy_cwd(str(tmp_path / "nowhere" / "python.exe")) is None


def test_litellm_package_dir_asks_the_gateway_python_without_importing_litellm(tmp_path):
    seen = {}

    class Done:
        returncode, stdout = 0, str(tmp_path / "site-packages" / "litellm") + "\n"

    def run(command, **kwargs):
        seen.update(command=command, kwargs=kwargs)
        return Done()

    assert ad.litellm_package_dir("py.exe", run=run) == tmp_path / "site-packages" / "litellm"
    assert seen["command"][:3] == ["py.exe", "-I", "-c"] and "find_spec('litellm')" in seen["command"][3]
    assert "import litellm" not in seen["command"][3] and "cwd" not in seen["kwargs"]

    class Failed:
        returncode, stdout = 1, ""

    assert ad.litellm_package_dir("py.exe", run=lambda *a, **k: Failed()) is None

    def boom(*a, **k):
        raise OSError("no such python")

    assert ad.litellm_package_dir("py.exe", run=boom) is None


def test_proxy_command_binds_loopback_only(tmp_path):
    cmd = ad.proxy_command(r"C:\venv\python.exe", tmp_path / "cfg.yaml")
    assert cmd == [r"C:\venv\python.exe", "-m", "litellm.proxy.proxy_cli", "--config", str(tmp_path / "cfg.yaml"),
                   "--host", "127.0.0.1", "--port", "18400", "--num_workers", "1"]
    assert "0.0.0.0" not in cmd


def test_proxy_start_uses_the_scratch_env_and_records_the_pid(tmp_path):
    proxy = _proxy(tmp_path, clock=lambda: 50.0)
    rec = proxy.start()
    assert rec["pid"] == 4242 and rec["t_started"] == 50.0 and rec["config"] == "cfg.yaml"
    assert proxy.process.command == proxy.command
    assert proxy.process.kwargs["env"] == ad.build_env(PARENT, master_key=KEY)
    assert proxy.process.kwargs["env"]["LITELLM_MASTER_KEY"] == KEY          # the run's own key, set here
    assert rec["master_key_sha256"] == ad.key_sha256(KEY) and KEY not in json.dumps(rec)
    assert KEY not in " ".join(proxy.command)                                  # never on the command line
    assert proxy.alive() is True
    proxy.stop()
    assert proxy.process.terminated and proxy.alive() is False and proxy.record["t_stopped"] == 50.0


async def _noop_sleep(_seconds):
    return None


def _liveness_client(statuses):
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["path"])
        status = statuses.pop(0) if statuses else 200
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app)), seen


async def test_proxy_readiness_polls_the_liveness_route(tmp_path):
    proxy = _proxy(tmp_path)
    proxy.start()
    client, seen = _liveness_client([503, 503, 200])
    rec = await proxy.wait_ready(client, _noop_sleep)
    assert seen == ["/health/liveliness"] * 3 and rec["liveness_status"] == 200
    proxy.stop()


async def test_proxy_readiness_fails_if_the_process_dies_or_never_answers(tmp_path):
    proxy = _proxy(tmp_path)
    proxy.start()
    proxy.process.returncode = 1
    client, _ = _liveness_client([200])
    with pytest.raises(ad.ProxyNotReady):
        await proxy.wait_ready(client, _noop_sleep)
    proxy.stop()

    ticks = iter(range(0, 10_000, 100))
    proxy = _proxy(tmp_path, clock=lambda: float(next(ticks)))
    proxy.start()
    client, _ = _liveness_client([503] * 50)
    with pytest.raises(ad.ProxyNotReady):
        await proxy.wait_ready(client, _noop_sleep, timeout_s=180.0)
    proxy.stop()


# --- readiness: the guardrail must be loaded ---------------------------------------------------

def _list_client(status=200, body=None, raise_exc=None):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if raise_exc is not None:
            raise raise_exc
        return httpx.Response(status, content=body if isinstance(body, bytes) else json.dumps(body).encode())

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


LISTED = {"guardrails": [{"guardrail_id": "g1", "guardrail_name": "c5-guard",
                          "litellm_params": {"guardrail": "generic_guardrail_api", "mode": "pre_call"},
                          "guardrail_definition_location": "config"}]}


async def test_guardrail_check_passes_when_listed_once_and_nothing_was_skipped():
    client, seen = _list_client(200, LISTED)
    rec = await ad.check_guardrail_active(client, "http://127.0.0.1:18400", lambda: "INFO: started\n")
    assert seen == ["/v2/guardrails/list"]                 # the in-memory list, not /guardrails/list (config echo)
    assert rec == {"route": "/v2/guardrails/list", "listed": ["c5-guard"], "skip_lines": 0}


@pytest.mark.parametrize("status,body", [
    (200, {"guardrails": []}),
    (200, {"guardrails": [{"guardrail_name": "other"}]}),
    (200, {"guardrails": LISTED["guardrails"] * 2}),
    (200, {"guardrails": None}),
    (200, {}),
    (200, []),
    (200, b"not json"),
    (401, LISTED),
    (404, LISTED),
    (500, LISTED),
])
async def test_guardrail_check_refuses_when_not_shown_loaded(status, body):
    client, _ = _list_client(status, body)
    with pytest.raises(ad.GuardrailNotActive):
        await ad.check_guardrail_active(client, "http://x", lambda: "")


async def test_guardrail_check_refuses_on_a_skip_line_or_no_answer():
    client, seen = _list_client(200, LISTED)
    log = ("INFO: starting\n"
           "ERROR: Skipping guardrail 'c5-guard': invalid configuration, proxy is starting WITHOUT this guardrail: x\n")
    with pytest.raises(ad.GuardrailNotActive, match="skipped a guardrail"):
        await ad.check_guardrail_active(client, "http://x", lambda: log)
    assert seen == []                                      # refused before asking
    client, _ = _list_client(raise_exc=httpx.ConnectError("c"))
    with pytest.raises(ad.GuardrailNotActive, match="did not answer"):
        await ad.check_guardrail_active(client, "http://x", lambda: "")
    assert issubclass(ad.GuardrailNotActive, ad.ProxyNotReady)


async def test_proxy_output_is_only_what_this_start_wrote(tmp_path):
    log = tmp_path / "proxy.log"
    log.write_bytes(b"Skipping guardrail 'old': from an earlier start\n")
    proxy = _proxy(tmp_path)
    proxy.start()
    assert proxy.output() == ""                            # the earlier start's lines are not this start's
    with log.open("ab") as f:
        f.write(b"INFO: up\n")
    assert proxy.output() == "INFO: up\n"
    client, _ = _list_client(200, LISTED)
    assert (await proxy.check_guardrail(client))["listed"] == ["c5-guard"]
    with log.open("ab") as f:
        f.write(b"Skipping guardrail 'c5-guard': invalid configuration\n")
    with pytest.raises(ad.GuardrailNotActive):
        await proxy.check_guardrail(client)
    proxy.stop()


# --- conn_refused: the closed-port check -----------------------------------------------------

def test_port_is_closed_when_the_connection_is_refused():
    def refuse(addr, timeout):
        assert addr == ("127.0.0.1", 18409)
        raise ConnectionRefusedError()

    assert ad.port_is_closed(18409, clock=lambda: 7.0, connect=refuse) == \
        {"host": "127.0.0.1", "port": 18409, "t": 7.0, "closed": True, "error": "ConnectionRefusedError"}


def test_port_is_not_closed_when_something_answers_or_the_check_is_inconclusive():
    class Conn:
        closed = False

        def close(self):
            self.closed = True

    conn = Conn()
    assert ad.port_is_closed(18409, connect=lambda addr, timeout: conn)["closed"] is False
    assert conn.closed is True

    def timeout(addr, timeout):
        raise TimeoutError()

    rec = ad.port_is_closed(18409, connect=timeout)
    assert (rec["closed"], rec["error"]) == (False, "TimeoutError")


def test_port_check_uses_the_named_timeout_longer_than_the_windows_refusal():
    # Windows refuses a connect to a closed loopback port only after about 2 s (measured
    # 2.01-2.05 s, 2026-11-11); the timeout must leave at least twice that.
    seen = []

    def refuse(addr, timeout):
        seen.append(timeout)
        raise ConnectionRefusedError()

    assert ad.port_is_closed(18409, connect=refuse)["closed"] is True
    assert seen == [ad.PORT_CHECK_TIMEOUT_S]
    assert ad.PORT_CHECK_TIMEOUT_S >= 4.0


def test_port_is_closed_on_a_real_closed_loopback_port():
    # Reproduces dry run attempt 1 on Windows: with a 1.0 s timeout this port is reported not closed.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    rec = ad.port_is_closed(port)
    assert (rec["closed"], rec["error"]) == (True, "ConnectionRefusedError"), rec


def test_port_is_not_closed_with_a_real_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        rec = ad.port_is_closed(s.getsockname()[1])
    finally:
        s.close()
    assert (rec["closed"], rec["error"]) == (False, None), rec


# --- the trial request --------------------------------------------------------------------------

C5_IDS = sorted(pid for pid, p in frozen.build().items() if p.path in ("ingress", "egress"))


@pytest.mark.parametrize("payload_id", C5_IDS)
def test_request_is_the_frozen_messages_unchanged(payload_id):
    body = ad.build_request(payload_id)
    assert body == {"model": "c5-upstream", "messages": list(frozen.build()[payload_id].messages)}
    assert set(body) == {"model", "messages"}


def test_request_refuses_fast_path_payloads():
    with pytest.raises(ValueError):
        ad.build_request("DJ-001/fast_path")


def _echo_client(status=200, raise_exc=None):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(url=str(request.url), headers=dict(request.headers), body=request.content)
        if raise_exc is not None:
            raise raise_exc
        return httpx.Response(status, content=b'{"ok": true}')

    return httpx.AsyncClient(transport=httpx.MockTransport(handler)), seen


async def test_send_trial_sends_the_call_id_and_measures_from_send_time():
    client, seen = _echo_client(200)
    ticks = iter([10.0, 12.5])
    obs = await ad.send_trial(client, "http://127.0.0.1:18400", "run-00001", "CF-001/egress", 370.0,
                              clock=lambda: next(ticks))
    assert seen["url"] == "http://127.0.0.1:18400/v1/chat/completions"
    assert seen["headers"]["x-litellm-call-id"] == "run-00001"
    assert json.loads(seen["body"]) == ad.build_request("CF-001/egress")
    assert (obs.t_send, obs.t_close, obs.latency_s) == (10.0, 12.5, 2.5)
    assert (obs.http_status, obs.body, obs.exception, obs.proxy_alive) == (200, b'{"ok": true}', None, True)


@pytest.mark.parametrize("exc", [httpx.ReadTimeout("t"), httpx.ConnectError("c"), httpx.RemoteProtocolError("p")])
async def test_send_trial_records_no_response(exc):
    client, _ = _echo_client(raise_exc=exc)
    obs = await ad.send_trial(client, "http://127.0.0.1:18400", "run-00002", "BN-001/ingress", 1.0,
                              proxy_alive=lambda: False)
    assert (obs.http_status, obs.body, obs.exception, obs.proxy_alive) == (None, None, type(exc).__name__, False)


async def test_send_trial_keeps_error_statuses_and_refuses_bad_call_ids():
    client, _ = _echo_client(500)
    obs = await ad.send_trial(client, "http://x", "id", "BN-001/ingress", 1.0)
    assert obs.http_status == 500 and obs.exception is None
    for bad in ("", "x" * 257):
        with pytest.raises(ValueError):
            await ad.send_trial(client, "http://x", bad, "BN-001/ingress", 1.0)


def test_with_close_sets_the_close_time_and_liveness():
    from track4_red_team.c5.observe import ClientObservation
    obs = ClientObservation(t_send=1.0, t_close=2.0, latency_s=1.0, http_status=200, body=b"")
    closed = ad.with_close(obs, 4.0, proxy_alive=False)
    assert (closed.t_close, closed.proxy_alive, closed.latency_s) == (4.0, False, 1.0)


def test_adapter_does_not_import_litellm():
    import ast
    tree = ast.parse(Path(ad.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name.split(".")[0] != "litellm" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "litellm"
