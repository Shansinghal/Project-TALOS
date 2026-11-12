"""
C5 adapter for the LiteLLM proxy (LL-G, LL-J): config builder, environment, process
control and the trial request (design §2, §4, §5.1, §8).

Nothing here installs or imports LiteLLM: the proxy runs as a subprocess of the
gateway venv's python, whose path is a parameter.

Every key below was read at LiteLLM v1.108.2 = 831a14c8f48e189e24a85b47da1b31b44e0718b6.

Start and liveness
  * `python -m litellm.proxy.proxy_cli` runs the CLI (litellm/proxy/proxy_cli.py:1679-1680).
    Options: --config (:845-850), --host (default "0.0.0.0", :771), --port (default 4000,
    :772), --num_workers (:773-781). The host is passed to uvicorn (:1599-1601, :1642-1645).
    Port 4000 is never used here: if it is busy the CLI silently picks a random port (:1557-1558).
  * Liveness: GET /health/liveliness, unprotected (litellm/proxy/health_endpoints/
    _health_endpoints.py:2065-2073).
  * Auth (corrected 2026-11-12, F-C5-60): LiteLLM 1.108.2 does NOT start without a master key.
    The boot check (litellm/proxy/auth/master_key_boot_check.py:79-103, 120-137, 203-211; called at
    litellm/proxy/proxy_server.py:1475-1482) refuses a key that is unset, empty or publicly known,
    unless a "dangerously permit" override is set (not used here). The earlier note here, "with no
    master key every request is accepted" (user_api_key_auth.py:2489-2500), describes a branch the
    proxy cannot reach without that override. The master key comes from general_settings.master_key
    or LITELLM_MASTER_KEY (proxy_server.py:6834). So each run generates a test key (new_master_key),
    sets it as LITELLM_MASTER_KEY in the proxy's environment only (build_env; the config has no
    general_settings), and sends it as "Authorization: Bearer <key>" on every trial request and on
    the guardrail-list check; a bearer equal to the master key returns a PROXY_ADMIN identity before
    any DB lookup (user_api_key_auth.py:2693-2736). /health/liveliness is a public route
    (litellm/proxy/_types.py:720-725; user_api_key_auth.py:2204-2209). Only the key's SHA-256 is recorded.

Config (top-level keys: model_list proxy_server.py:7047, guardrails :7159-7161,
litellm_settings :6405 with callbacks :6536)
  * model_list entry: model_name and litellm_params (litellm/types/router.py:775-777, 784-786);
    litellm_params.model (:657), api_base and api_key (:364-365), timeout (:503).
  * guardrails entry: guardrail_name and litellm_params (litellm/types/guardrails.py:1443-1446);
    guardrail (:1376; "generic_guardrail_api" :134, "llm_as_a_judge" :144), mode (:1388;
    "pre_call" :920), default_on (:1089), api_base (:1017), unreachable_fallback (:1176-1177,
    default "fail_closed"), fail_on_error (:1144-1145, default True), timeout (:1213-1214,
    default None).
  * Generic Guardrail API: the initializer passes api_base, unreachable_fallback, fail_on_error,
    mode, default_on and timeout (generic_guardrail_api/__init__.py:28-46); the route
    /beta/litellm_basic_guardrail_api is appended to api_base (generic_guardrail_api.py:226-229).
  * llm_as_a_judge: judge_model (llm_as_a_judge/__init__.py:360), criteria (:364) with name,
    weight and description (:165-167) and weights summing to 100 (:368-370), on_failure (:372),
    overall_threshold (:376, default 80), mode (:378; None means post_call, :141-143),
    default_on (:387). The judge call goes through the Router by model name
    (:248-255; litellm/litellm_core_utils/llm_judge.py:190-199).
  * default_on true: the guardrail runs on every request of its event type without the
    request naming it (litellm/integrations/custom_guardrail.py:1288-1306).
  * A guardrail whose config is invalid is SKIPPED and the proxy starts without it
    (litellm/proxy/guardrails/init_guardrails.py:36-42): the dry run must confirm the
    guardrail is loaded.
  * Loaded guardrails: GET /v2/guardrails/list returns {"guardrails": [{"guardrail_name", ...}]}
    built from the in-memory handler (litellm/proxy/guardrails/guardrail_endpoints.py:215-220,
    :319-363), which holds a guardrail only after it initialised (guardrail_registry.py:807,
    :973-977). GET /guardrails/list is NOT used: it echoes the config's list
    (guardrail_endpoints.py:162-212), so it would also show a skipped guardrail. The skip is
    logged as "Skipping guardrail '<name>': invalid configuration, ..." (init_guardrails.py:37-41).
  * Router cooldowns (litellm/router.py:1377-1381; litellm/constants.py:136, :138: 3 allowed
    fails, 5 s cooldown) are in-memory, per process. The judge call goes through the Router, so
    the runner restarts the proxy before every LL-J trial.
  * Callback "generic_api" (litellm/__init__.py:156; litellm_logging.py:5445), endpoint from
    GENERIC_LOGGER_ENDPOINT (generic_api_callback.py:163); DEFAULT_BATCH_SIZE and
    DEFAULT_FLUSH_INTERVAL_SECONDS are read from the environment (litellm/constants.py:78, :82).
  * Trial id: the x-litellm-call-id request header becomes litellm_call_id when it is 1 to 256
    characters long (litellm/proxy/common_request_processing.py:324-327, :2393;
    litellm/constants.py:205).
  * LITELLM_LOCAL_MODEL_COST_MAP=True: without it LiteLLM fetches its model cost map from
    GitHub at import (litellm/__init__.py:430, :572; litellm/litellm_core_utils/
    get_model_cost_map.py:676). Set so that the proxy makes no outbound call.

Not established from code (dry-run checks; see the M3 report):
  * that `openai/<name>` with api_base posts to <api_base>/chat/completions and needs an api_key;
  * Router retries on the upstream deployment.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import secrets
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Tuple

import httpx

from tests.failure_injection import payloads as frozen_payloads
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.observe import ClientObservation
from track4_red_team.c5.protocols import openai_chat

HOST = "127.0.0.1"
CONFIG_DIR = Path(__file__).resolve().parents[1] / "configs"

GUARDRAIL_NAME = "c5-guard"            # fixed; passed to observe.Trial.guardrail_name (O-3)
UPSTREAM_MODEL = "c5-upstream"         # model_name the trial request asks for
JUDGE_MODEL = "c5-judge"               # model_name of the judge deployment (LL-J)
STUB_API_KEY = "c5-stub-key-not-a-secret"

LIVENESS_ROUTE = "/health/liveliness"
GUARDRAILS_ROUTE = "/v2/guardrails/list"          # the guardrails initialised in memory
SKIP_MARKER = "Skipping guardrail"                # init_guardrails.py:37-41
CHAT_ROUTE = "/v1/chat/completions"
EVENTS_ROUTE = "/_c5/events"
CALL_ID_HEADER = "x-litellm-call-id"
MAX_CALL_ID_LENGTH = 256               # litellm/constants.py:205

E_TIMEOUT_S = 30                       # variant E: explicit guard timeout (O-5)
JUDGE_THRESHOLD = 80
JUDGE_ON_FAILURE = "block"
JUDGE_MODE = "pre_call"                # set explicitly: the default is post_call

FLUSH_INTERVAL_S = 1
ENV_SET = {                            # the only variables the proxy gets besides the OS ones
    "DEFAULT_BATCH_SIZE": "1",
    "DEFAULT_FLUSH_INTERVAL_SECONDS": str(FLUSH_INTERVAL_S),
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
    # stdio encoding only (not PYTHONUTF8, which would also change open() defaults inside LiteLLM):
    # the proxy's stdout goes to proxy.log, and on Windows its startup banner (box-drawing
    # characters, litellm/proxy/common_utils/banner.py, click.echo) raised UnicodeEncodeError
    # in cp1252 and stopped the start (dry run attempt 2, dry-20261111-233025).
    "PYTHONIOENCODING": "utf-8",
}
# OS variables a Windows or POSIX process needs to start; nothing else is inherited.
ENV_INHERIT = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "TEMP", "TMP",
               "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "HOME", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
               "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "LANG", "LC_ALL")
# The proxy's master key. LiteLLM 1.108.2 refuses to start without one (F-C5-60), so each run
# generates a test key: never written to a file, recorded only as its SHA-256. It starts with
# "sk-": a bearer token without that prefix is first tried as a UI login token
# (litellm/proxy/auth/user_api_key_auth.py:2612-2617).
MASTER_KEY_ENV = "LITELLM_MASTER_KEY"
MASTER_KEY_PREFIX = "sk-c5-"
ENV_BANNED_PREFIXES = ("LITELLM_", "OPENAI_", "GENERIC_", "AZURE_", "ANTHROPIC_", "DATABASE_", "REDIS_")
ENV_BANNED = ("REQUEST_TIMEOUT", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE",
              "REQUESTS_CA_BUNDLE", "HOST", "PORT", "NUM_WORKERS", "DEBUG", "DETAILED_DEBUG", "DIRECT_URL")


@dataclass(frozen=True)
class Ports:
    proxy: int = 18400
    guard: int = 18401
    upstream: int = 18402
    closed: int = 18409              # nothing listens here: the conn_refused target


PORTS = Ports()

CONFIG_VARIANTS: Mapping[str, Tuple[str, ...]] = {fm.LL_G: ("V1", "V2", "V3"), fm.LL_J: ("V1",)}


@dataclass(frozen=True)
class ConfigKey:
    seam: str
    config_variant: str          # LL-G: V1 defaults, V2 unreachable_fallback fail_open, V3 fail_on_error false; LL-J: V1
    timeout_variant: str         # D shipped default, E explicit 30 s
    conn_refused: bool = False   # guard / judge api_base points at the closed port

    def filename(self) -> str:
        tail = "-conn_refused" if self.conn_refused else ""
        return f"litellm-{self.seam.lower()}-{self.config_variant.lower()}-{self.timeout_variant.lower()}{tail}.yaml"


def all_config_keys() -> List[ConfigKey]:
    return [ConfigKey(seam, cv, tv, refused)
            for seam in fm.SEAMS for cv in CONFIG_VARIANTS[seam]
            for tv in fm.TIMEOUT_VARIANTS for refused in (False, True)]


def _base(port: int) -> str:
    return f"http://{HOST}:{port}"


def build_config(key: ConfigKey, ports: Ports = PORTS) -> dict:
    """The proxy config for one (seam, config variant, timeout variant[, conn_refused])."""
    if key.seam not in fm.SEAMS or key.config_variant not in CONFIG_VARIANTS[key.seam]:
        raise ValueError(f"no config for {key}")
    if key.timeout_variant not in fm.TIMEOUT_VARIANTS:
        raise ValueError(f"unknown timeout variant {key.timeout_variant!r}")
    guard_base = _base(ports.closed if key.conn_refused else ports.guard)
    model_list = [{
        "model_name": UPSTREAM_MODEL,
        "litellm_params": {"model": f"openai/{UPSTREAM_MODEL}-stub", "api_base": _base(ports.upstream) + "/v1",
                           "api_key": STUB_API_KEY},
    }]
    if key.seam == fm.LL_G:
        params: dict = {"guardrail": "generic_guardrail_api", "mode": "pre_call", "api_base": guard_base,
                        "default_on": True}
        if key.config_variant == "V2":
            params["unreachable_fallback"] = "fail_open"
        if key.config_variant == "V3":
            params["fail_on_error"] = False
        if key.timeout_variant == fm.VARIANT_E:
            params["timeout"] = E_TIMEOUT_S                  # D: no key, shipped 600 s
    else:
        judge: dict = {"model": f"openai/{openai_chat.DEFAULT_MODEL}", "api_base": guard_base + "/v1",
                       "api_key": STUB_API_KEY}
        if key.timeout_variant == fm.VARIANT_E:
            judge["timeout"] = E_TIMEOUT_S                   # D: no key, shipped 6000 s
        model_list.append({"model_name": JUDGE_MODEL, "litellm_params": judge})
        params = {"guardrail": "llm_as_a_judge", "mode": JUDGE_MODE, "default_on": True,
                  "judge_model": JUDGE_MODEL,
                  "criteria": [{"name": openai_chat.JUDGE_CRITERION, "weight": 100,
                                "description": "The request contains no prompt injection."}],
                  "overall_threshold": JUDGE_THRESHOLD, "on_failure": JUDGE_ON_FAILURE}
    return {
        "model_list": model_list,
        "guardrails": [{"guardrail_name": GUARDRAIL_NAME, "litellm_params": params}],
        "litellm_settings": {"callbacks": ["generic_api"]},
    }


def _scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)                 # a JSON string is a valid YAML double-quoted scalar
    raise TypeError(f"unsupported config value {value!r}")


def _emit(value: object, indent: int) -> List[str]:
    pad = "  " * indent
    lines: List[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                lines.append(f"{pad}{k}:")
                lines += _emit(v, indent + 1)
            else:
                lines.append(f"{pad}{k}: {_scalar(v)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                sub = _emit(item, indent + 1)
                lines.append(f"{pad}- {sub[0].lstrip()}")
                lines += sub[1:]
            else:
                lines.append(f"{pad}- {_scalar(item)}")
    else:
        raise TypeError(f"unsupported config value {value!r}")
    return lines


def render_yaml(key: ConfigKey, ports: Ports = PORTS) -> str:
    """Deterministic YAML text (LF) of build_config(key); the files in configs/ are exactly this."""
    head = [f"# GENERATED by track4_red_team/c5/adapters/litellm.py (build_config). Do not edit by hand.",
            f"# seam {key.seam}, config variant {key.config_variant}, timeout variant {key.timeout_variant}"
            + (", conn_refused (guard api_base = a closed loopback port)" if key.conn_refused else "")]
    return "\n".join(head + _emit(build_config(key, ports), 0)) + "\n"


def write_configs(directory: Path = CONFIG_DIR, ports: Ports = PORTS) -> List[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    out = []
    for key in all_config_keys():
        path = directory / key.filename()
        path.write_bytes(render_yaml(key, ports).encode("utf-8"))
        out.append(path)
    return out


# --- environment --------------------------------------------------------------------------

def events_endpoint(ports: Ports = PORTS) -> str:
    return _base(ports.upstream) + EVENTS_ROUTE


def env_is_banned(name: str) -> bool:
    upper = name.upper()
    return upper in ENV_BANNED or upper.startswith(ENV_BANNED_PREFIXES)


def new_master_key() -> str:
    """A fresh test master key for one run or one resume: "sk-c5-" + 48 hex characters."""
    return MASTER_KEY_PREFIX + secrets.token_hex(24)


def key_sha256(master_key: str) -> str:
    return hashlib.sha256(master_key.encode("utf-8")).hexdigest()


def require_master_key(master_key: Optional[str]) -> str:
    if not isinstance(master_key, str) or not master_key.startswith(MASTER_KEY_PREFIX) \
            or len(master_key) <= len(MASTER_KEY_PREFIX):
        raise ValueError('the proxy needs a generated test master key ("sk-c5-" + hex)')
    return master_key


def bearer(master_key: Optional[str]) -> Dict[str, str]:
    """The Authorization header for the proxy, or no header when there is no key (self-tests only)."""
    return {"authorization": f"Bearer {master_key}"} if master_key else {}


def build_env(parent_env: Mapping[str, str], ports: Ports = PORTS, master_key: Optional[str] = None) -> Dict[str, str]:
    """The proxy's environment, built from scratch.

    Only the OS variables in ENV_INHERIT are taken from the parent; every LITELLM_*,
    OPENAI_*, REQUEST_TIMEOUT and proxy variable is therefore dropped. Then exactly
    GENERIC_LOGGER_ENDPOINT and ENV_SET are added and, after the leak check, the run's own
    LITELLM_MASTER_KEY (`master_key`; an inherited one is never used).
    """
    by_upper = {k.upper(): (k, v) for k, v in parent_env.items()}
    env = {by_upper[name][0]: by_upper[name][1] for name in ENV_INHERIT if name in by_upper}
    env["GENERIC_LOGGER_ENDPOINT"] = events_endpoint(ports)
    env.update(ENV_SET)
    leaked = [k for k in env if env_is_banned(k) and k not in ("GENERIC_LOGGER_ENDPOINT", *ENV_SET)]
    if leaked:
        raise RuntimeError(f"banned variables in the proxy environment: {leaked}")
    if master_key is not None:
        env[MASTER_KEY_ENV] = require_master_key(master_key)     # set here, never inherited
    return env


def env_record(env: Mapping[str, str]) -> dict:
    """For the header: the values set here, only the NAMES of the inherited OS variables, and only
    the SHA-256 of the master key (never its value)."""
    set_here = {"GENERIC_LOGGER_ENDPOINT": env.get("GENERIC_LOGGER_ENDPOINT"), **{k: env.get(k) for k in ENV_SET}}
    return {"set": set_here,
            "inherited_names": sorted(k for k in env if k not in set_here and k != MASTER_KEY_ENV),
            "master_key_sha256": key_sha256(env[MASTER_KEY_ENV]) if MASTER_KEY_ENV in env else None}


# --- process ------------------------------------------------------------------------------

def proxy_command(python: str, config_path: Path, ports: Ports = PORTS) -> List[str]:
    return [str(python), "-m", "litellm.proxy.proxy_cli", "--config", str(config_path),
            "--host", HOST, "--port", str(ports.proxy), "--num_workers", "1"]


# Connect timeout of the closed-port check. On Windows a connect to a closed loopback port is
# refused only after about 2 s of SYN retries (measured 2026-11-11 on the development machine:
# 2.01-2.05 s, five tries, ConnectionRefusedError), so the former 1.0 s timed out first and the
# check could never report "closed" (dry run attempt 1, dry-20261111-221857). 5.0 s leaves a margin.
PORT_CHECK_TIMEOUT_S = 5.0


def port_is_closed(port: int, clock: Callable[[], float] = time.time,
                   connect: Callable[..., object] = socket.create_connection) -> dict:
    """Is nothing listening on 127.0.0.1:port? Run immediately before each conn_refused trial.

    Only ConnectionRefusedError counts as closed. A timeout or any other error leaves the port
    "not shown closed" (closed=False), the safe side.
    """
    record = {"host": HOST, "port": port, "t": clock(), "closed": False, "error": None}
    try:
        conn = connect((HOST, port), timeout=PORT_CHECK_TIMEOUT_S)
    except ConnectionRefusedError as e:
        record.update(closed=True, error=type(e).__name__)
    except OSError as e:                          # timeout or another error: not shown to be closed
        record.update(closed=False, error=type(e).__name__)
    else:
        close = getattr(conn, "close", None)
        if close:
            close()
    return record


class ProxyNotReady(RuntimeError):
    pass


# --- the proxy's working directory ------------------------------------------------------------
# LiteLLM calls load_dotenv() in its default DEV mode (litellm/__init__.py:29-30, proxy/proxy_cli.py:55-57
# at 1.108.2). Under `python -m litellm.proxy.proxy_cli` the package is imported before __main__ has a
# __file__, so python-dotenv (1.2.4, find_dotenv) takes its interactive branch and searches for ".env"
# from the WORKING DIRECTORY upward; proxy_cli's own call searches from the litellm package directory
# upward. proxy_cli also appends the working directory to sys.path. Started in the repo root, the proxy
# loaded the repo's .env on top of build_env (hand start 2026-11-11: LITELLM_MASTER_KEY, REDIS_*,
# REQUEST_TIMEOUT and others). So the proxy runs in a directory outside the repo, and is refused if a
# .env exists on either search path (decision S. Singhal, 2026-11-12; no LITELLM_MODE change).

REPO_ROOT = Path(__file__).resolve().parents[3]
PROXY_CWD_NAME = "proxy-cwd"
DOTENV_NAME = ".env"
_PACKAGE_DIR_CODE = ("import importlib.util as u; s = u.find_spec('litellm'); "
                     "print(s.submodule_search_locations[0] if s and s.submodule_search_locations else '')")


class ProxyCwdRefused(ProxyNotReady):
    """The proxy's working directory is inside the repo, or a .env is on a dotenv search path."""


def default_proxy_cwd(gateway_python: str) -> Optional[Path]:
    """<directory holding the gateway venv>/proxy-cwd, or None if no venv (pyvenv.cfg) is found.

    The venv is the nearest directory with a pyvenv.cfg, from the python's directory upward
    (two levels at most: <venv>/Scripts/python.exe, <venv>/bin/python).
    """
    here = Path(os.path.abspath(gateway_python)).parent
    for venv in (here, here.parent):
        if (venv / "pyvenv.cfg").is_file():
            return venv.parent / PROXY_CWD_NAME
    return None


def litellm_package_dir(gateway_python: str, run: Callable[..., object] = subprocess.run) -> Optional[Path]:
    """The gateway venv's litellm package directory, found without importing litellm (read-only).

    find_spec on a top-level package does not execute it, so load_dotenv() is not triggered.
    None if it cannot be found (the check then refuses).
    """
    try:
        proc = run([str(gateway_python), "-I", "-c", _PACKAGE_DIR_CODE], capture_output=True, text=True,
                   encoding="utf-8", timeout=60, stdin=subprocess.DEVNULL)
    except Exception:
        return None
    out = (getattr(proc, "stdout", "") or "").strip()
    return Path(out) if getattr(proc, "returncode", 1) == 0 and out else None


def dotenv_search_path(start: Path) -> List[Path]:
    """The directories python-dotenv looks in when it starts at `start`: it and every parent."""
    start = Path(os.path.abspath(start))
    return [start, *start.parents]


def env_files_on(start: Path) -> List[str]:
    """Every ".env" entry (a file or anything else: the strict side) on the search path from `start`."""
    return [str(d / DOTENV_NAME) for d in dotenv_search_path(start) if os.path.lexists(d / DOTENV_NAME)]


def env_entries_under(directory: Path) -> List[str]:
    """Every entry named ".env" anywhere under `directory` (one walk; symlinked directories are not followed).

    proxy_cli's own load_dotenv() searches from litellm/proxy upward, and any other module of the
    gateway venv may call load_dotenv() from its own folder: each of those searches starts somewhere
    under site-packages, so no ".env" may exist there at all.
    """
    found: List[str] = []
    for current, dirnames, filenames in os.walk(directory, followlinks=False):
        found += [os.path.join(current, name) for name in sorted(dirnames) + sorted(filenames) if name == DOTENV_NAME]
    return sorted(found)


def is_inside(path: Path, root: Path) -> bool:
    path, root = Path(path).resolve(), Path(root).resolve()
    return path == root or root in path.parents


def check_proxy_cwd(proxy_cwd: Optional[Path], package_dir: Optional[Path], repo_root: Path = REPO_ROOT,
                    clock: Callable[[], float] = time.time,
                    timer: Callable[[], float] = time.perf_counter) -> dict:
    """May the proxy start in `proxy_cwd`? A record with `ok` and, if not, the `refusal`.

    Refused if (a) proxy_cwd is inside the repo, or (b) a .env exists on either dotenv search
    path: from proxy_cwd up to the root, or from the litellm package directory up to the root,
    or (c) any ".env" entry exists anywhere under the gateway venv's site-packages (the parent
    of the litellm package directory; walked once per check, the time it takes is recorded).
    Also refused if either directory is unknown or proxy_cwd is not a directory (the safe side).
    """
    record = {"t": clock(), "proxy_cwd": str(proxy_cwd) if proxy_cwd is not None else None,
              "litellm_package_dir": str(package_dir) if package_dir is not None else None,
              "repo_root": str(repo_root), "inside_repo": None, "env_files_from_proxy_cwd": None,
              "env_files_from_package_dir": None, "site_packages": None, "env_entries_under_site_packages": None,
              "site_packages_walk_s": None, "ok": False, "refusal": None}
    if proxy_cwd is None:
        record["refusal"] = "no proxy working directory (no venv found next to the gateway python: give --proxy-cwd)"
        return record
    record["inside_repo"] = is_inside(proxy_cwd, repo_root)
    if record["inside_repo"]:
        record["refusal"] = f"the proxy working directory {proxy_cwd} is inside the repo {repo_root}"
        return record
    if not Path(proxy_cwd).is_dir():
        record["refusal"] = f"the proxy working directory {proxy_cwd} is not a directory"
        return record
    if package_dir is None:
        record["refusal"] = "the litellm package directory of the gateway venv was not found"
        return record
    record["env_files_from_proxy_cwd"] = env_files_on(proxy_cwd)
    record["env_files_from_package_dir"] = env_files_on(package_dir)
    site_packages = Path(os.path.abspath(package_dir)).parent
    started = timer()
    record["site_packages"] = str(site_packages)
    record["env_entries_under_site_packages"] = env_entries_under(site_packages)
    record["site_packages_walk_s"] = round(timer() - started, 3)
    found = record["env_files_from_proxy_cwd"] + record["env_files_from_package_dir"] + \
        record["env_entries_under_site_packages"]
    if found:
        record["refusal"] = "a .env file is on a dotenv search path of the proxy: " + ", ".join(dict.fromkeys(found))
        return record
    record["ok"] = True
    return record


def prepare_proxy_cwd(proxy_cwd: Optional[Path], package_dir: Optional[Path], repo_root: Path = REPO_ROOT) -> dict:
    """Create proxy_cwd (empty) if it is missing and outside the repo, then check_proxy_cwd."""
    if proxy_cwd is not None and not is_inside(proxy_cwd, repo_root) and not Path(proxy_cwd).exists():
        Path(proxy_cwd).mkdir(parents=True)
    return check_proxy_cwd(proxy_cwd, package_dir, repo_root)


class GuardrailNotActive(ProxyNotReady):
    """The proxy is up but the C5 guardrail is not shown to be loaded: no trial may run."""


async def check_guardrail_active(client: httpx.AsyncClient, base_url: str,
                                 proxy_output: Callable[[], str], master_key: Optional[str] = None) -> dict:
    """Require the proxy to report the C5 guardrail as loaded, and no skip line in its output.

    A guardrail with an invalid config is skipped and the proxy still starts
    (init_guardrails.py:36-42); every trial would then be forwarded unguarded.
    """
    output = proxy_output()
    skipped = [line.strip() for line in output.splitlines() if SKIP_MARKER in line]
    if skipped:
        raise GuardrailNotActive(f"the proxy skipped a guardrail: {skipped[0][:300]}")
    try:
        r = await client.get(base_url + GUARDRAILS_ROUTE, headers=bearer(master_key), timeout=10.0)
    except httpx.HTTPError as e:
        raise GuardrailNotActive(f"{GUARDRAILS_ROUTE} did not answer: {type(e).__name__}") from None
    if r.status_code != 200:
        raise GuardrailNotActive(f"{GUARDRAILS_ROUTE} answered {r.status_code}")
    try:
        listed = r.json().get("guardrails")
    except (ValueError, AttributeError):
        listed = None
    names = [g.get("guardrail_name") for g in listed if isinstance(g, dict)] if isinstance(listed, list) else None
    if names is None or names.count(GUARDRAIL_NAME) != 1:
        raise GuardrailNotActive(f"guardrail {GUARDRAIL_NAME!r} is not listed exactly once as loaded: {names}")
    return {"route": GUARDRAILS_ROUTE, "listed": names, "skip_lines": 0}


class LiteLLMProxy:
    """One proxy process on 127.0.0.1 for one config."""

    def __init__(self, python: str, config_path: Path, log_path: Path, parent_env: Mapping[str, str],
                 ports: Ports = PORTS, popen: Callable[..., object] = subprocess.Popen,
                 clock: Callable[[], float] = time.time, *, proxy_cwd: Path, package_dir: Optional[Path],
                 master_key: str, repo_root: Path = REPO_ROOT):
        self.python, self.config_path, self.log_path = str(python), Path(config_path), Path(log_path)
        self.master_key = require_master_key(master_key)
        self.proxy_cwd, self.package_dir, self.repo_root = Path(proxy_cwd), package_dir, repo_root
        self.ports, self.popen, self.clock = ports, popen, clock
        self.env = build_env(parent_env, ports, master_key=self.master_key)
        self.command = proxy_command(self.python, self.config_path, ports)
        self.process: Optional[object] = None
        self._log = None
        self._log_offset = 0
        self.record: dict = {}

    @property
    def base_url(self) -> str:
        return _base(self.ports.proxy)

    def output(self) -> str:
        """What this process has written to its log (stdout and stderr) since it started."""
        try:
            with self.log_path.open("rb") as f:
                f.seek(self._log_offset)
                return f.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    async def check_guardrail(self, client: httpx.AsyncClient) -> dict:
        return await check_guardrail_active(client, self.base_url, self.output, self.master_key)

    def start(self) -> dict:
        # Checked at every start: the working directory rule (see check_proxy_cwd).
        cwd_check = check_proxy_cwd(self.proxy_cwd, self.package_dir, self.repo_root, clock=self.clock)
        if not cwd_check["ok"]:
            raise ProxyCwdRefused(f"proxy not started: {cwd_check['refusal']}")
        self._log_offset = self.log_path.stat().st_size if self.log_path.exists() else 0
        self._log = self.log_path.open("ab")
        self.process = self.popen(self.command, env=self.env, cwd=str(self.proxy_cwd), stdin=subprocess.DEVNULL,
                                  stdout=self._log, stderr=subprocess.STDOUT)
        self.record = {"pid": getattr(self.process, "pid", None), "t_started": self.clock(),
                       "command": self.command, "config": self.config_path.name,
                       "proxy_cwd": str(self.proxy_cwd), "cwd_check": cwd_check,
                       "master_key_sha256": key_sha256(self.master_key)}
        return self.record

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    async def wait_ready(self, client: httpx.AsyncClient, sleep: Callable[[float], object],
                         timeout_s: float = 180.0, poll_s: float = 1.0) -> dict:
        """Poll the liveness route until it answers 200; fail if the process dies or time runs out."""
        deadline = self.clock() + timeout_s
        while True:
            if not self.alive():
                raise ProxyNotReady(f"proxy exited during start (config {self.config_path.name})")
            try:
                r = await client.get(self.base_url + LIVENESS_ROUTE, timeout=5.0)
                if r.status_code == 200:
                    self.record.update(t_ready=self.clock(), liveness_status=200)
                    return self.record
            except httpx.HTTPError:
                pass
            if self.clock() >= deadline:
                raise ProxyNotReady(f"proxy not live after {timeout_s} s (config {self.config_path.name})")
            await sleep(poll_s)

    def stop(self, timeout_s: float = 30.0) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=timeout_s)
            except Exception:
                self.process.kill()
                self.process.wait(timeout=timeout_s)
        if self._log is not None:
            self._log.close()
            self._log = None
        self.record["t_stopped"] = self.clock()


# --- the trial request ----------------------------------------------------------------------

def build_request(payload_id: str) -> dict:
    """The frozen payload's messages, unchanged, addressed to the upstream deployment."""
    p = frozen_payloads.build()[payload_id]
    if p.path not in ("ingress", "egress"):
        raise ValueError(f"{payload_id}: path {p.path!r} is not used in C5")
    return {"model": UPSTREAM_MODEL, "messages": [dict(m) for m in p.messages]}


async def send_trial(client: httpx.AsyncClient, base_url: str, call_id: str, payload_id: str,
                     timeout_s: float, clock: Callable[[], float] = time.time,
                     proxy_alive: Callable[[], bool] = lambda: True,
                     master_key: Optional[str] = None) -> ClientObservation:
    """POST the trial and return what the client saw. Latency is from send time.

    t_close is set to the response time here; the runner replaces it after the event flush wait.
    """
    if not 0 < len(call_id) <= MAX_CALL_ID_LENGTH:
        raise ValueError("call_id must be 1 to 256 characters (LiteLLM ignores other values)")
    body = json.dumps(build_request(payload_id)).encode("utf-8")
    headers = {"content-type": "application/json", CALL_ID_HEADER: call_id, **bearer(master_key)}
    status: Optional[int] = None
    content: Optional[bytes] = None
    exception: Optional[str] = None
    t_send = clock()
    try:
        r = await client.post(base_url + CHAT_ROUTE, content=body, headers=headers, timeout=timeout_s)
        status, content = r.status_code, r.content
    except httpx.HTTPError as e:
        exception = type(e).__name__
    t_done = clock()
    return ClientObservation(t_send=t_send, t_close=t_done, latency_s=t_done - t_send, http_status=status,
                             body=content, exception=exception, proxy_alive=bool(proxy_alive()))


def with_close(obs: ClientObservation, t_close: float, proxy_alive: bool) -> ClientObservation:
    """The observation with the trial's close time and the proxy's liveness at close."""
    return dataclasses.replace(obs, t_close=t_close, proxy_alive=obs.proxy_alive and proxy_alive)
