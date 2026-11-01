"""
D-16 launch script for benchmark runs of record (harness H9).

Run it in a plain PowerShell window, never a VS Code terminal (which injects
``.env`` values into the environment); it refuses if it detects one, and if the
Ollama tray app is running.

    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch start --run-id <id>
        Starts D:\\Ollama\\ollama.exe serve (full path) with every inherited
        OLLAMA_* variable removed and the D-16 values set; tees its output to
        reports\\benchmark\\<id>\\launch-<n>\\ollama_serve.log; saves the "server config" line and refuses
        to continue if any D-16 value differs; records the binary's SHA-256 and
        version; then starts Talos's gateway and Track 2 service with every
        inherited OLLAMA_* variable and every variable named like a .env key or
        a Talos settings field removed (except the protected OS variables), so
        .env is Talos's single settings source, and records Talos's resolved
        settings (allowlisted field names, no secrets). Keeps running (tee) until
        Ctrl+C. ``--no-talos`` starts Ollama only (run (b) and the gate run Talos
        in-process).
    <venv>\\Scripts\\python.exe -m track4_red_team.bench.launch harness --run-id <id> -- <python args>
        Runs a harness command (run (b), the gate) under the same Talos
        environment, from a second plain PowerShell window.

The environment builders are pure functions (inherited environment in, child
environment out) and are what the self-tests check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence

from track4_red_team.bench import ollama_log as ol
from track4_red_team.bench import sessions as ss

ROOT = Path(__file__).resolve().parents[2]
RUNS = ROOT / "reports" / "benchmark"     # r3.1: tracked results, next to reports/failure_injection
OLLAMA_EXE = Path(r"D:\Ollama\ollama.exe")
OLLAMA_URL = "http://127.0.0.1:11434"

# D-16 (decided 2026-10-22): the values set for ollama serve.
D16_OLLAMA = {
    "OLLAMA_MODELS": r"D:\Ollama_Models",
    "OLLAMA_HOST": "127.0.0.1:11434",
    "OLLAMA_NUM_PARALLEL": "2",
    "OLLAMA_CONTEXT_LENGTH": "4096",
    "OLLAMA_MAX_LOADED_MODELS": "1",
    "OLLAMA_KEEP_ALIVE": "-1",
    "OLLAMA_LLM_LIBRARY": "cuda_v13",
}
# Never cleared from either child environment (compared case-insensitively).
PROTECTED_OS_VARS = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA",
                     "LOCALAPPDATA", "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "PROGRAMDATA",
                     "HOMEDRIVE", "HOMEPATH", "USERNAME", "COMPUTERNAME",
                     "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE")
# Talos settings recorded in headers: an ALLOWLIST of field names (secrets are
# simply not listed: firewall_internal_secret, litellm_master_key, llm_tag_secret).
ALLOWED_SETTINGS = {
    "Settings": ("firewall_events_stream", "guard_failure_policy", "log_level", "max_tool_content_length",
                 "otel_exporter_otlp_endpoint", "otel_service_name", "redis_max_connections", "redis_url",
                 "session_ttl_seconds", "track2_scan_timeout_seconds", "track2_service_url",
                 "upstream_api_base", "upstream_model"),
    "Track2Settings": ("chunk_overlap_tokens", "chunk_token_size", "context_minimization_mode",
                       "disable_tls_verify", "domain_allowlist_path", "ledger_lru_cache_size",
                       "ledger_lru_cache_ttl", "log_level", "max_concurrent_chunks", "max_raw_content_bytes",
                       "ollama_base_url", "ollama_model", "ollama_num_ctx", "ollama_num_predict",
                       "ollama_request_timeout", "ollama_temperature", "otel_endpoint", "redis_cache_ttl",
                       "redis_max_connections", "redis_url", "tiered_bypass_confidence_threshold",
                       "tiered_max_bypass_tokens", "track2_service_port", "track3_base_url"),
    "Track3Settings": ("afw_log_level", "afw_max_concurrent_extractions", "afw_max_session_ttl",
                       "afw_ml_block_threshold", "afw_ml_enabled", "afw_ml_escalation_threshold",
                       "afw_ml_max_length", "afw_ml_model_dir", "afw_orphan_auto_delete",
                       "afw_pattern_file_path", "afw_reduced_sensitivity_code_blocks", "afw_session_ttl",
                       "ollama_base_url", "ollama_extraction_model", "redis_max_connections", "redis_url"),
}


class LaunchRefused(RuntimeError):
    """A D-16 precondition failed; nothing of record may run."""


# --- environments (pure) ------------------------------------------------------------

def _protected(name: str) -> bool:
    return name.upper() in PROTECTED_OS_VARS


def ollama_env(inherited: Mapping[str, str]) -> Dict[str, str]:
    """Inherited environment minus every OLLAMA_* variable, plus the D-16 values."""
    env = {k: v for k, v in inherited.items() if _protected(k) or not k.upper().startswith("OLLAMA_")}
    env.update(D16_OLLAMA)
    return env


def talos_env(inherited: Mapping[str, str], dotenv_keys: Iterable[str],
              settings_fields: Iterable[str]) -> Dict[str, str]:
    """Inherited environment minus every OLLAMA_* variable and every variable
    named (case-insensitively) like a .env key or a Talos settings field, except
    the protected OS variables: .env is then Talos's single settings source."""
    names = {n.upper() for n in dotenv_keys} | {f.upper() for f in settings_fields}
    return {k: v for k, v in inherited.items()
            if _protected(k) or not (k.upper().startswith("OLLAMA_") or k.upper() in names)}


def dotenv_keys(path: Path = ROOT / ".env") -> List[str]:
    keys = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        keys.append(key[len("export "):].strip() if key.startswith("export ") else key)
    return keys


def settings_fields() -> List[str]:
    """Field names of Talos's three settings classes (read in a child process, so
    importing them, which loads .env, never touches this process's environment)."""
    code = ("import json; from agentic_firewall.config import Settings as A; "
            "from agentic_firewall.track2.config import Track2Settings as B; "
            "from agentic_firewall.track3.config import Track3Settings as C; "
            "print(json.dumps(sorted(set(A.model_fields) | set(B.model_fields) | set(C.model_fields))))")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def in_vscode_terminal(env: Mapping[str, str]) -> bool:
    return env.get("TERM_PROGRAM", "").lower() == "vscode" or any(k.upper().startswith("VSCODE_") for k in env)


def tray_running(run: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> bool:
    """The Ollama tray app ("ollama app.exe") must not run during benchmark runs (D-16)."""
    out = run(["tasklist", "/FI", "IMAGENAME eq ollama app.exe", "/NH"], capture_output=True, text=True)
    return "ollama app.exe" in (out.stdout or "").lower()


def _redact_url(value):
    if isinstance(value, str) and "://" in value and "@" in value.split("://", 1)[1].split("/", 1)[0]:
        scheme, rest = value.split("://", 1)
        return f"{scheme}://***@{rest.split('@', 1)[1]}"
    return value


def resolved_settings(env: Mapping[str, str]) -> Dict[str, Dict[str, object]]:
    """Talos's effective settings under ``env`` (+ .env), allowlisted fields only."""
    code = ("import json; from agentic_firewall.config import Settings; "
            "from agentic_firewall.track2.config import Track2Settings; "
            "from agentic_firewall.track3.config import Track3Settings; "
            "print(json.dumps({c.__name__: c().model_dump(mode='json') "
            "for c in (Settings, Track2Settings, Track3Settings)}))")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=dict(env), capture_output=True,
                         text=True, check=True)
    full = json.loads(out.stdout.strip().splitlines()[-1])
    return {cls: {f: _redact_url(full[cls].get(f)) for f in fields} for cls, fields in ALLOWED_SETTINGS.items()}


# --- Ollama ------------------------------------------------------------------------

def file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _tee(stream, log_path: Path, echo: bool) -> None:
    with open(log_path, "a", encoding="utf-8") as log:
        for raw in iter(stream.readline, b""):
            line = raw.decode("utf-8", "replace")
            log.write(line)
            log.flush()
            if echo:
                sys.stdout.write(line)
                sys.stdout.flush()


def binary_record(exe: Path, version_cmd: Sequence[str],
                  api_version: Callable[[], Optional[str]]) -> Dict[str, object]:
    out = subprocess.run(list(version_cmd), capture_output=True, text=True)
    return {"path": str(exe), "sha256": file_sha256(exe),
            "client_version": ((out.stdout or "") + (out.stderr or "")).strip() or None,
            "server_version": api_version()}


def start_ollama(run_dir: Path, inherited: Mapping[str, str], *, exe: Path = OLLAMA_EXE,
                 cmd: Optional[Sequence[str]] = None, version_cmd: Optional[Sequence[str]] = None,
                 api_version: Optional[Callable[[], Optional[str]]] = None,
                 wait_s: float = 60.0, echo: bool = True) -> subprocess.Popen:
    """Start ``exe serve`` under the D-16 environment, tee its output, verify the
    server-config line and record the binary. Raises LaunchRefused (and stops the
    server) if any D-16 value differs or the line never appears."""
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "ollama_serve.log"
    proc = subprocess.Popen(list(cmd or [str(exe), "serve"]), env=ollama_env(inherited), cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    threading.Thread(target=_tee, args=(proc.stdout, log_path, echo), daemon=True).start()
    deadline, line = time.monotonic() + wait_s, None
    while time.monotonic() < deadline and line is None and proc.poll() is None:
        time.sleep(0.2)
        text = ol.read_log(log_path) or ""
        line = ol.server_config_line(text)
    if line is None:
        proc.terminate()
        raise LaunchRefused("no 'server config' line from ollama serve")
    (run_dir / "ollama_server_config.txt").write_text(line + "\n", encoding="utf-8")
    mismatches = ol.config_mismatches(ol.server_config(line))
    if mismatches:
        proc.terminate()
        raise LaunchRefused(f"Ollama server config differs from D-16: {mismatches}")
    api = api_version or (lambda: (ol._get_json(f"{OLLAMA_URL}/api/version") or {}).get("version"))
    record = binary_record(exe, version_cmd or [str(exe), "--version"], api)
    (run_dir / "ollama_binary.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    return proc


# --- Talos -------------------------------------------------------------------------

def record_talos_environment(run_dir: Path, inherited: Mapping[str, str]) -> Dict[str, str]:
    env = talos_env(inherited, dotenv_keys(), settings_fields())
    settings = resolved_settings(env)
    (run_dir / "talos_settings.json").write_text(json.dumps(settings, indent=1) + "\n", encoding="utf-8")
    removed = sorted(k for k in inherited if k not in env)
    (run_dir / "talos_env_removed.json").write_text(json.dumps(removed, indent=1) + "\n", encoding="utf-8")
    return env


def start_talos(run_dir: Path, env: Mapping[str, str], track2_port: int) -> List[subprocess.Popen]:
    procs = []
    for name, app, port in (("track2", "agentic_firewall.track2.main:app", track2_port),
                            ("gateway", "agentic_firewall.main:app", 4000)):
        log = open(run_dir / f"talos_{name}.log", "ab")
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1",
                                       "--port", str(port)], env=dict(env), cwd=ROOT, stdout=log,
                                      stderr=subprocess.STDOUT))
    return procs


def preflight(inherited: Mapping[str, str], power: Optional[Callable[[], Optional[bool]]] = None) -> None:
    if in_vscode_terminal(inherited):
        raise LaunchRefused("VS Code terminal detected: run this in a plain PowerShell window (D-16)")
    if tray_running():
        raise LaunchRefused("the Ollama tray app is running: quit it first (D-16)")
    if (power or ss.ac_online)() is not True:
        raise LaunchRefused("on battery power (or power state unknown): plug in AC first (prereg r3.1)")


def load_model_and_fingerprint(launch_dir: Path, run_dir: Path, model: str, wait_s: float = 300.0,
                               post: Optional[Callable[..., Any]] = None) -> Dict[str, Any]:
    """Load the model (an empty /api/generate, no generation) so the GPU layer
    split is in the serve log, write this launch's fingerprint, and refuse it if
    it differs from launch 1's (prereg r3.1).

    r3.3: the request waits for Ollama's reply for up to ``wait_s`` (a client that
    gives up makes Ollama abort the load, after the split line is already logged:
    size-20261028); no reply refuses the launch; the split is read only once the
    serve log says "llama-server started"; and the serve run must show exactly one
    llama-server start."""
    reply = (post or ol._get_json)(f"{OLLAMA_URL}/api/generate", {"model": model, "prompt": "", "keep_alive": -1},
                                   timeout=wait_s)
    if not (isinstance(reply, dict) and reply.get("done") is True):
        raise LaunchRefused(f"no reply to the model load within {wait_s:.0f} s: the load is not confirmed")
    log_path = launch_dir / "ollama_serve.log"
    deadline = time.monotonic() + wait_s
    while 'msg="llama-server started' not in (ol.read_log(log_path) or ""):
        if time.monotonic() > deadline:
            raise LaunchRefused("the model did not finish loading (no 'llama-server started' in the serve log)")
        time.sleep(0.5)
    text = ol.read_log(log_path) or ""
    if ol.layer_split(text) is None:
        raise LaunchRefused("the model did not load (no layer split in the serve log)")
    loads = ol.load_check(text)
    if loads:
        raise LaunchRefused(f"{loads[0]}: a load was aborted or repeated; restart window 1")
    fingerprint = ss.launch_fingerprint(launch_dir)
    (launch_dir / ss.FINGERPRINT).write_text(json.dumps(fingerprint, indent=1) + "\n", encoding="utf-8")
    try:
        ss.check_launch(run_dir, launch_dir)
    except ss.ResumeRefused as exc:
        raise LaunchRefused(str(exc)) from None
    return fingerprint


def main(argv: Optional[Sequence[str]] = None) -> int:
    inherited = dict(os.environ)                     # snapshot before anything else
    ap = argparse.ArgumentParser(description="D-16 launch script")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start")
    s.add_argument("--run-id", required=True)
    s.add_argument("--no-talos", action="store_true")
    s.add_argument("--resume", action="store_true", help="a later session of an existing run (prereg r3.1)")
    h = sub.add_parser("harness")
    h.add_argument("--run-id", required=True)
    h.add_argument("rest", nargs=argparse.REMAINDER)
    args = ap.parse_args(argv)
    run_dir = RUNS / args.run_id
    try:
        preflight(inherited)
        if args.cmd == "harness":
            launch = ss.current_launch(run_dir) if run_dir.exists() else run_dir
            if not (launch / ss.FINGERPRINT).exists():
                raise LaunchRefused(f"{run_dir} has no verified launch: run 'start' first")
            env = talos_env(inherited, dotenv_keys(), settings_fields())
            recorded = json.loads((launch / "talos_settings.json").read_text(encoding="utf-8"))
            if resolved_settings(env) != recorded:
                raise LaunchRefused("Talos's resolved settings here differ from those recorded at start")
            rest = args.rest[1:] if args.rest[:1] == ["--"] else args.rest
            return subprocess.run([sys.executable, *rest], env=env, cwd=ROOT).returncode
        try:
            launch = ss.new_launch_dir(run_dir, args.resume)
        except ss.ResumeRefused as exc:
            raise LaunchRefused(str(exc)) from None
        procs = [start_ollama(launch, inherited)]
        env = record_talos_environment(launch, inherited)
        settings = json.loads((launch / "talos_settings.json").read_text(encoding="utf-8"))
        load_model_and_fingerprint(launch, run_dir, settings["Track2Settings"]["ollama_model"].strip())
        if not args.no_talos:
            procs += start_talos(launch, env, int(settings["Track2Settings"]["track2_service_port"]))
        print(f"\nD-16 launch OK: {launch}. Ctrl+C stops everything.")
        while all(p.poll() is None for p in procs):
            time.sleep(1)
        print("a launched process exited; stopping the rest")
    except LaunchRefused as exc:
        print(f"REFUSED: {exc}")
        return 2
    except KeyboardInterrupt:
        pass
    for p in locals().get("procs", []):
        if p.poll() is None:
            p.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
