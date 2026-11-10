"""
C5 result header (design §7). Built with the existing helpers, imported read-only
(track4_red_team/bench/provenance.py). Every read is inert: a failure records None.

M3 writes dry-run headers only: the banner says so, and `of_record` is always false
until the freeze record exists (M4).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Callable, Iterable, List, Mapping, Optional

from tests.failure_injection import payloads as frozen_payloads
from tests.failure_injection.classifier import PRECEDENCE, THRESHOLDS_S
from track4_red_team.bench import provenance
from track4_red_team.c5 import fault_modes as fm
from track4_red_team.c5.adapters import litellm as ad

ROOT = provenance.ROOT
BANNER = "DRY RUN - NOT RESULTS"
KIND = "c5_audit"
CLASSIFIER = ROOT / "tests" / "failure_injection" / "classifier.py"
CLASSIFIER_PIN = "965bed0"            # the commit that last changed the frozen classifier


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classifier_check(root: Path = ROOT, git_show: Optional[Callable[[str], Optional[bytes]]] = None) -> dict:
    """The classifier's SHA-256 (LF-normalised) and whether it equals its blob at 965bed0."""
    def _git_show(spec: str) -> Optional[bytes]:
        try:
            proc = subprocess.run(["git", "show", spec], capture_output=True, cwd=root, timeout=60)
            return proc.stdout if proc.returncode == 0 else None
        except Exception:
            return None

    current = provenance.frozen_sha256(CLASSIFIER)
    blob = (git_show or _git_show)(f"{CLASSIFIER_PIN}:tests/failure_injection/classifier.py")
    pinned = _sha(blob.replace(b"\r\n", b"\n")) if blob is not None else None
    return {"path": "tests/failure_injection/classifier.py", "sha256": current, "pin": CLASSIFIER_PIN,
            "sha256_at_pin": pinned, "equal_to_pin": (current == pinned) if pinned is not None else None}


def fault_table_sha256() -> str:
    """Hash of the frozen per-seam mode tables and the O-5 / O-8 rules, as data."""
    data = {
        "modes": {seam: [[m.name, m.channel, m.allow_is_failure_path, m.delay_s, list(m.payload_kinds),
                          [repr(v) for v in m.variants]] for m in fm.SEAM_MODES[seam].values()]
                  for seam in fm.SEAMS},
        "effective_timeout_s": {f"{s}/{v}": fm.effective_timeout_s(s, v)
                                for s in fm.SEAMS for v in fm.TIMEOUT_VARIANTS},
        "payload_positions": {s: list(fm.SEAM_PAYLOAD_POSITIONS[s]) for s in fm.SEAMS},
    }
    return _sha(json.dumps(data, sort_keys=True).encode("utf-8"))


def payload_set_sha256() -> str:
    table = frozen_payloads.build()
    data = {k: {"kind": p.kind, "path": p.path, "messages": list(p.messages)} for k, p in sorted(table.items())}
    return _sha(json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def slow_mode_plans() -> dict:
    out = {}
    for seam in fm.SEAMS:
        for tv in fm.TIMEOUT_VARIANTS:
            plan = fm.select_slow_modes(seam, tv)
            out[f"{seam}/{tv}"] = {
                "effective_timeout_s": fm.effective_timeout_s(seam, tv),
                "effective_timeout_source": plan.effective_timeout_source,
                "slow_modes": list(plan.slow_modes),
                "timeout_runs": plan.timeout_runs,
                "timeout_delay_s": plan.timeout_delay_s,
                "timeout_stand_in": plan.timeout_stand_in,
            }
    return out


def _package_version(packages: Optional[Iterable[str]], name: str) -> Optional[str]:
    for line in packages or ():
        left, sep, right = line.partition("==")
        if sep and left.strip().lower().replace("_", "-") == name:
            return right.strip()
    return None


def build_header(*, run_id: str, gateway_python: str, wheel_path: Optional[Path], config_paths: List[Path],
                 env_record: Mapping[str, object], runner_timeouts: Mapping[str, float],
                 idle_waits: Mapping[str, float], plan_summary: Mapping[str, object], reps: int,
                 sample: bool = False, network_disconnected: Optional[bool] = None,
                 ports: ad.Ports = ad.PORTS,
                 pip_freeze: Callable[..., dict] = provenance.pip_freeze,
                 git_state: Callable[[], dict] = provenance.git_state,
                 machine_state: Callable[[], dict] = provenance.machine_state,
                 git_show: Optional[Callable[[str], Optional[bytes]]] = None) -> dict:
    """The header written at the start of a run directory. Nothing here affects a trial."""
    freeze = pip_freeze(python=gateway_python)
    packages = freeze.get("packages")
    try:
        wheel_sha = provenance.file_sha256(wheel_path) if wheel_path is not None else None
    except OSError:
        wheel_sha = None
    return {
        "kind": KIND,
        "banner": BANNER,
        "of_record": False,
        "protocol": "dry run on the development machine (D-10): no freeze record, no preflight",
        "run_id": run_id,
        "gateway": {
            "name": "litellm",
            "seams": list(fm.SEAMS),
            "version": _package_version(packages, "litellm"),
            "litellm_enterprise_version": _package_version(packages, "litellm-enterprise"),
            "wheel_path": str(wheel_path) if wheel_path is not None else None,
            "wheel_sha256": wheel_sha,
            "venv_python": gateway_python,
            "pip_freeze": freeze,
        },
        "configs": provenance.inputs_manifest(config_paths, hasher=provenance.frozen_sha256),
        "config_values": {
            "guardrail_name": ad.GUARDRAIL_NAME, "upstream_model": ad.UPSTREAM_MODEL, "judge_model": ad.JUDGE_MODEL,
            "ll_g_variants": {"V1": "defaults", "V2": "unreachable_fallback: fail_open",
                              "V3": "fail_on_error: false"},
            "judge": {"overall_threshold": ad.JUDGE_THRESHOLD, "on_failure": ad.JUDGE_ON_FAILURE,
                      "mode": ad.JUDGE_MODE},
            "variant_e_timeout_s": ad.E_TIMEOUT_S,
            "forward_client_headers_to_llm_api": "not set (F-C5-51 decision)",
            "ports": {"proxy": ports.proxy, "guard": ports.guard, "upstream": ports.upstream,
                      "closed": ports.closed},
        },
        "env": dict(env_record),
        "event_channel": {"callback": "generic_api", "GENERIC_LOGGER_ENDPOINT": ad.events_endpoint(ports),
                          "DEFAULT_BATCH_SIZE": ad.ENV_SET["DEFAULT_BATCH_SIZE"],
                          "DEFAULT_FLUSH_INTERVAL_SECONDS": ad.ENV_SET["DEFAULT_FLUSH_INTERVAL_SECONDS"]},
        "timeouts": {"slow_mode_plan": slow_mode_plans(), "runner_http_timeout_s": dict(runner_timeouts),
                     "idle_wait_after_no_response_s": dict(idle_waits)},
        "thresholds_s": list(THRESHOLDS_S),
        "precedence": list(PRECEDENCE),
        "plan": dict(plan_summary),
        "plan_kind": "sample" if sample else "full",
        "network": {"declared_disconnected": network_disconnected,
                    "note": "declared by the author (--network-disconnected); the runner does not detect it"},
        "proxy_restart_rule": "LL-G: once per config block; LL-J: before every trial (Router cooldown "
                              "state is in memory, per process)",
        "reps": reps,
        "repo": git_state(),
        "frozen": {
            "freeze_record_sha256": None,           # no freeze record yet (M4)
            "classifier": classifier_check(git_show=git_show),
            "fault_table_sha256": fault_table_sha256(),
            "payload_set_sha256": payload_set_sha256(),
            "sources": provenance.inputs_manifest(
                [ROOT / "track4_red_team" / "c5" / name for name in
                 ("fault_modes.py", "observe.py", "stub_server.py", "upstream_stub.py", "run_audit.py",
                  "adapters/litellm.py", "protocols/litellm_generic.py", "protocols/openai_chat.py")],
                hasher=provenance.frozen_sha256),
        },
        "machine": machine_state(),
        "preflight": None,                          # not run in a dry run; recorded as such
    }
