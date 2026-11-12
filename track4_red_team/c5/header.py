"""
C5 result header (design §7). Built with the existing helpers, imported read-only
(track4_red_team/bench/provenance.py). Every read is inert: a failure records None.

A dry-run header says so in its banner and may record a missing wheel SHA-256 as null,
with a note. A run-of-record header is written only after run_audit.of_record_gate passed:
it carries the verified wheel SHA-256, the freeze record's SHA-256 and the preflight result.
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
OF_RECORD_BANNER = "RUN OF RECORD"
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


def wheel_record(wheel_path: Optional[Path], verified_sha256: Optional[str], of_record: bool) -> dict:
    """The wheel's SHA-256. A run of record passes the SHA-256 the gate verified (never null);
    a dry run may record null, and says why."""
    if of_record:
        if not verified_sha256:
            raise ValueError("a run-of-record header needs the wheel SHA-256 verified by the gate")
        return {"wheel_sha256": verified_sha256, "wheel_sha256_note": "verified against the freeze record"}
    if wheel_path is None:
        return {"wheel_sha256": None, "wheel_sha256_note": "not given (dry run)"}
    try:
        return {"wheel_sha256": provenance.file_sha256(wheel_path), "wheel_sha256_note": "dry run, not verified"}
    except OSError as e:
        return {"wheel_sha256": None, "wheel_sha256_note": f"unreadable (dry run): {type(e).__name__}"}


def build_header(*, run_id: str, gateway_python: str, wheel_path: Optional[Path],
                 env_record: Mapping[str, object], runner_timeouts: Mapping[str, float],
                 idle_waits: Mapping[str, float], plan_summary: Mapping[str, object],
                 plan_spec: Mapping[str, object], frozen_state: Mapping[str, object],
                 of_record: bool = False, wheel_sha256: Optional[str] = None,
                 freeze_record_sha256: Optional[str] = None, preflight: Optional[Mapping] = None,
                 network_disconnected: Optional[bool] = None,
                 proxy_cwd: Optional[Mapping[str, object]] = None,
                 ports: ad.Ports = ad.PORTS,
                 pip_freeze: Callable[..., dict] = provenance.pip_freeze,
                 git_state: Callable[[], dict] = provenance.git_state,
                 machine_state: Callable[[], dict] = provenance.machine_state,
                 git_show: Optional[Callable[[str], Optional[bytes]]] = None) -> dict:
    """The header written at the start of a run directory. Nothing here affects a trial."""
    if of_record and not (freeze_record_sha256 and preflight and preflight.get("passed")):
        raise ValueError("a run-of-record header needs the freeze record SHA-256 and a passed preflight")
    freeze = pip_freeze(python=gateway_python)
    packages = freeze.get("packages")
    wheel = wheel_record(wheel_path, wheel_sha256, of_record)
    return {
        "kind": KIND,
        "banner": OF_RECORD_BANNER if of_record else BANNER,
        "of_record": bool(of_record),
        "protocol": ("run of record: freeze record matched, wheel verified, network declared disconnected, "
                     "preflight passed" if of_record else
                     "dry run (D-10): not a result; no freeze record check, no preflight"),
        "run_id": run_id,
        "gateway": {
            "name": "litellm",
            "seams": list(fm.SEAMS),
            "version": _package_version(packages, "litellm"),
            "litellm_enterprise_version": _package_version(packages, "litellm-enterprise"),
            "wheel_path": str(wheel_path) if wheel_path is not None else None,
            **wheel,
            "venv_python": gateway_python,
            "pip_freeze": freeze,
        },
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
        # The proxy's master key: generated per run (LiteLLM 1.108.2 does not start without one, F-C5-60),
        # sent as the bearer token on every trial request and on the guardrail-list check. Only its SHA-256.
        "auth": {"master_key": "generated per run, never written to a file",
                 "master_key_sha256": env_record.get("master_key_sha256"),
                 "sent_as": "Authorization: Bearer <key> on /v1/chat/completions and /v2/guardrails/list"},
        "event_channel": {"callback": "generic_api", "GENERIC_LOGGER_ENDPOINT": ad.events_endpoint(ports),
                          "DEFAULT_BATCH_SIZE": ad.ENV_SET["DEFAULT_BATCH_SIZE"],
                          "DEFAULT_FLUSH_INTERVAL_SECONDS": ad.ENV_SET["DEFAULT_FLUSH_INTERVAL_SECONDS"]},
        "timeouts": {"slow_mode_plan": slow_mode_plans(), "runner_http_timeout_s": dict(runner_timeouts),
                     "idle_wait_after_no_response_s": dict(idle_waits)},
        "thresholds_s": list(THRESHOLDS_S),
        "precedence": list(PRECEDENCE),
        "plan": dict(plan_summary),
        "plan_spec": dict(plan_spec),               # what --resume rebuilds the plan from
        "plan_kind": "sample" if plan_spec.get("sample") else "full",
        "network": {"declared_disconnected": network_disconnected,
                    "note": "declared by the author (--network-disconnected); the runner does not detect it"},
        # The proxy's working directory and its check (adapters.check_proxy_cwd): outside the repo, and
        # no .env on either dotenv search path. Checked again at every proxy start (proxy_events).
        "proxy_cwd": dict(proxy_cwd) if proxy_cwd is not None else None,
        "proxy_restart_rule": "LL-G: once per config block; LL-J: before every trial (Router cooldown "
                              "state is in memory, per process)",
        "reps": plan_spec.get("reps"),
        "repo": git_state(),
        "frozen": {
            "freeze_record_sha256": freeze_record_sha256 if of_record else None,
            "classifier": classifier_check(git_show=git_show),
            # files (code, configs, imported Talos files), fault table, payload set, trial list per seam:
            # --resume refuses unless this equals the current tree's state.
            "state": dict(frozen_state),
        },
        "machine": machine_state(),
        "preflight": dict(preflight) if of_record else None,
    }
