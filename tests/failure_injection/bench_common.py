"""
Induced guardrail failure study — shared helpers for the pre-lock measurement
scripts (regex_bench, size_gate_bench, cancel_probe, attack_screen).

Measurement only: nothing here changes gateway code or an existing result
file. Every script writes a NEW JSONL file (header line, data lines, summary
line) and refuses to overwrite one that exists. Heavy imports (git, settings,
the gateway) are done lazily so that timing subprocesses stay light.
"""

from __future__ import annotations

import json
import math
import os
import platform
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]

# Pre-registered decision rule for a fitted exponent k (log-log least squares on
# CPU-time medians, 50k-300k). Fixed 2026-10-07, before any run.
SUPERLINEAR_K = 1.8
LINEAR_K = 1.2


def fit_exponent(sizes: Sequence[float], times: Sequence[Optional[float]]) -> Optional[float]:
    """Slope of log(t) against log(n); points with a missing or non-positive time are skipped."""
    pts = [(n, t) for n, t in zip(sizes, times) if t is not None and t > 0]
    if len(pts) < 2:
        return None
    xs = [math.log(n) for n, _ in pts]
    ys = [math.log(t) for _, t in pts]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def verdict_for_k(k: Optional[float]) -> str:
    if k is None:
        return "insufficient data"
    if k >= SUPERLINEAR_K:
        return "super-linear"
    if k <= LINEAR_K:
        return "linear"
    return "indeterminate"


def stats(values: Sequence[Optional[float]]) -> Optional[Dict[str, float]]:
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    med = statistics.median(vals)
    return {"n": len(vals), "median": med, "min": min(vals), "max": max(vals),
            "spread_pct": (max(vals) - min(vals)) / med * 100 if med > 0 else 0.0}


def versions() -> Dict[str, Optional[str]]:
    from importlib import metadata
    out: Dict[str, Optional[str]] = {"python": sys.version.split()[0],
                                     "platform": platform.platform()}
    for dist in ("fakeredis", "redis", "fastapi", "starlette", "httpx", "pydantic",
                 "onnxruntime", "tokenizers", "tiktoken", "uvicorn", "litellm", "nh3",
                 "google-re2", "numpy", "ollama"):
        try:
            out[dist] = metadata.version(dist)
        except metadata.PackageNotFoundError:
            out[dist] = None
    return out


def require_preflight_or_quick(preflight_flag: bool, quick: bool) -> None:
    if not preflight_flag and not quick:
        raise SystemExit("A measurement of record needs --preflight; "
                         "use --quick for a calibration run labelled NOT RESULTS.")


def strict_preflight(enabled: bool, allow_ollama: bool = False) -> Optional[Dict[str, Any]]:
    """Run and enforce the matrix preflight (aborts before any measurement)."""
    if not enabled:
        return None
    from tests.failure_injection import preflight
    from tests.failure_injection.run_matrix import tree_state
    result = preflight.enforce(preflight.collect(
        dict(os.environ), allow_ollama=allow_ollama, tree_state=tree_state))
    print("PREFLIGHT PASSED: " + ", ".join(c["check"] for c in result["checks"]), flush=True)
    return result


def header(kind: str, quick: bool, preflight_result: Optional[Dict[str, Any]],
           **extra: Any) -> Dict[str, Any]:
    from tests.failure_injection.run_matrix import tree_state
    return {"type": "header", "kind": kind,
            "status": "QUICK CALIBRATION - NOT RESULTS" if quick else "measurement",
            "preflight": preflight_result, "tree": tree_state(), "versions": versions(),
            **extra}


class ResultWriter:
    """Line-buffered JSONL writer for a NEW file; never opens an existing one."""

    def __init__(self, path: Path) -> None:
        if path.exists():
            raise SystemExit(f"refusing to overwrite existing result file: {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._fh = path.open("x", encoding="utf-8")

    def write(self, obj: Dict[str, Any]) -> None:
        self._fh.write(json.dumps(obj, default=str, sort_keys=True) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "ResultWriter":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
