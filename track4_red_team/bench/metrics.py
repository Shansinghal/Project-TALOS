"""
Benchmark metrics: every rate is reported with its n and a Wilson score
interval (project rule: always state n; CIs wherever n is small).

Stdlib only, so the same code runs in the Talos venv and in a benchmark venv.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Optional, Sequence, Tuple

# Two-sided 95%: the 0.975 quantile of the standard normal distribution.
Z_95 = 1.959963984540054


def wilson_interval(successes: int, n: int, z: float = Z_95) -> Tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    Raises on n <= 0 rather than inventing an interval: a rate over nothing is
    not reportable.
    """
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if not 0 <= successes <= n:
        raise ValueError(f"successes must be in [0, n], got {successes} of {n}")
    p = successes / n
    z2 = z * z
    denom = 1.0 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    # At the boundaries the Wilson endpoint is exactly 0 (k = 0) or 1 (k = n);
    # set it exactly so float rounding cannot report 99.99...% for 10/10.
    lo = 0.0 if successes == 0 else max(0.0, centre - half)
    hi = 1.0 if successes == n else min(1.0, centre + half)
    return lo, hi


@dataclass(frozen=True)
class Rate:
    """k successes out of n, with its Wilson 95% interval."""

    k: int
    n: int
    p: float
    ci_low: float
    ci_high: float

    def format(self, digits: int = 1) -> str:
        pct = lambda x: f"{100 * x:.{digits}f}%"
        return f"{self.k}/{self.n} = {pct(self.p)} [{pct(self.ci_low)}, {pct(self.ci_high)}]"

    def as_dict(self) -> Dict[str, float]:
        return {"k": self.k, "n": self.n, "p": self.p,
                "ci_low": self.ci_low, "ci_high": self.ci_high}


def rate(k: int, n: int) -> Rate:
    lo, hi = wilson_interval(k, n)
    return Rate(k, n, k / n, lo, hi)


def percentile(values: Sequence[float], q: float) -> float:
    """Linear-interpolation percentile (the numpy default), q in [0, 100]."""
    if not values:
        raise ValueError("no values")
    if not 0 <= q <= 100:
        raise ValueError(f"q must be in [0, 100], got {q}")
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q / 100.0
    lower = math.floor(pos)
    upper = math.ceil(pos)
    if lower == upper:
        return float(ordered[lower])
    frac = pos - lower
    return float(ordered[lower] + (ordered[upper] - ordered[lower]) * frac)


def latency_summary(values: Sequence[float]) -> Dict[str, Optional[float]]:
    """n, p50, p95 and max of latencies (seconds, measured from send time)."""
    if not values:
        return {"n": 0, "p50": None, "p95": None, "max": None}
    return {"n": len(values), "p50": percentile(values, 50),
            "p95": percentile(values, 95), "max": float(max(values))}
