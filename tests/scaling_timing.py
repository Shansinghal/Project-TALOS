"""
Scaling-exponent measurement for the ReDoS fix tests (B8, B8 twins, B14).

Protocol invariant 4: exponents are fitted on CPU time. On the machine of
record ``time.thread_time()`` advances in 15.625 ms ticks (ledger F-T-11), so a
single millisecond-scale call cannot be timed directly: each timed block
repeats the call until it has used about ``BLOCK_S`` of this thread's CPU time
(at least 64 ticks, so at most ~1.6 % quantization) and reports CPU time per
call. A call slower than the block (a quadratic pattern) is timed alone.

Sizes are measured round-robin, one block per size per round, and the minimum
per size over ``ROUNDS`` rounds is kept. A slow stretch of the machine then
lands on one round of every size instead of on every repetition of one size —
the failure recorded in F-T-11, where only the 100k point doubled. The
threshold each test asserts is unchanged.
"""

from __future__ import annotations

import math
import statistics
import time
from typing import Callable, List, Sequence

BLOCK_S = 1.0       # CPU seconds per timed block
ROUNDS = 3          # round-robin passes over the sizes; the minimum per size is kept


def cpu_per_call(call: Callable[[], object], block_s: float = BLOCK_S) -> float:
    """CPU time of one ``call`` (this thread), averaged over a block of about ``block_s``."""
    reps, start = 0, time.thread_time()
    while True:
        call()
        reps += 1
        used = time.thread_time() - start
        if used >= block_s:
            return used / reps


def interleaved_min_cpu(sizes: Sequence[int], call_for_size: Callable[[int], Callable[[], object]],
                        rounds: int = ROUNDS, block_s: float = BLOCK_S) -> List[float]:
    """Per size, the minimum CPU time per call over ``rounds`` round-robin passes.
    ``call_for_size(n)`` returns the call to time (its input built beforehand)."""
    calls = [call_for_size(n) for n in sizes]
    best = [math.inf] * len(sizes)
    for _ in range(rounds):
        for i, call in enumerate(calls):
            best[i] = min(best[i], cpu_per_call(call, block_s))
    return best


def fit_k(sizes: Sequence[int], times: Sequence[float]) -> float:
    """Least-squares slope of log(time) on log(size): 1 = linear, 2 = quadratic."""
    xs = [math.log(n) for n in sizes]
    ys = [math.log(t) for t in times]
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
