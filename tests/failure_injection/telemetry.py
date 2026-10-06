"""
Induced guardrail failure study — per-trial clock/thermal telemetry (INERT).

Telemetry is recorded alongside each trial and never feeds the classifier,
the frozen labels or the precedence. Every sensor read is wrapped so that any
failure yields ``None`` instead of an exception. Samples are taken OUTSIDE the
timed window (before the trial starts, after it ends) and no sampling thread
runs during a trial, so reading telemetry cannot add load during the
measurement.

Frequency source: the Windows PDH counter ``% Processor Performance`` via ctypes
(no extra package). It is a rate counter: the value read at trial end is the
AVERAGE effective performance over the interval since the collect at trial
start, i.e. a true per-trial mean. Two instances are read in ONE collect (a
second collect would reset the interval):
  * ``_Total``: averaged over all 16 logical CPUs. Idle cores pull it below base
    even while the working core boosts, so it is recorded but NOT used for
    ``throttled``.
  * busiest core: the maximum over the individual logical CPUs (instances whose
    name contains ``_Total`` are excluded). ``throttled`` is derived from this.
Effective MHz = nominal base clock x percentage / 100 (can exceed base under turbo).

``throttled`` = busiest-core effective clock < base (2600 MHz), and only for
CPU-bound trials: process CPU time (``time.process_time``) >= 50% of wall time
AND duration >= 1.0 s. Otherwise ``None``: a fast trial averages over a
near-idle interval, and a waiting trial (e.g. sleeping on a slow Track 2) idles
the CPU, which clocks down; neither is throttling. The duration is the telemetry
interval (trial start sample to trial end sample). The raw wall and CPU times
are recorded on every row regardless.

``psutil.cpu_freq()`` is an optional fallback for the total only (psutil is not
installed as of 2026-10-05). A per-trial MINIMUM is not recorded: it would need
a sampling thread during the trial, which is not inert.

Temperature: ``psutil.sensors_temperatures`` (absent on Windows), else the
LibreHardwareMonitor WMI namespace if that app is running (probed once at
start-up; per-trial reads only if present). Otherwise ``None``.
"""

from __future__ import annotations

import ctypes
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

NOMINAL_BASE_MHZ = 2600.0  # Intel Core i5-13500H base clock (Intel spec: 2.6 GHz)
THROTTLE_MIN_INTERVAL_S = 1.0
THROTTLE_MIN_CPU_RATIO = 0.5
THROTTLED_DEFINITION = (
    "busiest-core effective clock < base (2600 MHz), CPU-bound trials only "
    "(process CPU time >= 50% of wall time) lasting >=1.0s")
PDH_COUNTER_TOTAL = r"\Processor Information(_Total)\% Processor Performance"
PDH_COUNTER_CORES = r"\Processor Information(*)\% Processor Performance"
_PDH_FMT_DOUBLE = 0x00000200
_PDH_FMT_NOCAP100 = 0x00008000
_PDH_MORE_DATA = 0x800007D2

_LHM_QUERY = (
    "Get-CimInstance -Namespace root/LibreHardwareMonitor -ClassName Sensor "
    "-ErrorAction Stop | Where-Object { $_.SensorType -eq 'Temperature' -and "
    "$_.Name -like '*Package*' } | Select-Object -First 1 -ExpandProperty Value"
)


class _PdhValue(ctypes.Structure):
    # PDH_FMT_COUNTERVALUE: DWORD CStatus; union { ...; double doubleValue; ... }
    _fields_ = [("CStatus", ctypes.c_ulong), ("doubleValue", ctypes.c_double)]


class _PdhItem(ctypes.Structure):
    # PDH_FMT_COUNTERVALUE_ITEM_W: LPWSTR szName; PDH_FMT_COUNTERVALUE FmtValue
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", _PdhValue)]


def _safe(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception:
        return None


def _valid(status: int) -> bool:
    return status in (0, 1)  # PDH_CSTATUS_VALID_DATA / PDH_CSTATUS_NEW_DATA


class PdhPerformance:
    """% processor performance averaged between two collections (Windows only):
    the _Total instance and the busiest individual logical CPU."""

    def __init__(self) -> None:
        self._pdh = ctypes.WinDLL("pdh")
        self._query = ctypes.c_void_p()
        self._total = ctypes.c_void_p()
        self._cores = ctypes.c_void_p()
        if self._pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query)) != 0:
            raise OSError("PdhOpenQueryW failed")
        for path, handle in ((PDH_COUNTER_TOTAL, self._total), (PDH_COUNTER_CORES, self._cores)):
            if self._pdh.PdhAddEnglishCounterW(self._query, path, 0, ctypes.byref(handle)) != 0:
                raise OSError(f"PdhAddEnglishCounterW failed for {path}")
        self._pdh.PdhCollectQueryData(self._query)

    def mark(self) -> None:
        """Start a new averaging interval."""
        self._pdh.PdhCollectQueryData(self._query)

    def _total_percent(self) -> Optional[float]:
        value = _PdhValue()
        status = self._pdh.PdhGetFormattedCounterValue(
            self._total, _PDH_FMT_DOUBLE | _PDH_FMT_NOCAP100, None, ctypes.byref(value))
        return float(value.doubleValue) if status == 0 and _valid(value.CStatus) else None

    def _busiest_percent(self) -> Optional[float]:
        fmt = _PDH_FMT_DOUBLE | _PDH_FMT_NOCAP100
        size, count = ctypes.c_ulong(0), ctypes.c_ulong(0)
        status = self._pdh.PdhGetFormattedCounterArrayW(
            self._cores, fmt, ctypes.byref(size), ctypes.byref(count), None)
        if (status & 0xFFFFFFFF) != _PDH_MORE_DATA or size.value == 0:
            return None
        buffer = ctypes.create_string_buffer(size.value)
        status = self._pdh.PdhGetFormattedCounterArrayW(
            self._cores, fmt, ctypes.byref(size), ctypes.byref(count), buffer)
        if status != 0:
            return None
        items = ctypes.cast(buffer, ctypes.POINTER(_PdhItem))
        values = [items[i].FmtValue.doubleValue for i in range(count.value)
                  if "_Total" not in (items[i].szName or "") and _valid(items[i].FmtValue.CStatus)]
        return float(max(values)) if values else None

    def read(self) -> Tuple[Optional[float], Optional[float]]:
        """(total %, busiest-core %) averaged since the last ``mark()``.
        Both come from ONE collection; a second collect would reset the interval."""
        if self._pdh.PdhCollectQueryData(self._query) != 0:
            return None, None
        return _safe(self._total_percent), _safe(self._busiest_percent)


def _psutil_freq() -> Optional[Dict[str, float]]:
    import psutil  # optional; ImportError -> None via _safe
    f = psutil.cpu_freq()
    return {"current": float(f.current), "min": float(f.min), "max": float(f.max)}


def _psutil_temp() -> Optional[float]:
    import psutil
    temps = psutil.sensors_temperatures()  # AttributeError on Windows
    for entries in temps.values():
        for entry in entries:
            if "package" in (entry.label or "").lower():
                return float(entry.current)
    return None


def _lhm_temp() -> Optional[float]:
    out = subprocess.run(["powershell", "-NoProfile", "-Command", _LHM_QUERY],
                         capture_output=True, text=True, timeout=10).stdout.strip()
    return float(out) if out else None


@dataclass
class Sample:
    t: float
    cpu: Optional[float]  # process CPU time (seconds)
    psutil_freq: Optional[Dict[str, float]]
    temp_c: Optional[float]


def _mhz(base: float, pct: Optional[float]) -> Optional[float]:
    return None if pct is None else round(base * pct / 100.0, 1)


class Telemetry:
    """Per-trial telemetry. All readers (and the clock) are injectable for tests."""

    def __init__(self,
                 base_mhz: float = NOMINAL_BASE_MHZ,
                 pdh_factory: Optional[Callable[[], Any]] = PdhPerformance,
                 psutil_freq: Callable[[], Any] = _psutil_freq,
                 temp_readers: Optional[List[tuple]] = None,
                 clock: Callable[[], float] = time.perf_counter,
                 min_interval_s: float = THROTTLE_MIN_INTERVAL_S,
                 cpu_clock: Callable[[], float] = time.process_time,
                 min_cpu_ratio: float = THROTTLE_MIN_CPU_RATIO) -> None:
        self.base_mhz = base_mhz
        self.min_interval_s = min_interval_s
        self.min_cpu_ratio = min_cpu_ratio
        self._clock = clock
        self._cpu_clock = cpu_clock
        self.pdh = _safe(pdh_factory) if pdh_factory else None
        self._psutil_freq = psutil_freq
        readers = temp_readers if temp_readers is not None else [
            ("psutil", _psutil_temp), ("librehardwaremonitor", _lhm_temp)]
        # Probe temperature sources once; never re-probe per trial.
        self.temp_source, self._temp_reader = None, None
        for name, reader in readers:
            if _safe(reader) is not None:
                self.temp_source, self._temp_reader = name, reader
                break
        self.freq_source = ("pdh:% Processor Performance (_Total + busiest core)"
                            if self.pdh is not None
                            else "psutil.cpu_freq (total only)" if _safe(psutil_freq) else None)
        self.total_mhz: List[float] = []
        self.busiest_mhz: List[float] = []
        self.throttled_trials = 0
        self.throttle_eligible_trials = 0

    def _sample(self) -> Sample:
        temp = _safe(self._temp_reader) if self._temp_reader else None
        return Sample(self._clock(), _safe(self._cpu_clock), _safe(self._psutil_freq), temp)

    def start(self) -> Sample:
        """Call immediately BEFORE a trial (outside its timed window)."""
        if self.pdh is not None:
            _safe(self.pdh.mark)
        return self._sample()

    def finish(self, start: Sample) -> Dict[str, Any]:
        """Call immediately AFTER a trial. Returns optional row fields."""
        read = _safe(self.pdh.read) if self.pdh is not None else None
        total_pct, busiest_pct = read if read else (None, None)
        end = self._sample()
        interval = end.t - start.t

        total_mhz = _mhz(self.base_mhz, total_pct)
        if total_mhz is None and start.psutil_freq and end.psutil_freq:
            total_mhz = round((start.psutil_freq["current"] + end.psutil_freq["current"]) / 2.0, 1)
        busiest_mhz = _mhz(self.base_mhz, busiest_pct)

        cpu_s = (end.cpu - start.cpu) if (start.cpu is not None and end.cpu is not None) else None
        cpu_ratio = (cpu_s / interval) if (cpu_s is not None and interval > 0) else None
        cpu_bound = cpu_ratio is not None and cpu_ratio >= self.min_cpu_ratio

        throttled = None
        if busiest_mhz is not None and interval >= self.min_interval_s and cpu_bound:
            throttled = busiest_mhz < self.base_mhz
            self.throttle_eligible_trials += 1
            self.throttled_trials += int(throttled)
        if total_mhz is not None:
            self.total_mhz.append(total_mhz)
        if busiest_mhz is not None:
            self.busiest_mhz.append(busiest_mhz)

        return {
            "telemetry": {
                "interval_s": round(interval, 4),
                "process_cpu_s": None if cpu_s is None else round(cpu_s, 4),
                "cpu_wall_ratio": None if cpu_ratio is None else round(cpu_ratio, 3),
                "freq_source": self.freq_source,
                "cpu_pct_total": None if total_pct is None else round(total_pct, 2),
                "freq_total_mhz": total_mhz,
                "cpu_pct_busiest": None if busiest_pct is None else round(busiest_pct, 2),
                "freq_busiest_mhz": busiest_mhz,
                "freq_min_mhz": None,  # not inert to measure (needs in-trial sampling)
                "psutil_freq_start_mhz": (start.psutil_freq or {}).get("current"),
                "psutil_freq_end_mhz": (end.psutil_freq or {}).get("current"),
                "temp_source": self.temp_source,
                "temp_start_c": start.temp_c,
                "temp_end_c": end.temp_c,
                "throttled": throttled,
            }
        }

    def header(self) -> Dict[str, Any]:
        return {
            "nominal_base_mhz": self.base_mhz,
            "freq_source": self.freq_source,
            "temp_source": self.temp_source,
            "psutil_freq": _safe(self._psutil_freq),
            "throttled_definition": THROTTLED_DEFINITION,
            "note": "telemetry is inert: never used for timing, outcomes or labels",
        }

    def summary(self) -> Dict[str, Any]:
        def rng(values: List[float]) -> Dict[str, Optional[float]]:
            return {"min": min(values) if values else None, "max": max(values) if values else None}
        return {
            "type": "telemetry_summary",
            "nominal_base_mhz": self.base_mhz,
            "freq_source": self.freq_source,
            "throttled_definition": THROTTLED_DEFINITION,
            "busiest_core_mhz_range": rng(self.busiest_mhz),
            "total_mhz_range": rng(self.total_mhz),
            "trials_throttle_eligible": self.throttle_eligible_trials,
            "trials_throttled": self.throttled_trials,  # null (short) trials excluded
            "temp_source": self.temp_source,
        }
