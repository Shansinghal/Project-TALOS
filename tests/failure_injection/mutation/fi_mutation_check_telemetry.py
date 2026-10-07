"""Telemetry + fakeredis mutation checks: copy -> mutate -> self-tests -> restore -> SHA-256 -> clean run.

    D:\\Project Talos\\venv\\Scripts\\python.exe <this file>
"""
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"D:\Project Talos")
PY = str(ROOT / "venv" / "Scripts" / "python.exe")
SELFTEST = "tests/failure_injection/test_harness_selftest.py"
TEL = ROOT / "tests" / "failure_injection" / "telemetry.py"
RM = ROOT / "tests" / "failure_injection" / "run_matrix.py"

MUTATIONS = [
    ("T1 throttled uses <= instead of <", TEL,
     "throttled = busiest_mhz < self.base_mhz",
     "throttled = busiest_mhz <= self.base_mhz",
     "test_throttled_derives_from_busiest_core"),
    ("T2 sensor exception not caught", TEL,
     "read = _safe(self.pdh.read) if self.pdh is not None else None",
     "read = self.pdh.read() if self.pdh is not None else None",
     "test_every_sensor_failure_is_null_never_an_exception"),
    ("T7 throttled derived from _Total instead of busiest core", TEL,
     "throttled = busiest_mhz < self.base_mhz",
     "throttled = (total_mhz or 0.0) < self.base_mhz",
     "test_low_total_with_boosting_core_is_not_throttled"),
    ("T8 1.0 s scope removed (short trials flagged)", TEL,
     "if busiest_mhz is not None and interval >= self.min_interval_s:",
     "if busiest_mhz is not None:",
     "test_throttled_only_for_trials_of_at_least_one_second"),
    ("T9 two collects per trial (second resets the interval)", TEL,
     "read = _safe(self.pdh.read) if self.pdh is not None else None",
     "_safe(self.pdh.read); read = _safe(self.pdh.read) if self.pdh is not None else None",
     "test_one_collect_per_trial_for_both_values"),
    ("T3 temperature re-probed / wrong reader kept", TEL,
     "            if _safe(reader) is not None:",
     "            if True:",
     "test_temperature_source_probed_once_first_working_reader_wins"),
    ("T4 fakeredis on by default", RM,
     'return "fakeredis" if env.get("TALOS_FAKEREDIS") == "1" else "redis"',
     'return "fakeredis" if env.get("TALOS_FAKEREDIS") != "0" else "redis"',
     "test_redis_backend_is_opt_in"),
    ("T5 from_url not restored", RM,
     "        aioredis.from_url = original\n        if aioredis.from_url is not original:",
     "        pass\n        if False:",
     "test_fakeredis_patch_backs_from_url_and_restores_by_identity"),
    ("T6 telemetry may overwrite outcome fields", RM,
     "            row.setdefault(key, value)",
     "            row[key] = value",
     "test_attach_telemetry_never_overwrites_outcome_fields"),
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def pytest_summary() -> tuple:
    proc = subprocess.run([PY, "-m", "pytest", SELFTEST, "-q", "--tb=no", "-p", "no:warnings"],
                          cwd=ROOT, capture_output=True, text=True,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    lines = proc.stdout.strip().splitlines()
    return (lines[-1] if lines else "(no output)"), [l for l in lines if l.startswith("FAILED")]


all_ok = True
for label, path, old, new, expected in MUTATIONS:
    original = path.read_bytes()
    before = sha256(path)
    text = original.decode("utf-8")
    if text.count(old) != 1:
        print(f"\n=== {label}: SKIPPED, target text found {text.count(old)} times (expected 1)")
        all_ok = False
        continue
    try:
        path.write_bytes(text.replace(old, new).encode("utf-8"))
        summary, failed = pytest_summary()
    finally:
        path.write_bytes(original)
    after = sha256(path)
    clean, _ = pytest_summary()
    caught = any(expected in f for f in failed)
    restored = before == after
    all_ok &= caught and restored
    print(f"\n=== {label} ({path.name})")
    print(f"  mutated run:   {summary}")
    for f in failed:
        print(f"    {f}")
    print(f"  expected failure caught: {caught}   ({expected})")
    print(f"  SHA-256 before {before[:16]}…  after {after[:16]}…  restored: {restored}")
    print(f"  clean run:     {clean}")

print(f"\nALL MUTATIONS CAUGHT AND RESTORED: {all_ok}")
sys.exit(0 if all_ok else 1)
