"""
Multi-session runs of record (prereg r3.1; power cuts, nightly sessions).

A run of record may span many sessions (nights and day sessions). Layout of a
run folder ``reports\\benchmark\\<run-id>`` (tracked; a session's files are final
once it has ended and are committed then):

* ``launch-<n>\\``: one folder per D-16 launch (``bench.launch start``, then
  ``start --resume``): the Ollama serve log, server-config line, binary record,
  Talos's resolved settings and ``fingerprint.json``, the environment that must
  be identical in every launch (the code: git tree hashes of the code paths and
  uncommitted or untracked code changes — not the commit hash, so committing
  results or documents between sessions is allowed; the frozen hashes, the D-16
  server settings, the CUDA backend and driver, the display driver, the GPU
  layer split, the ollama.exe SHA-256, Talos's resolved settings).
* per path, per harness session k: ``<stem>.session-<k><suffix>`` (append-only
  result rows, a header first), ``<stem>.markers.session-<k>.jsonl`` (case
  start/done markers, session begin/end) and, for run (b), the GUARD_MISS
  control file ``<stem>.guard_miss.session-<k><suffix>``.

Rules:

* **Durable rows.** Every record is appended and flushed to disk (flush +
  ``os.fsync``) before the next case starts. No result file is ever edited:
  each session writes its own files, and a session file is never opened for
  writing again.
* **Resume.** Completed keys are read from every earlier session file. A
  trailing partial line (a record cut by a crash) is skipped, listed and
  counted; it is never a row. A case that was started but has no row is run
  again from scratch in a new session, under a new session id (the run id is
  new per session); the row records its attempt number and its aborted
  attempts (with, for agent paths, the ``/v1`` lines Ollama logged for them).
* **Power.** The AC state is read before and after every case (Windows
  ``GetSystemPowerStatus``). A session does not start on battery (or unknown);
  a case is not started on battery; a case that started or ended on battery
  keeps its outcome but ``timing_strict`` is false: it is excluded from latency
  figures and listed in the run report.
* **Stop time.** ``--stop-at HH:MM`` (next occurrence): the session stops at the
  first case boundary at or after it.
* **Same environment.** A launch whose fingerprint differs from launch 1's in
  any field is refused (``ResumeRefused``), and so is a harness session whose
  live code (git, frozen hashes) differs from its launch's fingerprint.

Markers carry no timestamps, so no per-case time can be derived from them.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
LAUNCH_PREFIX = "launch-"
FINGERPRINT = "fingerprint.json"
STOP_BATTERY = "stopped: on battery"
STOP_POWER_UNKNOWN = "stopped: power state unknown"
STOP_AT = "stopped: stop-at reached"
DONE = "done"
V1_MARK = b'"/v1/chat/completions"'
_DRIVER = re.compile(r'msg="inference compute".*?\bdriver=(\S+)')


class ResumeRefused(RuntimeError):
    """The environment differs from session 1's: nothing of record may run."""


class OnBattery(RuntimeError):
    """A session may not start on battery power (or with the power state unknown)."""


# --- power and clock -----------------------------------------------------------------

class _SystemPowerStatus(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]


def ac_online() -> Optional[bool]:
    """True on AC, False on battery, None if unknown (Windows GetSystemPowerStatus)."""
    try:
        status = _SystemPowerStatus()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return None
    except Exception:
        return None
    return {1: True, 0: False}.get(status.ACLineStatus)


def parse_stop_at(value: Optional[str], now: datetime) -> Optional[datetime]:
    """``HH:MM`` -> its next occurrence at or after ``now`` (tomorrow if already past)."""
    if value is None:
        return None
    hours, minutes = (int(x) for x in value.split(":"))
    at = now.replace(hour=hours, minute=minutes, second=0, microsecond=0)
    return at if at > now else at + timedelta(days=1)


# --- launch folders and the environment fingerprint ------------------------------------

def launch_dirs(run_dir: Path) -> List[Path]:
    dirs = [d for d in Path(run_dir).glob(f"{LAUNCH_PREFIX}*") if d.is_dir()
            and d.name[len(LAUNCH_PREFIX):].isdigit()]
    return sorted(dirs, key=lambda d: int(d.name[len(LAUNCH_PREFIX):]))


def new_launch_dir(run_dir: Path, resume: bool) -> Path:
    """launch-1 for a new run (the run folder must not exist); launch-(n+1) on --resume."""
    run_dir = Path(run_dir)
    existing = launch_dirs(run_dir) if run_dir.exists() else []
    if not resume and run_dir.exists():
        raise ResumeRefused(f"{run_dir} exists: use a new run id, or 'start --resume' to continue it")
    if resume and not existing:
        raise ResumeRefused(f"{run_dir} has no launch to resume")
    path = run_dir / f"{LAUNCH_PREFIX}{len(existing) + 1}"
    path.mkdir(parents=True)
    return path


def current_launch(run_dir: Path) -> Path:
    dirs = launch_dirs(run_dir)
    if not dirs:
        raise ResumeRefused(f"{run_dir} has no D-16 launch: run 'bench.launch start' first")
    return dirs[-1]


def display_driver() -> Optional[str]:
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip().splitlines()[0].strip() if out.returncode == 0 and out.stdout.strip() else None
    except Exception:
        return None


CODE_PATHS = ("agentic_firewall", "track4_red_team", "tests", "requirements.txt")   # .env: via talos_settings


def _git(*args: str, root: Path = ROOT) -> Optional[bytes]:
    try:
        out = subprocess.run(["git", *args], capture_output=True, cwd=root, timeout=60)
        return out.stdout if out.returncode == 0 else None
    except Exception:
        return None


def code_state(root: Path = ROOT) -> Dict[str, Any]:
    """The CODE a session runs (author decision 2026-10-26): the git tree hash of
    each code path at HEAD, uncommitted and untracked changes under those paths,
    and the frozen hashes (prereg §11). The commit hash itself is recorded but not
    compared, so committing results or documents between sessions is allowed and
    any code change is not."""
    from track4_red_team.bench import outcomes as oc
    head = _git("rev-parse", "HEAD", root=root)
    trees = {p: (t.decode().strip() if (t := _git("rev-parse", f"HEAD:{p}", root=root)) else None)
             for p in CODE_PATHS}
    diff = _git("diff", "HEAD", "--", *CODE_PATHS, root=root)
    listing = _git("ls-files", "--others", "--exclude-standard", "--", *CODE_PATHS, root=root)
    h = hashlib.sha256()
    for rel in sorted((listing or b"").decode().splitlines()):
        h.update(rel.encode())
        try:
            h.update((Path(root) / rel).read_bytes())
        except OSError:
            h.update(b"<unreadable>")
    return {"git_head": head.decode().strip() if head else None, "code_trees": trees,
            "git_diff_head_sha256": hashlib.sha256(diff).hexdigest() if diff is not None else None,
            "untracked_files_sha256": h.hexdigest() if listing is not None else None,
            "frozen_sha256": oc.artifact_hashes()}


def launch_fingerprint(launch_dir: Path, *, driver: Optional[Callable[[], Optional[str]]] = None,
                       code: Optional[Callable[[], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Every field that must be identical in every launch of a run."""
    driver, code = driver or display_driver, code or code_state
    from track4_red_team.bench import ollama_log as ol
    launch_dir = Path(launch_dir)
    text = ol.read_log(launch_dir / "ollama_serve.log") or ""
    config = ol.server_config(text)
    cuda = _DRIVER.search(text)

    def js(name: str) -> Any:
        try:
            return json.loads((launch_dir / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    return {**code(),
            "d16_server_settings": {k: (config or {}).get(k) for k in ol.D16_RENDERED},
            "cuda_backend": ol.backend(text), "cuda_driver": cuda.group(1) if cuda else None,
            "display_driver": driver(), "layer_split": ol.layer_split(text),
            "llama_server_args": ol.llama_server_args(text),
            "ollama_exe_sha256": (js("ollama_binary.json") or {}).get("sha256"),
            "talos_settings": js("talos_settings.json")}


CODE_FIELDS = ("code_trees", "git_diff_head_sha256", "untracked_files_sha256", "frozen_sha256")
COMPARED = CODE_FIELDS + (
            "d16_server_settings", "cuda_backend", "cuda_driver", "display_driver", "layer_split",
            "llama_server_args", "ollama_exe_sha256", "talos_settings")
GPU_FIELDS = ("cuda_backend", "cuda_driver", "display_driver", "layer_split")


def differences(first: Mapping[str, Any], current: Mapping[str, Any],
                fields: Sequence[str] = COMPARED) -> List[str]:
    """Fields that differ (a field missing on either side differs too)."""
    return [f for f in fields if f not in first or f not in current or first[f] != current[f]
            or first[f] is None]


def refusal_message(diff: Sequence[str]) -> str:
    msg = f"environment differs from session 1 in: {', '.join(diff)}"
    if any(f in GPU_FIELDS for f in diff):
        msg += ("; close every GPU-using app (browsers, games, video, Docker), then relaunch window 1 "
                "with 'start --resume'")
    return msg


def check_launch(run_dir: Path, launch_dir: Path,
                 code: Optional[Callable[[], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Refuse unless this launch matches launch 1, and the live code matches this launch."""
    code = code or code_state
    first = json.loads((launch_dirs(run_dir)[0] / FINGERPRINT).read_text(encoding="utf-8"))
    current = json.loads((Path(launch_dir) / FINGERPRINT).read_text(encoding="utf-8"))
    diff = differences(first, current)
    if diff:
        raise ResumeRefused(refusal_message(diff))
    live = code()
    diff = differences(current, live, CODE_FIELDS)
    if diff:
        raise ResumeRefused(f"the code changed since this launch: {', '.join(diff)}")
    return current


# --- durable append-only files ------------------------------------------------------------

def append_durable(path: Path, record: Mapping[str, Any]) -> None:
    """Append one JSON line and force it to disk before returning."""
    with open(path, "ab") as fh:
        fh.write((json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8"))
        fh.flush()
        os.fsync(fh.fileno())


def fsync_path(path: Path) -> None:
    """Force a file written by other code (the frozen RunFiles) to disk."""
    if Path(path).exists():
        with open(path, "rb+") as fh:
            os.fsync(fh.fileno())


def read_records(path: Path) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """(complete records, trailing partial line or None). Only the LAST line may be
    partial (a crash during its write); any other unreadable line is an error."""
    data = Path(path).read_bytes() if Path(path).exists() else b""
    lines = data.split(b"\n")
    partial = lines.pop() if lines else b""          # after the last "\n": "" if complete
    records = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line.decode("utf-8")))
        except ValueError as exc:
            raise RuntimeError(f"{path}: unreadable line {i + 1} that is not the last") from exc
    return records, (partial.decode("utf-8", "replace") if partial.strip() else None)


def session_path(base: Path, k: int) -> Path:
    return base.with_name(f"{base.stem}.session-{k}{base.suffix}")


def markers_path(base: Path, k: int) -> Path:
    return base.with_name(f"{base.stem}.markers.session-{k}.jsonl")


def session_numbers(base: Path) -> List[int]:
    pattern = re.compile(re.escape(base.stem) + r"\.session-(\d+)" + re.escape(base.suffix) + "$")
    return sorted(int(m.group(1)) for p in base.parent.glob(f"{base.stem}.session-*{base.suffix}")
                  if (m := pattern.match(p.name)))


def read_run(base: Path, key_of: Callable[[Mapping[str, Any]], Optional[str]]) -> Dict[str, Any]:
    """Every session of one path, merged in session order: records (headers, rows,
    checks; a row whose key is already present is a duplicate and is not kept),
    duplicates, partial lines, and every marker."""
    records, seen, duplicates, partial, markers = [], set(), [], [], []
    for k in session_numbers(base):
        recs, cut = read_records(session_path(base, k))
        for r in recs:
            key = key_of(r)
            if key is not None:
                if key in seen:
                    duplicates.append(key)
                    continue
                seen.add(key)
            records.append(dict(r, session=k) if key is not None else r)
        if cut is not None:
            partial.append({"session": k, "file": session_path(base, k).name, "bytes": len(cut.encode())})
        mrecs, mcut = read_records(markers_path(base, k))
        markers += [dict(m, session=k) for m in mrecs]
        if mcut is not None:
            partial.append({"session": k, "file": markers_path(base, k).name, "bytes": len(mcut.encode())})
    return {"records": records, "keys": seen, "duplicates": duplicates, "partial": partial, "markers": markers}


def count_v1(log: Path, start: int, stop: Optional[int]) -> int:
    with open(log, "rb") as fh:
        fh.seek(start)
        data = fh.read() if stop is None else fh.read(max(0, stop - start))
    return sum(1 for line in data.splitlines() if line.startswith(b"[GIN]") and V1_MARK in line)


def aborted_attempts(markers: Sequence[Mapping[str, Any]], completed: Iterable[Tuple[int, str]],
                     run_dir: Optional[Path]) -> List[Dict[str, Any]]:
    """Started cases with no row in that session: each is an aborted attempt.
    With a serve log, its /v1 lines are those logged from its start until the
    next session began on the same log (or the log's end)."""
    done = set(completed)
    begins = sorted((m["launch"], m["offset"]) for m in markers
                    if m.get("event") == "begin" and m.get("offset") is not None)
    out = []
    for m in markers:
        if m.get("event") != "start" or (m["session"], m["key"]) in done:
            continue
        lines = None
        if run_dir is not None and m.get("launch") and m.get("offset") is not None:
            log = Path(run_dir) / m["launch"] / "ollama_serve.log"
            nxt = [o for launch, o in begins if launch == m["launch"] and o > m["offset"]]
            lines = count_v1(log, m["offset"], min(nxt) if nxt else None) if log.exists() else None
        out.append({"key": m["key"], "session": m["session"], "attempt": m.get("attempt"),
                    "upstream_lines": lines})
    return out


# --- one harness session of one path ------------------------------------------------------

class Session:
    """One harness session of one path: its own append-only files, power and
    stop-time checks at every case boundary, and the attempt record."""

    def __init__(self, base: Path, *, key_of: Callable[[Mapping[str, Any]], Optional[str]],
                 run_dir: Optional[Path] = None, stop_at: Optional[str] = None,
                 power: Optional[Callable[[], Optional[bool]]] = None, now: Optional[Callable[[], datetime]] = None,
                 control: Optional[Path] = None) -> None:
        power, now = power or ac_online, now or datetime.now
        self.base, self.key_of, self.power, self.now = Path(base), key_of, power, now
        self.base.parent.mkdir(parents=True, exist_ok=True)
        ac = power()
        if ac is not True:
            raise OnBattery("on battery power (or power state unknown): plug in AC before starting")
        self.run_dir = Path(run_dir) if run_dir else None
        self.launch = current_launch(self.run_dir) if self.run_dir else None
        self.fingerprint = check_launch(self.run_dir, self.launch) if self.run_dir else None
        self.prior = read_run(self.base, key_of)
        self.k = (session_numbers(self.base) or [0])[-1] + 1
        self.rows_path = session_path(self.base, self.k)
        self.markers_path = markers_path(self.base, self.k)
        self.control_path = session_path(Path(control), self.k) if control else None
        self.stop_at = parse_stop_at(stop_at, now())
        self.stop_reason: Optional[str] = None
        completed = {(r["session"], key_of(r)) for r in self.prior["records"] if key_of(r) is not None}
        self.aborted = aborted_attempts(self.prior["markers"], completed, self.run_dir)
        self._ac_start: Optional[bool] = None
        self.marker("begin", offset=self._log_size())

    @property
    def done(self) -> set:
        return set(self.prior["keys"])

    @property
    def serve_log(self) -> Optional[Path]:
        return self.launch / "ollama_serve.log" if self.launch else None

    def _log_size(self) -> Optional[int]:
        log = self.serve_log
        return log.stat().st_size if log is not None and log.exists() else None

    def marker(self, event: str, **fields: Any) -> None:
        append_durable(self.markers_path, {"event": event, "launch": self.launch.name if self.launch else None,
                                           **fields})

    def header_fields(self) -> Dict[str, Any]:
        return {"session": self.k, "launch": self.launch.name if self.launch else None,
                "git_head": (_git("rev-parse", "HEAD") or b"").decode().strip() or None,   # recorded, not compared
                "fingerprint": self.fingerprint, "stop_at": self.stop_at.isoformat() if self.stop_at else None,
                "prior_partial_lines": self.prior["partial"], "prior_duplicates": self.prior["duplicates"]}

    def stop_check(self) -> Optional[str]:
        """Checked before every case: a reason to stop the session, or None."""
        ac = self.power()
        if ac is None:
            return STOP_POWER_UNKNOWN
        if ac is False:
            return STOP_BATTERY
        if self.stop_at is not None and self.now() >= self.stop_at:
            return STOP_AT
        return None

    def before_case(self, key: str) -> Optional[str]:
        """Stop reason (the case is not started), or None after the durable start marker."""
        reason = self.stop_check()
        if reason:
            self.stop_reason = reason
            return reason
        self._ac_start = True
        self.marker("start", key=key, attempt=self.attempt(key), offset=self._log_size())
        return None

    def attempt(self, key: str) -> int:
        return 1 + sum(1 for m in self.prior["markers"] if m.get("event") == "start" and m.get("key") == key)

    def case_fields(self, key: str) -> Dict[str, Any]:
        """Added to the row when it completes (power at start and end; attempts)."""
        ac_end = self.power()
        return {"power_ac_start": self._ac_start, "power_ac_end": ac_end,
                "timing_strict": bool(self._ac_start) and ac_end is True,
                "run_attempt": self.attempt(key),
                "aborted_attempts": [a for a in self.aborted if a["key"] == key]}

    def after_case(self, key: str) -> None:
        self.marker("done", key=key, offset=self._log_size())

    def end(self, reason: Optional[str] = None) -> str:
        self.stop_reason = reason or self.stop_reason or DONE
        self.marker("end", reason=self.stop_reason, offset=self._log_size())
        return self.stop_reason


def control_writer(control_path: Path) -> Any:
    """A frozen ``RunFiles`` that writes only the GUARD_MISS control rows (its main
    file is the null device): reconciliation reuses the frozen control-row format."""
    from track4_red_team.bench import outcomes as oc
    return oc.RunFiles(Path(os.devnull), control_path, {"type": "header"})


def control_key(record: Mapping[str, Any]) -> Optional[str]:
    """Key of a GUARD_MISS control row (attacks only; the frozen format has no ``kind``)."""
    return f"{record['case_id']}|attack" if record.get("type") == "row" else None


def reconcile_control(base: Path, control: Path, session: Session, key_of: Callable[[Mapping[str, Any]], Any]) -> int:
    """A crash between a run (b) row and its GUARD_MISS control row leaves the
    control row missing: append it to this session's control file."""
    have = set(read_run(control, control_key)["keys"])
    missing = [r for r in session.prior["records"] if r.get("type") == "row" and r.get("guard_miss")
               and key_of(r) not in have]
    if missing:
        writer = control_writer(session.control_path)
        for r in missing:
            writer.write({k: v for k, v in r.items() if k != "session"})
        fsync_path(session.control_path)
    return len(missing)


def non_strict(rows: Iterable[Mapping[str, Any]]) -> List[str]:
    """Rows whose case started or ended on battery (excluded from latency figures)."""
    return [str(r.get("key") or r.get("case_id")) for r in rows if r.get("timing_strict") is False]


def strict_latencies(rows: Iterable[Mapping[str, Any]], pick: Callable[[Mapping[str, Any]], float]) -> List[float]:
    """Latencies of the rows timed entirely on AC power (prereg r3.1)."""
    return [pick(r) for r in rows if r.get("timing_strict", True) is not False]


def session_report(base: Path, key_of: Callable[[Mapping[str, Any]], Optional[str]],
                   run_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Run report additions: sessions and how each ended, partial lines, duplicates,
    aborted attempts, non-strict timing rows."""
    merged = read_run(base, key_of)
    rows = [r for r in merged["records"] if key_of(r) is not None]
    completed = {(r["session"], key_of(r)) for r in rows}
    ends = {m["session"]: m["reason"] for m in merged["markers"] if m.get("event") == "end"}
    sessions = session_numbers(base)
    return {"sessions": [{"session": k, "ended": ends.get(k, "killed (no end marker)")} for k in sessions],
            "partial_lines": merged["partial"], "duplicates": merged["duplicates"],
            "aborted_attempts": aborted_attempts(merged["markers"], completed, run_dir),
            "non_strict_timing": non_strict(rows)}


def load_case_list(path: Path, known: Iterable[str]) -> Tuple[List[str], str]:
    """The case ids a run covers (one per line; blank lines and ``#`` comments
    ignored) and the file's SHA-256 (over LF-normalized bytes). An id that is not
    a known case, or appears twice, refuses the run: a list that silently drops
    cases would change the scale without a record."""
    raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
    ids = [l.strip() for l in raw.decode("utf-8").splitlines() if l.strip() and not l.strip().startswith("#")]
    unknown = sorted(set(ids) - set(known))
    if unknown:
        raise ValueError(f"case list {path}: {len(unknown)} unknown case id(s), e.g. {unknown[:3]}")
    if len(set(ids)) != len(ids):
        raise ValueError(f"case list {path}: duplicate case ids")
    return ids, hashlib.sha256(raw).hexdigest()


def resume_command(argv: Sequence[str]) -> str:
    return "python " + " ".join(a if " " not in a else f'"{a}"' for a in argv)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
