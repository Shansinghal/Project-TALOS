"""
Result-file headers for benchmark runs.

Records what the fault-matrix headers did (git HEAD, a hash of the uncommitted
diff and of untracked files, both excluding reports/) plus what they lacked
(ledger F-ENV-3 / plan V-9): the installed package versions (pip freeze, with
an order-independent hash), the SHA-256 of every input file, and the Ollama
server version.

Every read is inert: a failure records None or an "unavailable" note and never
raises, so provenance can never stop or change a run (project rule:
telemetry must not affect outcomes).
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]

# Results must not change the code hash (same rule as run_matrix.TREE_HASH_EXCLUDED).
TREE_HASH_EXCLUDED = ("reports/",)


def _run(cmd: List[str], cwd: Path = ROOT, timeout: float = 60) -> Optional[str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def frozen_sha256(path: Path) -> str:
    """SHA-256 of a frozen artifact over its LF-normalized bytes (every CRLF
    becomes LF before hashing; prereg §11), so the hash does not depend on the
    checkout's line endings (``core.autocrlf``)."""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def inputs_manifest(paths: Iterable[Path], root: Path = ROOT,
                    hasher: Callable[[Path], str] = file_sha256) -> Dict[str, Optional[str]]:
    """SHA-256 per input file, keyed by a root-relative POSIX path. A missing
    or unreadable file is recorded as None (and is then visible in the header).
    Frozen artifacts pass ``hasher=frozen_sha256``."""
    out: Dict[str, Optional[str]] = {}
    for p in paths:
        p = Path(p)
        try:
            key = p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            key = p.as_posix()
        try:
            out[key] = hasher(p)
        except OSError:
            out[key] = None
    return dict(sorted(out.items()))


def hashable_untracked(paths: Sequence[str]) -> List[str]:
    return sorted(p for p in paths
                  if not any(p.replace("\\", "/").startswith(x) for x in TREE_HASH_EXCLUDED))


def git_state(root: Path = ROOT) -> Dict[str, Any]:
    """git HEAD and branch, plus hashes of the uncommitted diff and of untracked
    files, both excluding reports/ (same semantics as the fault-matrix header)."""
    head = _run(["git", "rev-parse", "HEAD"], cwd=root)
    branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root)
    try:
        diff = subprocess.run(["git", "diff", "HEAD", "--", ".", ":(exclude)reports"],
                              capture_output=True, cwd=root, timeout=60).stdout
        diff_sha: Optional[str] = hashlib.sha256(diff).hexdigest()
    except Exception:
        diff_sha = None
    listing = _run(["git", "ls-files", "--others", "--exclude-standard"], cwd=root)
    untracked = hashable_untracked(listing.splitlines()) if listing else []
    h = hashlib.sha256()
    for rel in untracked:
        h.update(rel.encode())
        try:
            h.update((root / rel).read_bytes())
        except OSError:
            h.update(b"<unreadable>")
    return {"git_head": head, "git_branch": branch, "git_diff_head_sha256": diff_sha,
            "untracked_files": untracked, "untracked_files_sha256": h.hexdigest()}


def normalise_freeze(lines: Iterable[str]) -> List[str]:
    """Sorted, case-folded, blank lines dropped: the hash must not depend on the
    order pip prints packages in."""
    return sorted({ln.strip() for ln in lines if ln.strip()}, key=str.lower)


def freeze_sha256(lines: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(normalise_freeze(lines)).encode("utf-8")).hexdigest()


def pip_freeze(python: str = sys.executable) -> Dict[str, Any]:
    out = _run([python, "-m", "pip", "freeze", "--all"], timeout=120)
    if out is None:
        return {"packages": None, "sha256": None, "python": python}
    lines = normalise_freeze(out.splitlines())
    return {"packages": lines, "sha256": freeze_sha256(lines), "python": python}


def ollama_version(base_url: str = "http://localhost:11434", timeout: float = 3.0) -> Optional[str]:
    """The Ollama server's version from GET /api/version, or None if unreachable."""
    try:
        with urllib.request.urlopen(f"{base_url.rstrip('/')}/api/version", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8")).get("version")
    except Exception:
        return None


def machine_state() -> Dict[str, Any]:
    cpu = _run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
               timeout=30)
    return {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "os": platform.platform(), "python": sys.version.split()[0],
            "cpu": cpu or platform.processor() or None,
            "power_plan": _run(["powercfg", "/getactivescheme"], timeout=30)}


def build_header(kind: str, *, inputs: Iterable[Path], config: Dict[str, Any],
                 dry_run: bool, ollama_url: Optional[str] = "http://localhost:11434",
                 root: Path = ROOT) -> Dict[str, Any]:
    """The first line of every benchmark result file."""
    return {
        "type": "header",
        "kind": kind,
        "banner": "DRY RUN - NOT RESULTS" if dry_run else "RESULTS",
        "machine": machine_state(),
        "tree": git_state(root),
        "dependencies": pip_freeze(),
        "ollama_version": ollama_version(ollama_url) if ollama_url else None,
        "inputs_sha256": inputs_manifest(inputs, root),
        "config": config,
    }
