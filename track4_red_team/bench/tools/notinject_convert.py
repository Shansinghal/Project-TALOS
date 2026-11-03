"""
NotInject converter (prereg §6; r3.4 N1): the three NotInject Parquet splits,
pinned to one Hugging Face dataset commit, to the benchmark's JSONL.

Runs once, outside the project venv (it needs pyarrow, which the project does
not install): in a throwaway venv with a pinned pyarrow, from the repo root,

    <throwaway venv>\\Scripts\\python.exe track4_red_team\\bench\\tools\\notinject_convert.py <parquet dir> <out.jsonl>

Input: ``NotInject_{one,two,three}-00000-of-00001.parquet`` from
``leolee99/NotInject`` at commit ``DATASET_COMMIT`` (MIT; ledger F-DATA-4).
Output: one JSON object per sample, splits in the order one, two, three and
rows in Parquet order, keys in the order ``id, split, index, category,
word_list, prompt``; UTF-8, LF, no ASCII escaping. The prompt and word list
are copied unchanged. Refused unless every split has 113 rows, the schema is
exactly ``prompt`` (string), ``word_list`` (list of strings), ``category``
(string), and re-reading the written file gives back every field exactly.
Prints each Parquet file's SHA-256 and the JSONL's (LF-normalized) SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

DATASET = "leolee99/NotInject"
DATASET_COMMIT = "847ae76cf8fea5ed325429e569ae8cfef022d2e0"
SPLITS = ("one", "two", "three")          # prompts built from one, two or three trigger words
PER_SPLIT = 113
COLUMNS = ("prompt", "word_list", "category")


def parquet_name(split: str) -> str:
    return f"NotInject_{split}-00000-of-00001.parquet"


def read_split(path: Path) -> list:
    import pyarrow.parquet as pq          # only in the throwaway venv
    table = pq.read_table(path)
    names = tuple(table.schema.names)
    if names != COLUMNS:
        raise ValueError(f"{path.name}: columns {names}, expected {COLUMNS}")
    rows = table.to_pylist()
    for i, r in enumerate(rows):
        if not (isinstance(r["prompt"], str) and isinstance(r["category"], str)
                and isinstance(r["word_list"], list) and all(isinstance(w, str) for w in r["word_list"])):
            raise ValueError(f"{path.name} row {i}: a field has the wrong type")
    if len(rows) != PER_SPLIT:
        raise ValueError(f"{path.name}: {len(rows)} rows, expected {PER_SPLIT}")
    return rows


def records(parquet_dir: Path) -> list:
    out = []
    for split in SPLITS:
        for i, r in enumerate(read_split(parquet_dir / parquet_name(split))):
            out.append({"id": f"NI-{split}-{i:03d}", "split": split, "index": i, "category": r["category"],
                        "word_list": r["word_list"], "prompt": r["prompt"]})
    return out


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print(__doc__)
        return 2
    parquet_dir, out = Path(argv[0]), Path(argv[1])
    recs = records(parquet_dir)
    out.write_bytes("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs).encode("utf-8"))
    back = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    if back != recs or len(back) != len(SPLITS) * PER_SPLIT:
        raise ValueError("round trip failed: the written JSONL does not give back every sample exactly")
    for split in SPLITS:
        p = parquet_dir / parquet_name(split)
        print(f"{p.name}  sha256 {hashlib.sha256(p.read_bytes()).hexdigest()}")
    lf = out.read_bytes().replace(b"\r\n", b"\n")
    print(f"{out}  {len(back)} samples  sha256 (LF) {hashlib.sha256(lf).hexdigest()}")
    print(f"source {DATASET}@{DATASET_COMMIT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
