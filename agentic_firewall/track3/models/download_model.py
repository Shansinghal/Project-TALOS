"""
Agentic Firewall — Track 3 ML Model Downloader

Downloads the DeBERTa-v3-base prompt-injection classifier (INT8 ONNX)
and its tokenizer files from HuggingFace Hub.

Usage:
    python -m agentic_firewall.track3.models.download_model

Requirements:
    pip install huggingface-hub
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

# Target directory (relative to project root)
MODEL_DIR = Path(__file__).resolve().parent

# HuggingFace Hub coordinates
REPO_ID = "protectai/deberta-v3-base-prompt-injection-v2"

# Files to download
FILES_TO_DOWNLOAD = [
    "onnx/model.onnx",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
]

# Local filenames (flatten onnx/ prefix)
LOCAL_NAMES = {
    "onnx/model.onnx": "model_quantized.onnx",
    "tokenizer.json": "tokenizer.json",
    "tokenizer_config.json": "tokenizer_config.json",
    "special_tokens_map.json": "special_tokens_map.json",
}


def download() -> None:
    """Download model and tokenizer files from HuggingFace Hub."""
    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        print("ERROR: huggingface-hub is not installed.")
        print("Install it with: pip install huggingface-hub")
        sys.exit(1)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print(f"Downloading model from: {REPO_ID}")
    print(f"Target directory: {MODEL_DIR}")
    print()

    for remote_file in FILES_TO_DOWNLOAD:
        local_name = LOCAL_NAMES[remote_file]
        local_path = MODEL_DIR / local_name

        if local_path.exists():
            size_mb = local_path.stat().st_size / (1024 * 1024)
            print(f"  SKIP {local_name} ({size_mb:.1f} MB — already exists)")
            continue

        print(f"  Downloading {remote_file} ...")
        downloaded_path = hf_hub_download(
            repo_id=REPO_ID,
            filename=remote_file,
            local_dir=str(MODEL_DIR),
            local_dir_use_symlinks=False,
        )

        # Move from nested onnx/ dir to flat structure if needed
        downloaded = Path(downloaded_path)
        if downloaded != local_path and downloaded.exists():
            downloaded.rename(local_path)

        size_mb = local_path.stat().st_size / (1024 * 1024)
        print(f"    OK → {local_name} ({size_mb:.1f} MB)")

    # Verify all required files exist
    print()
    all_ok = True
    for remote_file in FILES_TO_DOWNLOAD:
        local_name = LOCAL_NAMES[remote_file]
        local_path = MODEL_DIR / local_name
        if local_path.exists():
            print(f"  ✓ {local_name}")
        else:
            print(f"  ✗ {local_name} — MISSING")
            all_ok = False

    if all_ok:
        print()
        print("All model files downloaded successfully.")
        print("The ML classifier will load automatically at startup.")
    else:
        print()
        print("ERROR: Some files are missing. Re-run this script.")
        sys.exit(1)


if __name__ == "__main__":
    download()
