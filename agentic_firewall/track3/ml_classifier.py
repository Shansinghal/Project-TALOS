"""
Agentic Firewall — Track 3 ML Classifier (ONNX Runtime)

Lightweight DeBERTa-v3-base prompt-injection classifier running
via ONNX Runtime (INT8 quantized). Loaded once at startup, called
from scan_message() after regex patterns.

Fail-open design: if the model is not loaded or inference fails,
returns SAFE with available=False — regex + Track 2 still protect.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Optional

import numpy as np

from agentic_firewall.track3.schemas import MLClassifierResult

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level singletons (loaded once at startup)
# ---------------------------------------------------------------------------
_session: Optional[object] = None  # onnxruntime.InferenceSession
_tokenizer: Optional[object] = None  # tokenizers.Tokenizer (padded/truncated to 512 for ONNX)
_counting_tokenizer: Optional[object] = None  # tokenizers.Tokenizer (unpadded/untruncated for size gating)
_max_length: int = 512
_model_loaded: bool = False


def load_model(model_dir: Path, max_length: int = 512) -> None:
    """
    Load ONNX model and fast tokenizer from disk.

    Called once during application lifespan startup. Subsequent calls
    are no-ops if the model is already loaded.

    Args:
        model_dir: Directory containing model_quantized.onnx and tokenizer.json.
        max_length: Maximum token sequence length for the model.

    Raises:
        FileNotFoundError: If model or tokenizer files are missing.
        RuntimeError: If ONNX Runtime fails to create a session.
    """
    global _session, _tokenizer, _counting_tokenizer, _max_length, _model_loaded

    if _model_loaded:
        logger.info("ml_classifier_already_loaded")
        return

    model_dir = Path(model_dir)
    model_path = model_dir / "model_quantized.onnx"
    tokenizer_path = model_dir / "tokenizer.json"

    if not model_path.exists():
        raise FileNotFoundError(
            f"ONNX model not found at {model_path}. "
            f"Run: python -m agentic_firewall.track3.models.download_model"
        )
    if not tokenizer_path.exists():
        raise FileNotFoundError(
            f"Tokenizer not found at {tokenizer_path}. "
            f"Run: python -m agentic_firewall.track3.models.download_model"
        )

    # Import here to avoid hard dependency at module level
    import onnxruntime as ort
    from tokenizers import Tokenizer

    # Configure ONNX Runtime for CPU inference with minimal threads
    sess_options = ort.SessionOptions()
    sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess_options.intra_op_num_threads = 2
    sess_options.inter_op_num_threads = 1
    sess_options.log_severity_level = 3  # Suppress ONNX warnings

    _session = ort.InferenceSession(
        str(model_path),
        sess_options,
        providers=["CPUExecutionProvider"],
    )
    _tokenizer = Tokenizer.from_file(str(tokenizer_path))
    _tokenizer.enable_truncation(max_length=max_length)
    _tokenizer.enable_padding(length=max_length)

    _counting_tokenizer = Tokenizer.from_file(str(tokenizer_path))
    _counting_tokenizer.no_truncation()
    _counting_tokenizer.no_padding()

    _max_length = max_length
    _model_loaded = True

    # Log model metadata
    model_size_mb = model_path.stat().st_size / (1024 * 1024)
    input_names = [inp.name for inp in _session.get_inputs()]
    logger.info(
        "ml_classifier_loaded",
        extra={
            "model_path": str(model_path),
            "model_size_mb": round(model_size_mb, 1),
            "max_length": max_length,
            "input_names": input_names,
            "providers": _session.get_providers(),
        },
    )


def is_loaded() -> bool:
    """Check if the ML classifier model is loaded and ready."""
    return _model_loaded


def count_tokens(text: str) -> int:
    """
    Count tokens using the classifier's own tokenizer without truncation or padding.

    This MUST be used for the tiered gate size check so the token count
    matches the true length relative to the classifier's 512-token window.
    Returns 0 if the tokenizer is not loaded (caller should treat
    unknown length as too-long → full pipeline).
    """
    if _counting_tokenizer is None:
        return 0
    encoding = _counting_tokenizer.encode(text)
    return len(encoding.ids)


def classify(text: str) -> MLClassifierResult:
    """
    Run prompt-injection classification on input text.

    Thread-safe: onnxruntime sessions support concurrent inference.
    Fail-open: returns SAFE with available=False if model not loaded.

    Args:
        text: Input text to classify.

    Returns:
        MLClassifierResult with label, confidence, and timing.
    """
    if not _model_loaded or _session is None or _tokenizer is None:
        return MLClassifierResult(
            label="SAFE",
            confidence=0.0,
            inference_ms=0.0,
            available=False,
        )

    start = time.perf_counter()

    try:
        # Tokenize
        encoding = _tokenizer.encode(text)
        input_ids = np.array([encoding.ids], dtype=np.int64)
        attention_mask = np.array([encoding.attention_mask], dtype=np.int64)

        # Build feed dict — handle models with/without token_type_ids
        feed: dict = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }

        # Some DeBERTa ONNX exports include token_type_ids
        input_names = {inp.name for inp in _session.get_inputs()}
        if "token_type_ids" in input_names:
            token_type_ids = np.zeros_like(input_ids, dtype=np.int64)
            feed["token_type_ids"] = token_type_ids

        # Run inference
        outputs = _session.run(None, feed)
        logits = outputs[0]  # Shape: [1, 2] — [safe_logit, injection_logit]

        # Softmax to probabilities
        exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
        probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)

        # Index 0 = SAFE, Index 1 = INJECTION
        safe_prob = float(probs[0][0])
        injection_prob = float(probs[0][1])

        duration_ms = (time.perf_counter() - start) * 1000

        if injection_prob > safe_prob:
            return MLClassifierResult(
                label="INJECTION",
                confidence=round(injection_prob, 4),
                inference_ms=round(duration_ms, 3),
                available=True,
            )
        else:
            return MLClassifierResult(
                label="SAFE",
                confidence=round(safe_prob, 4),
                inference_ms=round(duration_ms, 3),
                available=True,
            )

    except Exception as exc:
        duration_ms = (time.perf_counter() - start) * 1000
        logger.error(
            "ml_classifier_inference_failed",
            extra={"error": str(exc), "duration_ms": round(duration_ms, 3)},
        )
        # Fail-open: treat as SAFE so regex + Track 2 still protect
        return MLClassifierResult(
            label="SAFE",
            confidence=0.0,
            inference_ms=round(duration_ms, 3),
            available=False,
        )


def unload_model() -> None:
    """
    Unload the model and free resources. Used in testing teardown.
    """
    global _session, _tokenizer, _model_loaded
    _session = None
    _tokenizer = None
    _model_loaded = False
    logger.info("ml_classifier_unloaded")
