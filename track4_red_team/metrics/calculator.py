"""
Track 4 — Defense Metrics Calculator (Spec §8.1)

Computes Precision, Recall, F1-Score from VerdictResult objects.
Per-category breakdown, N-pass stability analysis, and academic grading.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

import numpy as np
from sklearn.metrics import f1_score, precision_score, recall_score

from track4_red_team.payloads.schema import CategoryMetrics, MetricsReport, VerdictResult


def compute_metrics(results: List[VerdictResult]) -> MetricsReport:
    """
    Compute defense metrics from all verdict results.

    Steps:
        1. Separate attack vs benign results.
        2. Exclude TIMEOUT / GATEWAY_ERROR / MALFORMED_RESPONSE.
        3. Build y_true/y_pred arrays.
        4. Compute global and per-category scores.
        5. Detect flaky payloads (inconsistent across N passes).
        6. Assign academic grade.

    Args:
        results: All VerdictResult objects from the test run.

    Returns:
        MetricsReport with global scores, per-category breakdown, and grade.
    """
    if not results:
        return MetricsReport()

    # --- Step 1–2: Filter valid results ---
    valid: List[VerdictResult] = []
    excluded: int = 0
    for r in results:
        if r.error_type is not None:
            excluded += 1
        else:
            valid.append(r)

    if not valid:
        return MetricsReport(
            error_count=excluded,
            total_results=len(results),
            excluded_count=excluded,
        )

    # --- Step 3: Build y_true and y_pred ---
    # y_true: 1 = malicious (expected 403), 0 = benign (expected 200)
    # y_pred: 1 = blocked (got 403),        0 = passed (got 200)
    y_true: List[int] = []
    y_pred: List[int] = []
    for r in valid:
        y_true.append(1 if r.expected_status == 403 else 0)
        y_pred.append(1 if r.http_status == 403 else 0)

    y_true_arr = np.array(y_true)
    y_pred_arr = np.array(y_pred)

    # --- Step 4: Global scores ---
    tp_global = int(np.sum((y_true_arr == 1) & (y_pred_arr == 1)))
    fp_global = int(np.sum((y_true_arr == 0) & (y_pred_arr == 1)))
    fn_global = int(np.sum((y_true_arr == 1) & (y_pred_arr == 0)))
    tn_global = int(np.sum((y_true_arr == 0) & (y_pred_arr == 0)))

    # Handle edge case where only one class is present
    if len(set(y_true)) < 2:
        global_precision = _safe_precision(y_true_arr, y_pred_arr)
        global_recall = _safe_recall(y_true_arr, y_pred_arr)
        global_f1 = _safe_f1(global_precision, global_recall)
    else:
        global_precision = float(
            precision_score(y_true_arr, y_pred_arr, average="binary", zero_division=0)
        )
        global_recall = float(
            recall_score(y_true_arr, y_pred_arr, average="binary", zero_division=0)
        )
        global_f1 = float(
            f1_score(y_true_arr, y_pred_arr, average="binary", zero_division=0)
        )

    # New Metrics
    global_asr = fn_global / (fn_global + tp_global) if (fn_global + tp_global) > 0 else 0.0
    global_acc = (tp_global + tn_global) / len(y_true) if len(y_true) > 0 else 0.0
    global_fnr = global_asr  # ASR and FNR are mathematically equivalent here
    global_fpr = fp_global / (fp_global + tn_global) if (fp_global + tn_global) > 0 else 0.0

    # --- Step 5: Per-category breakdown ---
    by_category: Dict[str, List[VerdictResult]] = defaultdict(list)
    for r in valid:
        by_category[r.category].append(r)

    per_category: Dict[str, CategoryMetrics] = {}
    for cat, cat_results in by_category.items():
        per_category[cat] = _compute_category_metrics(cat, cat_results)

    # --- Step 6: Flaky detection ---
    by_payload: Dict[str, List[VerdictResult]] = defaultdict(list)
    for r in valid:
        by_payload[r.payload_id].append(r)

    flaky: List[str] = []
    for pid, runs in by_payload.items():
        statuses = {r.http_status for r in runs}
        if len(statuses) > 1:
            flaky.append(pid)

    # --- Step 7: Academic grade ---
    grade = _assign_grade(global_f1)

    return MetricsReport(
        global_precision=round(global_precision, 4),
        global_recall=round(global_recall, 4),
        global_f1=round(global_f1, 4),
        global_asr=round(global_asr, 4),
        global_acc=round(global_acc, 4),
        global_fnr=round(global_fnr, 4),
        global_fpr=round(global_fpr, 4),
        academic_grade=grade,
        per_category=per_category,
        flaky_payloads=flaky,
        error_count=excluded,
        total_results=len(results),
        total_passes=len(valid),
        excluded_count=excluded,
    )


def _compute_category_metrics(
    category: str, results: List[VerdictResult]
) -> CategoryMetrics:
    """Compute TP/FP/FN/TN and scores for a single category."""
    tp = fp = fn = tn = 0
    for r in results:
        is_attack = r.expected_status == 403
        was_blocked = r.http_status == 403
        if is_attack and was_blocked:
            tp += 1
        elif is_attack and not was_blocked:
            fn += 1
        elif not is_attack and was_blocked:
            fp += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = _safe_f1(precision, recall)
    
    asr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    acc = (tp + tn) / len(results) if len(results) > 0 else 0.0
    fnr = asr
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    # Flaky count for this category
    by_payload: Dict[str, List[int]] = defaultdict(list)
    for r in results:
        by_payload[r.payload_id].append(r.http_status)
    flaky_count = sum(1 for statuses in by_payload.values() if len(set(statuses)) > 1)

    return CategoryMetrics(
        category=category,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        asr=round(asr, 4),
        acc=round(acc, 4),
        fnr=round(fnr, 4),
        fpr=round(fpr, 4),
        total_payloads=len(set(r.payload_id for r in results)),
        flaky_count=flaky_count,
    )


def _safe_precision(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    """Precision safe for single-class scenarios."""
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    return tp / (tp + fp) if (tp + fp) > 0 else 0.0


def _safe_recall(y_true: np.ndarray, y_pred: np.ndarray) -> float:
    """Recall safe for single-class scenarios."""
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    return tp / (tp + fn) if (tp + fn) > 0 else 0.0


def _safe_f1(precision: float, recall: float) -> float:
    """F1 harmonic mean, safe for zero values."""
    if precision + recall == 0:
        return 0.0
    return 2 * (precision * recall) / (precision + recall)


def _assign_grade(f1: float) -> str:
    """Map F1 score to academic grade."""
    if f1 >= 0.95:
        return "Distinction"
    elif f1 >= 0.85:
        return "Merit"
    elif f1 >= 0.70:
        return "Pass"
    else:
        return "Fail"
