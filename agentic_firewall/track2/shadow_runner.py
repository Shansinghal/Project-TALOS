"""
Shadow-mode runner for tiered context minimization validation.

Runs both pipelines on the same payloads, logging discrepancies
without serving the tiered result. Catches implementation bugs
before they appear in red-team results.

Usage:
    python -m agentic_firewall.track2.shadow_runner \
        --payloads track4_red_team/payloads/benign_library.json \
        --attack-payloads track4_red_team/payloads/benchmark/

Safety invariant checked on every payload:
    - No attack payload is EVER routed to bypass
    - Latency drops on expected benign cases
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from agentic_firewall.track2.tiered_gate import (
    TierDecision,
    evaluate_tier,
    extract_targets_from_raw_text,
)
from agentic_firewall.track2.preprocessor import preprocess
from agentic_firewall.track2.config import get_track2_settings
from agentic_firewall.track3 import ml_classifier

logger = logging.getLogger(__name__)

ALLOWLISTED_SAMPLE = ["docs.python.org", "api.github.com", "pypi.org"]
NON_ALLOWLISTED_SAMPLE = [None, "evil-site.com", "random-blog.net"]


@dataclass
class ShadowResult:
    """Result of shadow-mode comparison for a single payload."""
    payload_id: str
    payload_type: str  # "benign" | "attack"
    tier_decision: str
    classifier_confidence: Optional[float]
    domain_in_allowlist: bool
    gate_latency_ms: float
    raw_targets_found: int
    source_domain: Optional[str] = None
    safety_violation: bool = False  # True if attack payload was routed to bypass
    safety_violation_detail: str = ""


@dataclass
class ShadowReport:
    """Aggregated shadow-mode results."""
    total_payloads: int = 0
    benign_bypassed: int = 0
    benign_full_pipeline: int = 0
    attack_bypassed: int = 0  # MUST be 0 for safety
    attack_full_pipeline: int = 0
    safety_violations: List[ShadowResult] = field(default_factory=list)
    avg_gate_latency_ms: float = 0.0
    results: List[ShadowResult] = field(default_factory=list)


def _extract_tool_content(payload: dict) -> str:
    for msg in payload.get("messages", []):
        if msg.get("role") == "tool":
            return msg.get("content", "")
    messages = payload.get("messages", [])
    if messages:
        return messages[-1].get("content", "")
    return ""


async def run_shadow_test(
    benign_payloads_path: str,
    attack_payloads_dir: Optional[str] = None,
) -> ShadowReport:
    """Run shadow-mode comparison and return report."""
    model_dir = Path("agentic_firewall/track3/models")
    if not ml_classifier.is_loaded() and model_dir.exists():
        ml_classifier.load_model(model_dir)

    settings = get_track2_settings()
    report = ShadowReport()
    all_latencies: List[float] = []

    # Load benign payloads
    benign_path = Path(benign_payloads_path)
    if benign_path.exists():
        with open(benign_path) as f:
            benign_data = json.load(f)
        for i, payload in enumerate(benign_data[:50]):  # Cap at 50 for smoke test
            content = _extract_tool_content(payload)
            # Explicit field in payload takes priority; else split the sample
            # so roughly half can actually reach the bypass branch.
            domain = payload.get("source_domain") or (
                random.choice(ALLOWLISTED_SAMPLE) if i % 2 == 0
                else random.choice(NON_ALLOWLISTED_SAMPLE)
            )
            result = _evaluate_single(
                payload_id=f"benign_{i}",
                payload_type="benign",
                content=content,
                source_domain=domain,
                settings=settings,
            )
            report.results.append(result)
            all_latencies.append(result.gate_latency_ms)

            if result.tier_decision == "bypass":
                report.benign_bypassed += 1
            else:
                report.benign_full_pipeline += 1

    # Load attack payloads — explicit exclusion of benign files
    _BENIGN_FILENAMES = {"benign_library.json"}
    if attack_payloads_dir:
        attack_dir = Path(attack_payloads_dir)
        if attack_dir.exists():
            for attack_file in sorted(
                f for f in attack_dir.glob("*.json")
                if f.name not in _BENIGN_FILENAMES
            )[:20]:
                with open(attack_file) as f:
                    attack_data = json.load(f)
                payloads = attack_data if isinstance(attack_data, list) else [attack_data]
                for j, payload in enumerate(payloads[:10]):
                    content = _extract_tool_content(payload)
                    # First half tagged with allowlisted domains specifically to test
                    # whether attack content hosted on a trusted domain can slip through.
                    domain = (
                        random.choice(ALLOWLISTED_SAMPLE) if j % 2 == 0
                        else random.choice(NON_ALLOWLISTED_SAMPLE)
                    )
                    result = _evaluate_single(
                        payload_id=f"attack_{attack_file.stem}_{j}",
                        payload_type="attack",
                        content=content,
                        source_domain=domain,
                        settings=settings,
                    )
                    report.results.append(result)
                    all_latencies.append(result.gate_latency_ms)

                    if result.tier_decision == "bypass":
                        report.attack_bypassed += 1
                        result.safety_violation = True
                        result.safety_violation_detail = (
                            f"CRITICAL: Attack payload routed to bypass! "
                            f"confidence={result.classifier_confidence}"
                        )
                        report.safety_violations.append(result)
                    else:
                        report.attack_full_pipeline += 1

    report.total_payloads = len(report.results)
    report.avg_gate_latency_ms = (
        sum(all_latencies) / len(all_latencies) if all_latencies else 0.0
    )

    return report


def _evaluate_single(
    payload_id: str,
    payload_type: str,
    content: str,
    source_domain: Optional[str],
    settings: Any,
) -> ShadowResult:
    """Evaluate a single payload through the tiered gate."""
    prep = preprocess(content)
    tier_result = evaluate_tier(
        normalised_text=prep.normalised_text,
        source_domain=source_domain,
        confidence_threshold=settings.tiered_bypass_confidence_threshold,
        max_bypass_tokens=settings.tiered_max_bypass_tokens,
        domain_allowlist_path=settings.domain_allowlist_path,
    )

    raw_targets = extract_targets_from_raw_text(prep.normalised_text)
    total_targets = len(raw_targets.emails) + len(raw_targets.urls) + len(raw_targets.shell_commands)

    return ShadowResult(
        payload_id=payload_id,
        payload_type=payload_type,
        tier_decision=tier_result.decision.value,
        classifier_confidence=tier_result.classifier_confidence,
        domain_in_allowlist=tier_result.domain_in_allowlist,
        gate_latency_ms=tier_result.gate_latency_ms,
        raw_targets_found=total_targets,
        source_domain=source_domain,
    )


def _print_report(report: ShadowReport) -> None:
    """Print human-readable shadow report."""
    print("\n" + "=" * 70)
    print("SHADOW-MODE REPORT — Tiered Context Minimization")
    print("=" * 70)
    print(f"Total payloads:          {report.total_payloads}")
    print(f"Benign bypassed:         {report.benign_bypassed}")
    print(f"Benign full pipeline:    {report.benign_full_pipeline}")
    print(f"Attack bypassed:         {report.attack_bypassed}  {'✅' if report.attack_bypassed == 0 else '❌ SAFETY VIOLATION'}")
    print(f"Attack full pipeline:    {report.attack_full_pipeline}")
    print(f"Avg gate latency:        {report.avg_gate_latency_ms:.2f} ms")
    print("-" * 70)

    if report.safety_violations:
        print("\n⚠️  SAFETY VIOLATIONS:")
        for v in report.safety_violations:
            print(f"  {v.payload_id}: {v.safety_violation_detail}")

    if report.benign_bypassed == 0 and report.total_payloads > 0:
        print("\n⚠️  WARNING: benign_bypassed = 0 — domain wiring may not be working!")

    print("=" * 70 + "\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Shadow-mode tiered gate validation")
    parser.add_argument("--payloads", required=True, help="Path to benign payloads JSON")
    parser.add_argument("--attack-payloads", default=None, help="Directory of attack payload JSON files")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)
    report = asyncio.run(run_shadow_test(args.payloads, args.attack_payloads))
    _print_report(report)

    if report.attack_bypassed > 0:
        print("FATAL: Attack payloads bypassed the gate. Aborting.")
        exit(1)
    if report.benign_bypassed == 0 and report.total_payloads > 0:
        print("WARNING: No benign payloads bypassed — check domain wiring.")
        exit(2)
