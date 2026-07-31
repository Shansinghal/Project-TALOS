# Track 1 — Core Router Package
"""
Agentic Firewall Track 1: Core Router & Trust Boundary Gateway.

Public API:
    AgenticFirewall — LiteLLM CustomLogger subclass (the firewall itself)
    configure       — Dependency injection for module-level async clients
    ExecutionPath   — Trust boundary classification enum
    ScanVerdict     — Track 2 scan result contract
    CapabilityLedger — Immutable session capability constraints
"""

from agentic_firewall.track1.router import AgenticFirewall, configure
from agentic_firewall.track1.models import (
    CapabilityLedger,
    ExecutionPath,
    FirewallEvent,
    MinimizationMetrics,
    RegexVerdict,
    ScanVerdict,
    VerdictType,
)

__all__ = [
    "AgenticFirewall",
    "configure",
    "CapabilityLedger",
    "ExecutionPath",
    "FirewallEvent",
    "MinimizationMetrics",
    "RegexVerdict",
    "ScanVerdict",
    "VerdictType",
]
