"""
Agentic Firewall — Track 3 Public API

Exports all inter-track contracts for Track 1, Track 2, and Track 4.
"""

# Session lifecycle (Track 1 primary interface)
from agentic_firewall.track3.session import (
    create_session,
    renew_session_ttl,
    revoke_session,
    log_security_event,
    get_security_events,
    cleanup_orphans,
)

# Ledger access (Track 1 + Track 2)
from agentic_firewall.track3.ledger import (
    build_ledger,
    get_ledger,
    get_authorized_params,
    attempt_ledger_write,
)

# Heuristics (Track 1 fast path)
from agentic_firewall.track3.heuristics import (
    scan_message,
    load_patterns,
    get_total_pattern_count,
)

# ML Classifier (ONNX Runtime DeBERTa)
from agentic_firewall.track3.ml_classifier import (
    load_model as load_ml_model,
    classify as ml_classify,
    is_loaded as ml_is_loaded,
    unload_model as ml_unload_model,
)

# Initialization (called from main.py lifespan)
from agentic_firewall.track3.redis_client import (
    init_pool,
    close_pool,
    health_check as redis_health_check,
)
from agentic_firewall.track3.extraction import (
    init_http_client,
    close_http_client,
    init_semaphore,
)

# Schemas (for Track 1 and Track 4 type annotations)
from agentic_firewall.track3.schemas import (
    CapabilityLedger,
    HeuristicResult,
    MLClassifierResult,
    RegexVerdict,
    SecurityEvent,
    SessionMetadata,
)

__all__ = [
    # Session
    "create_session", "renew_session_ttl", "revoke_session",
    "log_security_event", "get_security_events", "cleanup_orphans",
    # Ledger
    "build_ledger", "get_ledger", "get_authorized_params", "attempt_ledger_write",
    # Heuristics
    "scan_message", "load_patterns", "get_total_pattern_count",
    # ML Classifier
    "load_ml_model", "ml_classify", "ml_is_loaded", "ml_unload_model",
    # Init/shutdown
    "init_pool", "close_pool", "redis_health_check",
    "init_http_client", "close_http_client", "init_semaphore",
    # Schemas
    "CapabilityLedger", "HeuristicResult", "MLClassifierResult", "RegexVerdict",
    "SecurityEvent", "SessionMetadata",
]
