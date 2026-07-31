"""
Agentic Firewall — Shared Exception Base Class

All Track-specific exceptions inherit from AgenticFirewallError to enable
unified exception handling at the Track 1 perimeter.
"""

from __future__ import annotations

from typing import Any, Dict, Optional


class AgenticFirewallError(Exception):
    """Base exception for all Agentic Firewall errors."""

    def __init__(
        self,
        message: str,
        session_id: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ):
        self.session_id = session_id
        self.detail = detail or {}
        super().__init__(message)
