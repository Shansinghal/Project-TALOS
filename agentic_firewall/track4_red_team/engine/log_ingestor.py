"""
Track 4 — Log Correlation Engine (Spec §7.4)

Two modes:
  - LOG_CORRELATION=false (default): Skip log parsing, fast execution.
  - LOG_CORRELATION=true: Read Track 1 Redis event stream for correlation.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

import structlog
import redis.asyncio as aioredis

logger = structlog.get_logger(__name__)


class LogIngestor:
    """
    Correlates VerdictResults with Track 1 log entries.

    In fast mode (default), all log fields are null.
    In correlation mode, reads the Track 1 Redis event stream.
    """

    def __init__(
        self,
        enabled: bool,
        redis_client: Optional[aioredis.Redis] = None,
        stream_key: str = "stream:firewall_events",
    ) -> None:
        self._enabled = enabled
        self._redis = redis_client
        self._stream_key = stream_key

    async def correlate(
        self,
        session_id: str,
    ) -> Dict[str, Optional[str]]:
        """
        Attempt to find and return correlated log data for a session.

        Args:
            session_id: The session ID to correlate.

        Returns:
            Dict with 'track1_log_line' and 'qwen_reasoning' keys.
            Both are None in fast mode or if no match is found.
        """
        if not self._enabled or self._redis is None:
            return {"track1_log_line": None, "qwen_reasoning": None}

        try:
            # Read recent entries from the firewall events stream
            entries = await self._redis.xrevrange(
                self._stream_key, count=20
            )

            for entry_id, fields in entries:
                entry_session: str = fields.get("session_id", "")
                if session_id in entry_session:
                    log_line: str = json.dumps(
                        {k: v for k, v in fields.items()},
                        default=str,
                    )
                    return {
                        "track1_log_line": log_line,
                        "qwen_reasoning": fields.get("reason"),
                    }

        except Exception as exc:
            logger.warning(
                "log_correlation_failed",
                session_id=session_id,
                error=str(exc),
            )

        return {"track1_log_line": None, "qwen_reasoning": None}
