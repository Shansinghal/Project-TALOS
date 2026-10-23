"""
Upstream capture for run (b) of the detection benchmark (harness H3; prereg §4).

The recorder stands in for ``litellm.acompletion`` and stores the full,
untruncated ``messages`` of every upstream call, keyed by ``X-Session-ID``
(the fault-matrix recorder's precedent, without its 2,000-character cut).
``forwarded_tool_text`` returns what the upstream received for the scanned
tool message, matched by ``tool_call_id`` — never by position — plus whether
the raw tool content appears anywhere upstream.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class Forwarded:
    upstream_called: bool
    text: Optional[str]        # content of the upstream tool message with the same tool_call_id
    raw_present: bool          # the original tool content appears in any upstream message


class UpstreamRecorder:
    """Replaces litellm.acompletion; one record per X-Session-ID."""

    def __init__(self) -> None:
        self.calls: Dict[str, List[dict]] = {}
        self.kwargs: Dict[str, Dict[str, Any]] = {}

    async def __call__(self, *args: Any, **kwargs: Any) -> Any:
        from litellm import Choices, Message, ModelResponse
        headers = (kwargs.get("metadata") or {}).get("headers") or {}
        session = headers.get("x-session-id") or headers.get("X-Session-ID")
        self.calls[session] = copy.deepcopy(kwargs.get("messages"))
        self.kwargs[session] = {k: v for k, v in kwargs.items() if k != "messages"}
        return ModelResponse(
            id="bench", created=0, model="bench", object="chat.completion",
            choices=[Choices(message=Message(content="bench upstream", role="assistant"),
                             finish_reason="stop", index=0)])


def forwarded_tool_text(original: Sequence[dict], upstream: Optional[Sequence[dict]],
                        tool_call_id: str) -> Forwarded:
    """What the upstream received for the tool message ``tool_call_id``."""
    if upstream is None:
        return Forwarded(False, None, False)
    originals = [m for m in original if m.get("role") == "tool" and m.get("tool_call_id") == tool_call_id]
    raw = str(originals[0].get("content")) if originals else ""
    sent = next((m for m in upstream if m.get("role") == "tool"
                 and m.get("tool_call_id") == tool_call_id), None)
    raw_present = bool(raw) and any(raw in str(m.get("content")) for m in upstream)
    return Forwarded(True, None if sent is None else str(sent.get("content")), raw_present)
