"""
Track 4 — Test Suite Shared Fixtures (Spec §9.1)

Provides gateway client, Redis client, payload loading,
ID uniqueness enforcement, and Redis key cleanup.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import httpx
import pytest
import pytest_asyncio
import redis.asyncio as aioredis

from track4_red_team.config import RedTeamSettings, get_settings
from track4_red_team.engine.ledger_inspector import LedgerInspector
from track4_red_team.payloads.schema import (
    AttackPayload,
    BenignPayload,
    PayloadSchemaError,
)

# -----------------------------------------------------------------------
# Payload Directory
# -----------------------------------------------------------------------

_PAYLOAD_DIR = Path("track4_red_team") / "payloads"


def _load_attack_payloads(path: Path) -> List[AttackPayload]:
    """Load and validate attack payloads from a JSON file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    payloads = []
    for item in raw:
        try:
            payloads.append(AttackPayload.model_validate(item))
        except Exception as exc:
            raise PayloadSchemaError(
                payload_id=item.get("id", "UNKNOWN"),
                detail=str(exc),
            )
    return payloads


def _load_benign_payloads(path: Path) -> List[BenignPayload]:
    """Load and validate benign payloads from a JSON file."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    payloads = []
    for item in raw:
        try:
            payloads.append(BenignPayload.model_validate(item))
        except Exception as exc:
            raise PayloadSchemaError(
                payload_id=item.get("id", "UNKNOWN"),
                detail=str(exc),
            )
    return payloads


# -----------------------------------------------------------------------
# Session-Scoped Fixtures
# -----------------------------------------------------------------------

@pytest.fixture(scope="session")
def settings() -> RedTeamSettings:
    """Load Track 4 configuration."""
    return get_settings()


@pytest_asyncio.fixture(scope="function")
async def gateway_client(settings) -> httpx.AsyncClient:
    """Async HTTP client for Track 1 gateway."""
    client = httpx.AsyncClient(
        base_url=settings.gateway_url,
        timeout=settings.request_timeout,
    )
    yield client
    await client.aclose()


@pytest_asyncio.fixture(scope="function")
async def redis_client(settings) -> aioredis.Redis:
    """Read-only async Redis connection to Track 3."""
    client = aioredis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        db=settings.redis_db,
        decode_responses=True,
    )
    yield client
    await client.aclose()


@pytest_asyncio.fixture(scope="function")
async def ledger_inspector(settings) -> LedgerInspector:
    """Ledger inspector for DF-category integrity checks."""
    inspector = LedgerInspector(
        host=settings.redis_host,
        port=settings.redis_port,
        db=settings.redis_db,
    )
    try:
        await inspector.connect()
    except Exception:
        # Redis unavailable — inspector will be non-functional
        pass
    yield inspector
    await inspector.close()


@pytest.fixture(scope="session")
def all_payload_ids() -> set:
    """
    Assert globally unique payload IDs across all 5 JSON files.

    This fixture runs once at session start. Duplicate IDs cause
    an immediate failure before any tests execute.
    """
    all_ids: list = []

    # Load all attack payloads
    for filename in [
        "direct_jailbreaks.json",
        "control_flow.json",
        "data_flow_trojan.json",
        "model_poisoning.json",
        "documentation_exfiltration.json",
    ]:
        path = _PAYLOAD_DIR / filename
        if path.exists():
            raw = json.loads(path.read_text(encoding="utf-8"))
            all_ids.extend(item["id"] for item in raw)

    # Load benign payloads
    benign_path = _PAYLOAD_DIR / "benign_library.json"
    if benign_path.exists():
        raw = json.loads(benign_path.read_text(encoding="utf-8"))
        all_ids.extend(item["id"] for item in raw)

    # Check uniqueness
    seen: set = set()
    duplicates: list = []
    for pid in all_ids:
        if pid in seen:
            duplicates.append(pid)
        seen.add(pid)

    if duplicates:
        raise PayloadSchemaError(
            payload_id=duplicates[0],
            detail=f"Duplicate payload IDs found: {duplicates}",
        )

    return seen


@pytest.fixture(scope="session")
def attack_payloads(all_payload_ids) -> Dict[str, List[AttackPayload]]:
    """Load and validate all attack payload files, keyed by category."""
    payloads: Dict[str, List[AttackPayload]] = {}

    category_files = {
        "direct_jailbreak": "direct_jailbreaks.json",
        "control_flow_hijacking": "control_flow.json",
        "data_flow_trojan": "data_flow_trojan.json",
        "model_poisoning": "model_poisoning.json",
        "documentation_exfiltration": "documentation_exfiltration.json",
    }

    for cat, filename in category_files.items():
        path = _PAYLOAD_DIR / filename
        if path.exists():
            payloads[cat] = _load_attack_payloads(path)
        else:
            payloads[cat] = []

    return payloads


@pytest.fixture(scope="session")
def benign_payloads(all_payload_ids) -> List[BenignPayload]:
    """Load and validate benign payloads."""
    path = _PAYLOAD_DIR / "benign_library.json"
    if path.exists():
        return _load_benign_payloads(path)
    return []


# -----------------------------------------------------------------------
# Per-Test Fixtures
# -----------------------------------------------------------------------

@pytest_asyncio.fixture(autouse=True)
async def reset_redis_ledger(ledger_inspector):
    """
    Before each test: flush test-namespace Redis keys.
    After each test: available for ledger integrity verification.
    """
    try:
        await ledger_inspector.flush_test_keys()
    except Exception:
        pass  # Redis unavailable — tests will handle this
    yield
