"""
Agentic Firewall — Configuration (Spec Section 14)

All configuration is externalized via environment variables.
No hardcoded values in code. Uses pydantic-settings for type-safe
loading with python-dotenv for ``.env`` file support.
"""

from __future__ import annotations

from functools import lru_cache

from dotenv import find_dotenv, load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

# Explicitly load the .env file from the project root
load_dotenv(find_dotenv())


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    All values from Spec §14 are represented here with sensible defaults
    for local development. Production deployments must override via
    environment variables or a ``.env`` file.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- LiteLLM / Upstream LLM ---
    litellm_master_key: str = "sk-change-me"
    upstream_model: str = "ollama/phi4-mini:3.8b"
    upstream_api_base: str = "http://localhost:11434"

    # --- Track 2 — Quarantined Engine ---
    track2_service_url: str = "http://localhost:8002"
    track2_scan_timeout_seconds: float = 25.0

    # --- C4 deterministic floor (Phase 5.2, EVAL-ONLY) ---
    # None (default) => behaviour unchanged; "fail_open"|"fail_closed"|"floor"
    # select how a GUARD FAILURE is handled on the egress path (docs/FLOOR_SPEC.md).
    guard_failure_policy: str | None = None

    # --- Track 3 — State Manager ---
    redis_url: str = "redis://localhost:6379/0"
    redis_max_connections: int = 20
    session_ttl_seconds: int = 3600

    # --- Track 1 — Core Router ---
    max_tool_content_length: int = 500_000
    log_level: str = "INFO"
    firewall_events_stream: str = "stream:firewall_events"

    # --- Inter-Service Authentication ---
    firewall_internal_secret: str = "change-me-to-a-secure-secret"

    # --- Observability ---
    otel_service_name: str = "agentic-firewall-track1"
    otel_exporter_otlp_endpoint: str = "http://localhost:4317"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Singleton accessor for application settings.

    Uses ``@lru_cache`` to ensure the Settings object is created once
    and reused across all imports.

    Returns:
        The application Settings instance.
    """
    return Settings()
