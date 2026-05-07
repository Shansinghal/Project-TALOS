"""
Agentic Firewall — Track 2 Configuration (Spec §5)

All Track 2 settings loaded from environment variables via pydantic-settings.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Track2Settings(BaseSettings):
    """Track 2 Semantic Bouncer configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # --- Ollama / LLM ---
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3.5:4b"
    ollama_temperature: float = 0.0  # Documentation only — never used at inference
    ollama_request_timeout: float = 12.0

    # --- Chunking ---
    chunk_token_size: int = Field(default=24000, ge=4000, le=32000)
    chunk_overlap_tokens: int = 1000

    # --- Redis ---
    redis_url: str = "redis://localhost:6379/0"
    redis_cache_ttl: int = 3600
    redis_max_connections: int = 20

    # --- Track 3 ---
    track3_base_url: str = "http://localhost:8001"

    # --- Concurrency ---
    max_concurrent_chunks: int = 4

    # --- Service ---
    track2_service_port: int = 8002
    firewall_internal_secret: str = "change-me-to-a-secure-secret"

    # --- Observability ---
    log_level: str = "INFO"
    otel_endpoint: str = "http://localhost:4317"


@lru_cache(maxsize=1)
def get_track2_settings() -> Track2Settings:
    """Singleton accessor for Track 2 settings."""
    return Track2Settings()
