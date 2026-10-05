"""
Agentic Firewall — Track 2 Configuration (Spec §5)

All Track 2 settings loaded from environment variables via pydantic-settings.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from dotenv import find_dotenv, load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Explicitly load the .env file from the project root
load_dotenv(find_dotenv())


class Track2Settings(BaseSettings):
    """Track 2 Semantic Bouncer configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Ollama / LLM ---
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "phi4-mini:3.8b"
    ollama_temperature: float = 0.0  # Documentation only — never used at inference
    ollama_request_timeout: float = Field(default=25.0, ge=5.0, le=600.0)
    ollama_num_predict: int = 512  # Max output tokens per chunk inference
    ollama_num_ctx: int = Field(default=4096, ge=2048, le=131072)

    # --- Chunking ---
    chunk_token_size: int = Field(default=1800, ge=512, le=32000)
    chunk_overlap_tokens: int = 1000

    # --- Redis ---
    redis_url: str = "redis://localhost:6379/0"
    redis_cache_ttl: int = 3600
    redis_max_connections: int = 20

    # --- Track 3 ---
    track3_base_url: str = "http://localhost:4000"

    # --- Ledger LRU Cache ---
    ledger_lru_cache_ttl: float = 30.0   # Seconds; local asyncio LRU cache for ledger
    ledger_lru_cache_size: int = 128     # Max sessions in LRU cache

    # --- Concurrency ---
    # Empirical hardware ceiling is ~2 for RTX 3050. Do not raise above 2
    # without re-running the concurrency stress test.
    max_concurrent_chunks: int = Field(default=2, ge=1, le=16)

    # --- Service ---
    track2_service_port: int = 8002
    firewall_internal_secret: str = "change-me-to-a-secure-secret"

    # --- Security ---
    llm_tag_secret: str = ""             # HMAC key for LLM output tagging (Stage 7)
    disable_tls_verify: bool = False     # Local dev only; logged as WARNING if True
    max_raw_content_bytes: int = 2_097_152  # 2 MB hard limit on raw_content

    # --- Observability ---
    log_level: str = "INFO"
    otel_endpoint: str = "http://localhost:4317"

    # --- Tiered Context Minimization (§5.7) ---
    context_minimization_mode: Literal["always_summarize", "tiered"] = "always_summarize"

    # DeBERTa confidence threshold: payloads with SAFE confidence >= this
    # AND on the domain allowlist are routed to the bypass path.
    # Conservative default: 0.92 (only very-high-confidence benign bypasses).
    tiered_bypass_confidence_threshold: float = Field(
        default=0.92, ge=0.5, le=1.0
    )

    # Maximum payload size (in classifier tokens) eligible for bypass.
    # Payloads longer than this are always routed to the full pipeline,
    # because the classifier truncates at 512 tokens and would score
    # only a prefix — an injection past the window would go unscored.
    # Default 480 leaves margin for special tokens ([CLS], [SEP]).
    tiered_max_bypass_tokens: int = Field(default=480, ge=64, le=512)

    # Path to YAML file defining the domain allowlist for tiered bypass.
    # Format: list of domain strings, one per line.
    domain_allowlist_path: str = "agentic_firewall/track2/domain_allowlist.yaml"


@lru_cache(maxsize=1)
def get_track2_settings() -> Track2Settings:
    """Singleton accessor for Track 2 settings."""
    return Track2Settings()

