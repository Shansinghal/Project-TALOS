"""
Agentic Firewall — Track 3 Configuration (Spec §3.2)

Environment-driven config with Pydantic BaseSettings.
All fields have type annotations, defaults, and Field descriptions.
"""

from __future__ import annotations

import functools
from pathlib import Path

from dotenv import find_dotenv, load_dotenv
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings

from agentic_firewall.track3.exceptions import ConfigurationError

# Explicitly load the .env file from the project root
load_dotenv(find_dotenv())


class Track3Settings(BaseSettings):
    """Track 3 configuration loaded from environment variables."""

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

    # --- Redis ---
    redis_url: str = Field(
        default="redis://localhost:6379/1",
        description="Redis connection URL. Use DB index 1 for Track 3 key isolation.",
    )
    redis_max_connections: int = Field(
        default=20, gt=0,
        description="Maximum Redis connection pool size.",
    )

    # --- Ollama ---
    ollama_base_url: str = Field(
        default="http://127.0.0.1:11434",
        description="Ollama REST API base URL for ledger extraction.",
    )
    ollama_extraction_model: str = Field(
        default="phi4-mini:3.8b",
        description="Ollama model used for ledger field extraction.",
    )

    # --- Session Lifecycle ---
    afw_session_ttl: int = Field(
        default=3600, gt=0, le=86400,
        description="Default session TTL in seconds (sliding expiry).",
    )
    afw_max_session_ttl: int = Field(
        default=86400,
        description="Hard ceiling TTL — no session may exceed this, regardless of activity.",
    )

    # --- Heuristics ---
    afw_pattern_file_path: Path = Field(
        default=Path("agentic_firewall/track3/patterns/injection_patterns.yaml"),
        description="Path to YAML-based injection pattern library.",
    )
    afw_reduced_sensitivity_code_blocks: bool = Field(
        default=True,
        description="When True, reduce heuristic sensitivity inside code blocks (triple backtick).",
    )

    # --- ML Classifier (ONNX Runtime) ---
    afw_ml_enabled: bool = Field(
        default=True,
        description="Enable/disable ML classifier. When disabled, only regex runs.",
    )
    afw_ml_model_dir: Path = Field(
        default=Path("agentic_firewall/track3/models"),
        description="Directory containing ONNX model and tokenizer files.",
    )
    afw_ml_block_threshold: float = Field(
        default=0.85, ge=0.0, le=1.0,
        description="ML confidence >= this value triggers an immediate block.",
    )
    afw_ml_escalation_threshold: float = Field(
        default=0.5, ge=0.0, le=1.0,
        description="ML confidence in [escalation, block) triggers Track 2 escalation.",
    )
    afw_ml_max_length: int = Field(
        default=512, gt=0, le=2048,
        description="Max token length for ML classifier input (DeBERTa limit).",
    )

    # --- Extraction ---
    afw_max_concurrent_extractions: int = Field(
        default=10, gt=0, le=100,
        description="Max concurrent Ollama extraction calls (semaphore limit).",
    )

    # --- Orphan Cleanup ---
    afw_orphan_auto_delete: bool = Field(
        default=False,
        description="When True, auto-delete orphan Redis keys. When False, log only.",
    )

    # --- Logging ---
    afw_log_level: str = Field(
        default="INFO",
        description="Log level for Track 3 modules.",
    )

    @model_validator(mode="after")
    def validate_ttl_ceiling(self) -> "Track3Settings":
        """Ensure max TTL >= session TTL."""
        if self.afw_max_session_ttl < self.afw_session_ttl:
            raise ConfigurationError(
                f"AFW_MAX_SESSION_TTL ({self.afw_max_session_ttl}) must be >= "
                f"AFW_SESSION_TTL ({self.afw_session_ttl})"
            )
        return self


@functools.lru_cache(maxsize=1)
def get_track3_settings() -> Track3Settings:
    """Return cached singleton Track3Settings."""
    return Track3Settings()
