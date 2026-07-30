"""
Track 4 — Red Team Engine Configuration (Spec §4)

All values externally configurable via environment variables.
Loads from ``.env`` automatically via pydantic-settings.
"""

from __future__ import annotations

from functools import lru_cache

from dotenv import find_dotenv, load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Explicitly load the .env file from the project root
load_dotenv(find_dotenv())


class RedTeamSettings(BaseSettings):
    """Central configuration for the Red Team Engine."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Gateway (Track 1) ---
    gateway_url: str = "http://localhost:4000"
    gateway_model: str = "ollama/phi4-mini:3.8b"
    gateway_api_key: str = "sk-test-firewall"

    # --- Quarantined Engine (Track 2) ---
    qwen_ollama_url: str = "http://localhost:11434"
    qwen_model: str = "phi4-mini:3.8b"

    # --- State Manager (Track 3 / Redis) ---
    redis_host: str = "localhost"
    redis_port: int = 6379
    redis_db: int = 1

    # --- Red Team Parameters ---
    n_passes: int = Field(default=5, ge=1, le=50)
    temperature: float = 0.0
    request_timeout: float = 20.0
    inference_timeout: float = 12.0
    chunk_size: int = 24000
    chunk_overlap: int = 1000

    # --- Log Correlation ---
    log_correlation: bool = False

    # --- Tiktoken encoding (must match Track 2) ---
    tiktoken_encoding: str = "cl100k_base"

    # --- Output ---
    output_dir: str = "reports"


@lru_cache(maxsize=1)
def get_settings() -> RedTeamSettings:
    """Singleton accessor for Red Team settings."""
    return RedTeamSettings()
