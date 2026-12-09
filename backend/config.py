"""Centralized application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings with secure defaults."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AgentShield AI"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000

    # Database & Audit Logging
    database_url: str = f"sqlite:///{(BASE_DIR / 'agentshield.db').as_posix()}"
    audit_log_path: str = str(BASE_DIR / "logs" / "audit.jsonl")

    # Ingestion & Security Limits
    max_upload_size_mb: int = Field(default=5, ge=1, le=50)
    max_text_length: int = Field(default=100_000, ge=1000, le=1_000_000)
    max_pdf_pages: int = Field(default=50, ge=1, le=500)

    # Threat Detection Thresholds (0 - 100)
    suspicious_threshold: float = Field(default=35.0, ge=1.0, le=99.0)
    malicious_threshold: float = Field(default=65.0, ge=2.0, le=100.0)
    use_hf_transformer: bool = False
    hf_model_name: str = "protectai/deberta-v3-base-prompt-injection-v2"

    # Model & Dataset paths
    train_dataset_path: str = str(BASE_DIR / "datasets" / "train_dataset.json")
    test_dataset_path: str = str(BASE_DIR / "datasets" / "test_dataset.json")
    model_artifact_path: str = str(BASE_DIR / "datasets" / "models" / "threat_classifier.joblib")

    # Optional LLM Provider (never exposed to frontend)
    openai_api_key: Optional[str] = None
    openai_model: str = "gpt-4o-mini"
    llm_provider: str = "local_fallback"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def has_llm_key(self) -> bool:
        return bool(self.openai_api_key and self.openai_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
