from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ASPM Risky Layer"
    app_env: str = "development"
    app_debug: bool = False
    app_host: str = "127.0.0.1"
    app_port: int = 8000

    secret_key: str = Field(
        default="dev-only-insecure-secret-key-replace-in-production-00000000",
        min_length=16,
    )
    database_url: str = "sqlite:///./aspm_local.db"

    session_max_age_seconds: int = 28800
    cookie_secure: bool = False
    rate_limit_login_per_minute: int = 10
    rate_limit_ingest_per_minute: int = 120
    max_ingest_payload_bytes: int = 15 * 1024 * 1024  # 15 MiB

    github_webhook_secret: str = ""
    # Privacy-first default: never expose vulnerability details in GitHub PR comments
    github_pr_comment_expose_details: bool = False

    require_2fa_default: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = "noreply@aspm.local"
    smtp_use_tls: bool = True

    ai_provider: Literal["none", "mock", "ollama", "gemini"] = "mock"
    ai_allow_external: bool = False
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"
    ai_timeout_seconds: int = 30

    disk_alert_threshold_percent: int = 80
    db_alert_threshold_mb: int = 4096
    default_raw_retention_days: int = 90
    default_auto_purge_enabled: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
