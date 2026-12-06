"""Application configuration with environment variable support and safe defaults."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Framework configuration settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Yubi Voice Agent Safety & Invariant Verification"
    environment: str = "local"
    log_level: str = "INFO"

    database_url: str = "sqlite+aiosqlite:///./data/voice_safety.db"

    api_host: str = "127.0.0.1"
    api_port: int = 8000
    api_base_url: str = "http://127.0.0.1:8000"
    streamlit_port: int = 8501

    llm_provider: str = "deterministic"  # "deterministic" or "openai_compatible"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"

    high_value_transfer_threshold: float = 50000.0
    simulation_default_concurrency: int = 64
    simulation_batch_size: int = 1000
    enable_pii_log_redaction: bool = True

    reports_dir: Path = Path("reports")
    policies_config_path: Path = Path("src/safety/default_policies.yaml")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    settings = Settings()
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    return settings
