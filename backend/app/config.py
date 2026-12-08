"""Application configuration with secure defaults."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "AegisAsset AI"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DATABASE_URL: str = "sqlite:///./aegis_asset.db"

    # Ephemeral secret per process when not explicitly provided in dev.
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Optional external OpenAI-compatible LLM integration
    LLM_API_KEY: str = ""
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_TIMEOUT_SECONDS: float = 20.0

    # Rate limits (requests per window_seconds)
    LOGIN_RATE_LIMIT: int = 15
    LOGIN_RATE_WINDOW_SECONDS: int = 60
    COPILOT_RATE_LIMIT: int = 30
    COPILOT_RATE_WINDOW_SECONDS: int = 60

    def get_jwt_secret(self) -> str:
        """Return configured JWT secret or an ephemeral cryptographically random key."""
        if self.JWT_SECRET_KEY and len(self.JWT_SECRET_KEY) >= 32:
            return self.JWT_SECRET_KEY
        return _EPHEMERAL_JWT_SECRET

    def get_cors_origins(self) -> List[str]:
        """Parse comma-separated CORS origins."""
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


_EPHEMERAL_JWT_SECRET = secrets.token_urlsafe(48)


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton."""
    return Settings()
