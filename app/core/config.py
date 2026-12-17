
"""
Central configuration for AI Guardian.

Loads application settings from environment variables
and the project's .env file.
"""

from functools import lru_cache
from pydantic import SecretStr, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --------------------------------
    # Application Configuration
    # --------------------------------

    app_name: str = "AI Guardian"
    app_env: str = "development"
    debug: bool = False

    # --------------------------------
    # Database Configuration
    # --------------------------------

    database_url: str = "sqlite:///./guardian.db"

    # --------------------------------
    # JWT Authentication Configuration
    # --------------------------------

    jwt_secret_key: SecretStr = SecretStr("")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # --------------------------------
    # Agent API Key Configuration
    # --------------------------------

    agent_api_key_header: str = "X-Agent-API-Key"
    agent_api_key_prefix: str = "ag_"

    # --------------------------------
    # Internal Secure Gateway
    # --------------------------------

    internal_gateway_url: str = "http://127.0.0.1:9000"
    gateway_service_key: SecretStr = SecretStr("")

    # --------------------------------
    # HMAC Configuration
    # --------------------------------

    hmac_signing_secret: SecretStr = SecretStr("")

    # --------------------------------
    # Rate Limiting Configuration
    # --------------------------------

    rate_limit_max_requests: int = 60
    rate_limit_window_seconds: int = 60

    # --------------------------------
    # Configuration Validation
    # --------------------------------

    @field_validator(
        "access_token_expire_minutes",
        "rate_limit_max_requests",
        "rate_limit_window_seconds",
    )
    @classmethod
    def validate_positive_values(cls, value: int) -> int:
        """Ensure configuration limits are positive."""
        if value <= 0:
            raise ValueError("Configuration values must be positive.")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return a cached application settings instance.

    Reusing this function avoids repeatedly loading
    environment configuration.
    """
    return Settings()


# Reusable application-wide settings instance.
settings = get_settings()
