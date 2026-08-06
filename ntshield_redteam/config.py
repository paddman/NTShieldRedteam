from __future__ import annotations

from functools import lru_cache
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="NTSHIELD_",
        case_sensitive=False,
        extra="ignore",
    )

    env: str = "lab"
    api_key: str = "change-me"
    approval_secret: str = "change-me-too"
    allowed_cidrs: list[str] = Field(default_factory=lambda: ["10.77.0.0/16"])
    kill_switch: bool = False

    llm_base_url: str = "http://localhost:8000/v1"
    llm_api_key: str = "EMPTY"
    llm_model: str = "ntshield-red-director"
    llm_enabled: bool = True
    http_timeout_seconds: float = 5.0

    database_url: str = (
        "postgresql+asyncpg://ntshield_redteam:change-me@postgres:5432/ntshield_redteam"
    )
    database_auto_create: bool = True
    database_echo: bool = False

    caldera_enabled: bool = False
    caldera_base_url: str = "http://caldera:8888/api/v2"
    caldera_api_key: str = "change-me"
    caldera_allowed_hosts: list[str] = Field(
        default_factory=lambda: ["caldera", "localhost", "127.0.0.1"]
    )
    caldera_profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    caldera_poll_interval_seconds: float = Field(default=2.0, ge=0.1, le=30.0)
    caldera_poll_timeout_seconds: int = Field(default=120, ge=1, le=600)
    caldera_poll_max_timeout_seconds: int = Field(default=300, ge=1, le=600)

    telemetry_callback_url: str | None = None
    telemetry_hmac_secret: str = "change-me-telemetry"
    telemetry_allowed_hosts: list[str] = Field(
        default_factory=lambda: ["ntshield", "localhost", "127.0.0.1"]
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
