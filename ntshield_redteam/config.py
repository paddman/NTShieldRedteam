from __future__ import annotations

from functools import lru_cache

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
