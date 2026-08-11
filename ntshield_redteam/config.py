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
    allow_loopback_targets: bool = False

    llm_base_url: str = "http://localhost:8000/v1"
    llm_api_key: str = "EMPTY"
    llm_model: str = "ntshield-red-director"
    llm_enabled: bool = True
    http_timeout_seconds: float = Field(default=5.0, ge=0.2, le=30)

    scan_max_active_scans: int = Field(default=2, ge=1, le=16)
    scan_max_concurrency: int = Field(default=128, ge=1, le=256)
    scan_max_followup_ports: int = Field(default=128, ge=1, le=512)
    scan_max_response_bytes: int = Field(default=4096, ge=128, le=65536)
    scan_max_reported_open_ports: int = Field(default=1024, ge=16, le=65535)
    scan_enable_exhaustive: bool = False
    scan_dns_enabled: bool = True
    scan_audit_enabled: bool = True
    scan_audit_path: str = "/tmp/ntshield-redteam-audit.jsonl"
    scan_user_agent: str = "NTShield-RedTeam-Lab/0.2"


@lru_cache
def get_settings() -> Settings:
    return Settings()
