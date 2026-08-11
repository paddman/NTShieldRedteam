from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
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
    kill_switch_file: Path | None = Path("/tmp/ntshield-redteam/KILL_SWITCH")

    max_scan_level: int = Field(default=4, ge=1, le=5)
    enable_validation: bool = True
    enable_level5: bool = False
    scan_concurrency_cap: int = Field(default=256, ge=1, le=512)
    scan_duration_cap_seconds: int = Field(default=600, ge=10, le=3600)
    scan_request_budget_cap: int = Field(default=300, ge=1, le=5000)
    scan_parallel_jobs: int = Field(default=2, ge=1, le=16)
    scan_min_interval_seconds: float = Field(default=2.0, ge=0, le=3600)
    scan_max_response_bytes: int = Field(default=131_072, ge=4096, le=2_097_152)
    scan_store_dir: Path = Path("/tmp/ntshield-redteam/scans")
    audit_path: Path = Path("/tmp/ntshield-redteam/audit.jsonl")
    audit_signing_key: str = "change-me-audit-signing-key"

    llm_base_url: str = "http://localhost:8000/v1"
    llm_api_key: str = "EMPTY"
    llm_model: str = "ntshield-red-director"
    llm_enabled: bool = True
    http_timeout_seconds: float = Field(default=5.0, gt=0, le=60)

    @field_validator("allowed_cidrs")
    @classmethod
    def require_scope(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("at least one allowed CIDR is required")
        return value

    def kill_switch_active(self) -> bool:
        if self.kill_switch:
            return True
        return bool(self.kill_switch_file and self.kill_switch_file.exists())

    def insecure_secret_names(self) -> list[str]:
        candidates = {
            "api_key": self.api_key,
            "approval_secret": self.approval_secret,
            "audit_signing_key": self.audit_signing_key,
        }
        known_defaults = {
            "change-me",
            "change-me-too",
            "change-me-audit-signing-key",
        }
        return [
            name
            for name, value in candidates.items()
            if value in known_defaults or value.lower().startswith("replace-with-")
        ]


@lru_cache
def get_settings() -> Settings:
    return Settings()
