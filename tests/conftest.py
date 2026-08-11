from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from ntshield_redteam.config import Settings


@pytest.fixture
def make_settings(tmp_path: Path) -> Callable[..., Settings]:
    def factory(**overrides) -> Settings:
        defaults = {
            "env": "lab",
            "api_key": "api-secret",
            "approval_secret": "approval-secret",
            "audit_signing_key": "audit-secret",
            "allowed_cidrs": ["10.77.0.0/16", "127.0.0.0/8"],
            "kill_switch": False,
            "kill_switch_file": None,
            "max_scan_level": 5,
            "enable_validation": True,
            "enable_level5": True,
            "scan_min_interval_seconds": 0,
            "scan_store_dir": tmp_path / "scans",
            "audit_path": tmp_path / "audit.jsonl",
            "llm_enabled": False,
        }
        defaults.update(overrides)
        return Settings(**defaults)

    return factory
