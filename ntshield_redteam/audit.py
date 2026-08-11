from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any

from ntshield_redteam.config import Settings


_AUDIT_LOCK = Lock()


class AuditLogger:
    """Append-only JSONL audit sink. Audit failures never disclose secrets to API callers."""

    def __init__(self, settings: Settings) -> None:
        self.enabled = settings.scan_audit_enabled
        self.path = Path(settings.scan_audit_path)

    def write(self, event_type: str, payload: dict[str, Any]) -> bool:
        if not self.enabled:
            return False

        record = {
            "timestamp": datetime.now(UTC).isoformat(),
            "source": "ntshield-redteam",
            "event_type": event_type,
            **payload,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with _AUDIT_LOCK:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            return True
        except OSError:
            return False
