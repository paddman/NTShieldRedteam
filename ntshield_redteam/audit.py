from __future__ import annotations

import asyncio
import fcntl
import hmac
import json
import os
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import AuditVerification


class AuditLog:
    """Append-only HMAC hash-chain audit log.

    The log is tamper-evident. Keep the signing key outside the data volume in production.
    """

    def __init__(self, settings: Settings) -> None:
        self.path = Path(settings.audit_path)
        self.key = settings.audit_signing_key.encode("utf-8")
        self._lock = asyncio.Lock()

    async def append(self, event_type: str, data: dict[str, Any]) -> str:
        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "data": data,
        }
        async with self._lock:
            return await asyncio.to_thread(self._append_sync, event)

    async def verify(self) -> AuditVerification:
        async with self._lock:
            return await asyncio.to_thread(self._verify_sync)

    def _append_sync(self, event: dict[str, Any]) -> str:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                previous_hash = self._last_hash(handle)
                payload = {"event": event, "previous_hash": previous_hash}
                chain_hash = hmac.new(
                    self.key,
                    _canonical_json(payload),
                    sha256,
                ).hexdigest()
                record = {**payload, "chain_hash": chain_hash}
                handle.seek(0, os.SEEK_END)
                handle.write(_canonical_json(record) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
                return chain_hash
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _verify_sync(self) -> AuditVerification:
        if not self.path.exists():
            return AuditVerification(valid=True, record_count=0)

        previous_hash: str | None = None
        count = 0
        try:
            with self.path.open("rb") as handle:
                fcntl.flock(handle.fileno(), fcntl.LOCK_SH)
                try:
                    for line_number, raw_line in enumerate(handle, start=1):
                        if not raw_line.strip():
                            continue
                        try:
                            record = json.loads(raw_line)
                        except json.JSONDecodeError:
                            return AuditVerification(
                                valid=False,
                                record_count=count,
                                last_chain_hash=previous_hash,
                                error_line=line_number,
                                reason="invalid JSON record",
                            )

                        if record.get("previous_hash") != previous_hash:
                            return AuditVerification(
                                valid=False,
                                record_count=count,
                                last_chain_hash=previous_hash,
                                error_line=line_number,
                                reason="previous hash does not match",
                            )

                        payload = {
                            "event": record.get("event"),
                            "previous_hash": record.get("previous_hash"),
                        }
                        expected = hmac.new(
                            self.key,
                            _canonical_json(payload),
                            sha256,
                        ).hexdigest()
                        observed = str(record.get("chain_hash", ""))
                        if not hmac.compare_digest(expected, observed):
                            return AuditVerification(
                                valid=False,
                                record_count=count,
                                last_chain_hash=previous_hash,
                                error_line=line_number,
                                reason="record HMAC does not match",
                            )
                        previous_hash = observed
                        count += 1
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            return AuditVerification(
                valid=False,
                record_count=count,
                last_chain_hash=previous_hash,
                reason=f"audit read failed: {type(exc).__name__}",
            )

        return AuditVerification(
            valid=True,
            record_count=count,
            last_chain_hash=previous_hash,
        )

    @staticmethod
    def _last_hash(handle) -> str | None:
        handle.seek(0)
        last_hash: str | None = None
        for raw_line in handle:
            if not raw_line.strip():
                continue
            try:
                last_hash = str(json.loads(raw_line).get("chain_hash") or "") or None
            except json.JSONDecodeError:
                # Preserve the chain break. Verification will report the damaged line.
                last_hash = None
        return last_hash


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
