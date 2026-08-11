from __future__ import annotations

import asyncio
import os
import re
import tempfile
from pathlib import Path

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import ScanResult, StoredScanSummary


SCAN_ID_PATTERN = re.compile(r"^scan_[a-f0-9]{12}$")


class ScanStore:
    """Small filesystem-backed result store for the single-node lab control plane."""

    def __init__(self, settings: Settings) -> None:
        self.directory = Path(settings.scan_store_dir)
        self._lock = asyncio.Lock()

    async def save(self, result: ScanResult) -> None:
        async with self._lock:
            await asyncio.to_thread(self._save_sync, result)

    async def get(self, scan_id: str) -> ScanResult | None:
        if not SCAN_ID_PATTERN.fullmatch(scan_id):
            return None
        async with self._lock:
            return await asyncio.to_thread(self._get_sync, scan_id)

    async def list_summaries(
        self, *, tenant_id: str | None = None, limit: int = 50
    ) -> list[StoredScanSummary]:
        safe_limit = max(1, min(limit, 200))
        async with self._lock:
            return await asyncio.to_thread(self._list_sync, tenant_id, safe_limit)

    def _save_sync(self, result: ScanResult) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / f"{result.scan_id}.json"
        payload = result.model_dump_json(indent=2).encode("utf-8")
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=self.directory,
            prefix=f".{result.scan_id}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_name = handle.name
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, target)

    def _get_sync(self, scan_id: str) -> ScanResult | None:
        path = self.directory / f"{scan_id}.json"
        try:
            return ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _list_sync(
        self, tenant_id: str | None, limit: int
    ) -> list[StoredScanSummary]:
        if not self.directory.exists():
            return []
        summaries: list[StoredScanSummary] = []
        paths = sorted(
            self.directory.glob("scan_*.json"),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
        for path in paths:
            try:
                result = ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if tenant_id and result.tenant_id != tenant_id:
                continue
            summaries.append(
                StoredScanSummary(
                    scan_id=result.scan_id,
                    tenant_id=result.tenant_id,
                    target_ip=result.target_ip,
                    level=result.level,
                    status=result.execution.status,
                    risk_score=result.summary.risk_score,
                    open_port_count=result.summary.open_port_count,
                    finding_count=result.summary.finding_count,
                    completed_at=result.execution.completed_at,
                )
            )
            if len(summaries) >= limit:
                break
        return summaries
