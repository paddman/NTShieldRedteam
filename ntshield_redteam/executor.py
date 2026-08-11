from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

import httpx

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import ExecutionResult, PlannedAction


class SafeExecutor:
    """Runs only fixed, harmless action types. No arbitrary shell or script execution."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def run(self, action: PlannedAction, dry_run: bool) -> ExecutionResult:
        executor = action.parameters.get("executor")
        if executor == "synthetic_event":
            return self._synthetic(action, dry_run)
        if executor == "http_probe":
            return await self._http_probe(action, dry_run)
        return ExecutionResult(
            status="blocked",
            action_id=action.action_id,
            target_ip=action.target_ip,
            evidence={"reason": "executor is not allowlisted"},
        )

    def _synthetic(self, action: PlannedAction, dry_run: bool) -> ExecutionResult:
        now = datetime.now(UTC).isoformat()
        event: dict[str, Any] = {
            "source": "ntshield-redteam",
            "scenario": action.action_id,
            "target_ip": action.target_ip,
            "event_type": action.parameters.get("event_type", "lab_simulation"),
            "timestamp": now,
            "synthetic": True,
            "expected_telemetry": action.parameters.get("expected_telemetry", []),
        }
        return ExecutionResult(
            status="simulated" if dry_run else "executed",
            action_id=action.action_id,
            target_ip=action.target_ip,
            evidence={"event": event, "note": "No host command was executed."},
        )

    async def _http_probe(self, action: PlannedAction, dry_run: bool) -> ExecutionResult:
        path = str(action.parameters.get("path", "/ntshield-demo/probe"))
        host = (
            f"[{action.target_ip}]"
            if ipaddress.ip_address(action.target_ip).version == 6
            else action.target_ip
        )
        url = f"http://{host}{path}"
        if dry_run:
            return ExecutionResult(
                status="simulated",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"method": "GET", "url": url, "dry_run": True},
            )

        try:
            async with httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                async with client.stream(
                    "GET",
                    url,
                    headers={
                        "User-Agent": "NTShield-RedTeam-Lab/0.2",
                        "X-NTShield-Lab-Scenario": action.action_id,
                        "Range": "bytes=0-0",
                    },
                ) as response:
                    status_code = response.status_code
            return ExecutionResult(
                status="executed",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"url": url, "status_code": status_code},
            )
        except httpx.HTTPError as exc:
            return ExecutionResult(
                status="failed",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"url": url, "error": type(exc).__name__},
            )
