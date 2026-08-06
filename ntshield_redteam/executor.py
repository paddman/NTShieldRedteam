from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from ntshield_redteam.caldera import CalderaClient, CalderaError
from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import ExecutionResult, PlannedAction


class SafeExecutor:
    """Runs only fixed, bounded action types. No arbitrary shell or ability execution."""

    def __init__(self, settings: Settings, caldera: CalderaClient | None = None) -> None:
        self.settings = settings
        self.caldera = caldera or CalderaClient(settings)

    async def run(
        self,
        action: PlannedAction,
        dry_run: bool,
        campaign_id: str,
        tenant_id: str,
    ) -> ExecutionResult:
        executor = action.parameters.get("executor")
        if executor == "synthetic_event":
            return self._synthetic(action, dry_run, campaign_id, tenant_id)
        if executor == "http_probe":
            return await self._http_probe(action, dry_run, campaign_id)
        if executor == "caldera_operation":
            return await self._caldera_operation(action, dry_run, campaign_id)
        return ExecutionResult(
            status="blocked",
            action_id=action.action_id,
            target_ip=action.target_ip,
            evidence={"reason": "executor is not allowlisted"},
        )

    def _synthetic(
        self,
        action: PlannedAction,
        dry_run: bool,
        campaign_id: str,
        tenant_id: str,
    ) -> ExecutionResult:
        now = datetime.now(UTC).isoformat()
        event: dict[str, Any] = {
            "source": "ntshield-redteam",
            "campaign_id": campaign_id,
            "tenant_id": tenant_id,
            "scenario": action.action_id,
            "target_ip": action.target_ip,
            "event_type": action.parameters.get("event_type", "lab_simulation"),
            "timestamp": now,
            "synthetic": True,
        }
        return ExecutionResult(
            status="simulated" if dry_run else "executed",
            action_id=action.action_id,
            target_ip=action.target_ip,
            evidence={"event": event, "note": "No host command was executed."},
        )

    async def _http_probe(
        self, action: PlannedAction, dry_run: bool, campaign_id: str
    ) -> ExecutionResult:
        path = str(action.parameters.get("path", "/ntshield-demo/probe"))
        url = f"http://{action.target_ip}{path}"
        if dry_run:
            return ExecutionResult(
                status="simulated",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"method": "GET", "url": url, "dry_run": True},
            )

        try:
            async with httpx.AsyncClient(timeout=self.settings.http_timeout_seconds) as client:
                response = await client.get(
                    url,
                    headers={
                        "User-Agent": "NTShield-RedTeam-Lab/0.2",
                        "X-NTShield-Lab-Scenario": action.action_id,
                        "X-NTShield-Campaign-ID": campaign_id,
                    },
                    follow_redirects=False,
                )
            return ExecutionResult(
                status="executed",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"url": url, "status_code": response.status_code},
            )
        except httpx.HTTPError as exc:
            return ExecutionResult(
                status="failed",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"url": url, "error": type(exc).__name__},
            )

    async def _caldera_operation(
        self, action: PlannedAction, dry_run: bool, campaign_id: str
    ) -> ExecutionResult:
        profile_key = str(action.parameters.get("caldera_profile_key", ""))
        try:
            operation = await self.caldera.create_operation(
                campaign_id=campaign_id,
                scenario_id=action.action_id,
                profile_key=profile_key,
                target_ip=action.target_ip,
                dry_run=dry_run,
            )
        except CalderaError as exc:
            return ExecutionResult(
                status="failed",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"provider": "caldera", "error": str(exc)},
            )

        status = "simulated" if dry_run else "queued"
        return ExecutionResult(
            status=status,
            action_id=action.action_id,
            target_ip=action.target_ip,
            evidence={
                "provider": "caldera",
                "operation_id": operation.operation_id,
                "operation_state": operation.status,
                "request": operation.request_payload,
                "response": operation.response_payload,
            },
        )
