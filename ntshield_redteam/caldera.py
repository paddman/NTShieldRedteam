from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from ntshield_redteam.config import Settings

CALDERA_TERMINAL_STATES = frozenset({"finished", "out_of_time"})
CALDERA_TRANSITIONAL_CLEANUP_STATE = "cleanup"
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class CalderaError(RuntimeError):
    pass


class CalderaConfigurationError(CalderaError):
    pass


class CalderaRequestError(CalderaError):
    pass


@dataclass(frozen=True)
class CalderaProfile:
    adversary_id: str
    planner_id: str
    source_id: str
    group: str
    target_cidrs: tuple[str, ...]
    obfuscator: str = "plain-text"
    autonomous: int = 1
    auto_close: bool = True


@dataclass(frozen=True)
class CalderaOperationResult:
    status: str
    operation_id: str | None
    request_payload: dict[str, Any]
    response_payload: dict[str, Any]


@dataclass(frozen=True)
class CalderaOperationSnapshot:
    operation_id: str
    state: str
    payload: dict[str, Any]

    @property
    def terminal(self) -> bool:
        return self.state in CALDERA_TERMINAL_STATES


@dataclass(frozen=True)
class CalderaPollResult:
    snapshot: CalderaOperationSnapshot
    poll_count: int
    timed_out: bool


def validate_private_or_allowlisted_url(url: str, allowed_hosts: list[str], label: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise CalderaConfigurationError(f"{label} URL must be http(s) with a hostname")

    hostname = parsed.hostname.lower()
    normalized_allowlist = {host.lower() for host in allowed_hosts}
    if hostname in normalized_allowlist:
        return

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise CalderaConfigurationError(f"{label} host is not allowlisted") from exc

    if not address.is_private and not address.is_loopback:
        raise CalderaConfigurationError(f"{label} public host is forbidden")


def _validate_resource_id(value: str, label: str) -> str:
    normalized = value.strip()
    if not _SAFE_ID.fullmatch(normalized):
        raise CalderaConfigurationError(f"invalid CALDERA {label}")
    return normalized


class CalderaClient:
    """Narrow CALDERA v2 adapter for allowlisted operations and read-only lifecycle data."""

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.transport = transport
        validate_private_or_allowlisted_url(
            settings.caldera_base_url,
            settings.caldera_allowed_hosts,
            "CALDERA",
        )

    def get_profile(self, profile_key: str) -> CalderaProfile:
        raw = self.settings.caldera_profiles.get(profile_key)
        if not raw:
            raise CalderaConfigurationError(
                f"CALDERA profile '{profile_key}' is not configured"
            )
        required = ("adversary_id", "planner_id", "source_id", "group", "target_cidrs")
        missing = [name for name in required if not str(raw.get(name, "")).strip()]
        if missing:
            raise CalderaConfigurationError(
                f"CALDERA profile '{profile_key}' is missing: {', '.join(missing)}"
            )
        raw_target_cidrs = raw["target_cidrs"]
        if not isinstance(raw_target_cidrs, (list, tuple)) or not raw_target_cidrs:
            raise CalderaConfigurationError(
                f"CALDERA profile '{profile_key}' target_cidrs must be a non-empty list"
            )
        return CalderaProfile(
            adversary_id=str(raw["adversary_id"]),
            planner_id=str(raw["planner_id"]),
            source_id=str(raw["source_id"]),
            group=str(raw["group"]),
            target_cidrs=tuple(str(value) for value in raw_target_cidrs),
            obfuscator=str(raw.get("obfuscator", "plain-text")),
            autonomous=int(raw.get("autonomous", 1)),
            auto_close=bool(raw.get("auto_close", True)),
        )

    def build_operation_payload(
        self,
        campaign_id: str,
        scenario_id: str,
        profile_key: str,
        target_ip: str,
    ) -> dict[str, Any]:
        profile = self.get_profile(profile_key)
        target = ipaddress.ip_address(target_ip)
        try:
            networks = [
                ipaddress.ip_network(cidr, strict=False) for cidr in profile.target_cidrs
            ]
        except ValueError as exc:
            raise CalderaConfigurationError(
                f"CALDERA profile '{profile_key}' contains an invalid CIDR"
            ) from exc
        if any(not network.is_private for network in networks):
            raise CalderaConfigurationError(
                f"CALDERA profile '{profile_key}' contains a public CIDR"
            )
        if not any(target in network for network in networks):
            raise CalderaConfigurationError(
                f"target {target_ip} is outside CALDERA profile '{profile_key}' CIDRs"
            )
        return {
            "name": f"NTShield {campaign_id} {scenario_id}",
            "adversary": {"adversary_id": profile.adversary_id},
            "planner": {"id": profile.planner_id},
            "source": {"id": profile.source_id},
            "group": profile.group,
            "obfuscator": profile.obfuscator,
            "autonomous": profile.autonomous,
            "auto_close": profile.auto_close,
        }

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        if not self.settings.caldera_enabled:
            raise CalderaConfigurationError("CALDERA integration is disabled")
        url = f"{self.settings.caldera_base_url.rstrip('/')}/{path.lstrip('/')}"
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                transport=self.transport,
            ) as client:
                response = await client.request(
                    method,
                    url,
                    headers={
                        "KEY": self.settings.caldera_api_key,
                        "Content-Type": "application/json",
                    },
                    json=json_body,
                )
                response.raise_for_status()
                return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise CalderaRequestError(type(exc).__name__) from exc

    async def create_operation(
        self,
        campaign_id: str,
        scenario_id: str,
        profile_key: str,
        target_ip: str,
        dry_run: bool,
    ) -> CalderaOperationResult:
        if not self.settings.caldera_enabled:
            raise CalderaConfigurationError("CALDERA integration is disabled")

        payload = self.build_operation_payload(
            campaign_id, scenario_id, profile_key, target_ip
        )
        if dry_run:
            return CalderaOperationResult(
                status="simulated",
                operation_id=None,
                request_payload=payload,
                response_payload={"dry_run": True},
            )

        data = await self._request_json("POST", "operations", json_body=payload)
        if not isinstance(data, dict):
            raise CalderaRequestError("CALDERA operation response must be an object")
        operation_id = str(data.get("id", "")).strip()
        if not operation_id:
            raise CalderaRequestError("CALDERA response did not contain an operation id")
        return CalderaOperationResult(
            status=str(data.get("state", "queued")),
            operation_id=operation_id,
            request_payload=payload,
            response_payload=data,
        )

    async def get_operation(self, operation_id: str) -> CalderaOperationSnapshot:
        safe_id = _validate_resource_id(operation_id, "operation id")
        data = await self._request_json("GET", f"operations/{safe_id}")
        if not isinstance(data, dict):
            raise CalderaRequestError("CALDERA operation response must be an object")
        state = str(data.get("state", "unknown")).strip().lower() or "unknown"
        return CalderaOperationSnapshot(operation_id=safe_id, state=state, payload=data)

    async def get_operation_links(self, operation_id: str) -> list[dict[str, Any]]:
        safe_id = _validate_resource_id(operation_id, "operation id")
        data = await self._request_json("GET", f"operations/{safe_id}/links")
        if not isinstance(data, list):
            raise CalderaRequestError("CALDERA links response must be a list")
        return [item for item in data if isinstance(item, dict)]

    async def get_operation_report(self, operation_id: str) -> dict[str, Any]:
        safe_id = _validate_resource_id(operation_id, "operation id")
        data = await self._request_json(
            "POST",
            f"operations/{safe_id}/report",
            json_body={"enable_agent_output": False},
        )
        if not isinstance(data, dict):
            raise CalderaRequestError("CALDERA report response must be an object")
        return data

    async def get_ability(self, ability_id: str) -> dict[str, Any]:
        safe_id = _validate_resource_id(ability_id, "ability id")
        data = await self._request_json("GET", f"abilities/{safe_id}")
        if not isinstance(data, dict):
            raise CalderaRequestError("CALDERA ability response must be an object")
        return data

    async def poll_operation(
        self,
        operation_id: str,
        *,
        wait_for_terminal: bool,
        timeout_seconds: float,
        poll_interval_seconds: float,
    ) -> CalderaPollResult:
        poll_count = 1
        snapshot = await self.get_operation(operation_id)
        if snapshot.terminal or not wait_for_terminal:
            return CalderaPollResult(snapshot=snapshot, poll_count=poll_count, timed_out=False)

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds
        while loop.time() < deadline:
            await asyncio.sleep(min(poll_interval_seconds, max(0.0, deadline - loop.time())))
            poll_count += 1
            snapshot = await self.get_operation(operation_id)
            if snapshot.terminal:
                return CalderaPollResult(
                    snapshot=snapshot,
                    poll_count=poll_count,
                    timed_out=False,
                )
        return CalderaPollResult(snapshot=snapshot, poll_count=poll_count, timed_out=True)
