from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from ntshield_redteam.config import Settings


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


class CalderaClient:
    """Narrow CALDERA v2 adapter. It can create allowlisted operations, not arbitrary abilities."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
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

        url = f"{self.settings.caldera_base_url.rstrip('/')}/operations"
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                transport=self.transport,
            ) as client:
                response = await client.post(
                    url,
                    headers={
                        "KEY": self.settings.caldera_api_key,
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise CalderaRequestError(type(exc).__name__) from exc

        operation_id = str(data.get("id", "")).strip()
        if not operation_id:
            raise CalderaRequestError("CALDERA response did not contain an operation id")
        return CalderaOperationResult(
            status=str(data.get("state", "queued")),
            operation_id=operation_id,
            request_payload=payload,
            response_payload=data,
        )

    async def get_operation_report(self, operation_id: str) -> dict[str, Any]:
        if not operation_id or "/" in operation_id:
            raise CalderaConfigurationError("invalid CALDERA operation id")
        url = f"{self.settings.caldera_base_url.rstrip('/')}/operations/{operation_id}/report"
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                transport=self.transport,
            ) as client:
                response = await client.post(
                    url,
                    headers={
                        "KEY": self.settings.caldera_api_key,
                        "Content-Type": "application/json",
                    },
                    json={"enable_agent_output": False},
                )
                response.raise_for_status()
                return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise CalderaRequestError(type(exc).__name__) from exc
