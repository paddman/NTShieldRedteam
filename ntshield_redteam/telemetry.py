from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from datetime import UTC, datetime
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import (
    CampaignRequest,
    ExecutionResult,
    TelemetryCallbackEvent,
    TelemetryDelivery,
)


class TelemetryConfigurationError(RuntimeError):
    pass


def canonical_event_bytes(event: TelemetryCallbackEvent) -> bytes:
    return json.dumps(
        event.model_dump(mode="json"),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def sign_payload(payload: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(payload: bytes, signature: str, secret: str) -> bool:
    expected = sign_payload(payload, secret)
    return hmac.compare_digest(signature, expected)


def validate_callback_url(url: str, allowed_hosts: list[str]) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TelemetryConfigurationError("telemetry callback URL must be http(s)")
    hostname = parsed.hostname.lower()
    if hostname in {host.lower() for host in allowed_hosts}:
        return
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise TelemetryConfigurationError("telemetry callback host is not allowlisted") from exc
    if not address.is_private and not address.is_loopback:
        raise TelemetryConfigurationError("public telemetry callback host is forbidden")


class NTShieldTelemetryClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        self.transport = transport
        if settings.telemetry_callback_url:
            validate_callback_url(
                settings.telemetry_callback_url,
                settings.telemetry_allowed_hosts,
            )

    def build_execution_event(
        self,
        campaign_id: str,
        request: CampaignRequest,
        result: ExecutionResult,
    ) -> TelemetryCallbackEvent:
        return TelemetryCallbackEvent(
            event_id=f"evt_{uuid4().hex}",
            tenant_id=request.tenant_id,
            campaign_id=campaign_id,
            source="ntshield-redteam",
            event_type="redteam.execution.result",
            severity="info" if result.status in {"simulated", "executed", "queued"} else "medium",
            observed_at=datetime.now(UTC),
            target_ip=request.target_ip,
            correlation_id=campaign_id,
            payload={
                "scenario_id": request.scenario_id,
                "dry_run": request.dry_run,
                "status": result.status,
                "evidence": result.evidence,
            },
        )

    async def publish_execution(
        self,
        campaign_id: str,
        request: CampaignRequest,
        result: ExecutionResult,
    ) -> tuple[TelemetryCallbackEvent, TelemetryDelivery]:
        event = self.build_execution_event(campaign_id, request, result)
        if not self.settings.telemetry_callback_url:
            return event, TelemetryDelivery(
                status="disabled",
                event_id=event.event_id,
                reason="callback URL is not configured",
            )

        payload = canonical_event_bytes(event)
        signature = sign_payload(payload, self.settings.telemetry_hmac_secret)
        try:
            async with httpx.AsyncClient(
                timeout=self.settings.http_timeout_seconds,
                transport=self.transport,
            ) as client:
                response = await client.post(
                    self.settings.telemetry_callback_url,
                    content=payload,
                    headers={
                        "Content-Type": "application/json",
                        "X-NTShield-Event-ID": event.event_id,
                        "X-NTShield-Signature": signature,
                    },
                )
                response.raise_for_status()
            return event, TelemetryDelivery(
                status="delivered",
                event_id=event.event_id,
                status_code=response.status_code,
            )
        except httpx.HTTPError as exc:
            status_code = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
            return event, TelemetryDelivery(
                status="failed",
                event_id=event.event_id,
                status_code=status_code,
                reason=type(exc).__name__,
            )
