from datetime import UTC, datetime

import httpx
import pytest

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import TelemetryCallbackEvent
from ntshield_redteam.telemetry import (
    NTShieldTelemetryClient,
    TelemetryConfigurationError,
    canonical_event_bytes,
    sign_payload,
    verify_signature,
)


def event() -> TelemetryCallbackEvent:
    return TelemetryCallbackEvent(
        event_id="evt_test",
        tenant_id="demo-tenant",
        campaign_id="cmp_12345678",
        source="ntshield",
        event_type="incident.detected",
        severity="high",
        observed_at=datetime.now(UTC),
        target_ip="10.77.1.2",
        payload={"incident_id": "inc-1"},
    )


def test_hmac_signature_round_trip_and_tamper_detection() -> None:
    payload = canonical_event_bytes(event())
    signature = sign_payload(payload, "secret")
    assert verify_signature(payload, signature, "secret") is True
    assert verify_signature(payload + b"x", signature, "secret") is False


@pytest.mark.asyncio
async def test_disabled_callback_returns_event_for_local_audit() -> None:
    client = NTShieldTelemetryClient(
        Settings(telemetry_callback_url=None, telemetry_hmac_secret="secret", llm_enabled=False)
    )
    from ntshield_redteam.schemas import CampaignRequest, ExecutionResult

    created, delivery = await client.publish_execution(
        "cmp_12345678",
        CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="auth-failure-sim",
            target_ip="10.77.1.2",
        ),
        ExecutionResult(
            status="simulated",
            action_id="auth-failure-sim",
            target_ip="10.77.1.2",
        ),
    )
    assert created.campaign_id == "cmp_12345678"
    assert delivery.status == "disabled"


def test_rejects_public_callback_host() -> None:
    with pytest.raises(TelemetryConfigurationError):
        NTShieldTelemetryClient(
            Settings(
                telemetry_callback_url="https://8.8.8.8/telemetry",
                telemetry_allowed_hosts=[],
                llm_enabled=False,
            )
        )


@pytest.mark.asyncio
async def test_delivery_signs_exact_body() -> None:
    seen: dict[str, object] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = request.content
        seen["signature"] = request.headers["X-NTShield-Signature"]
        return httpx.Response(202)

    client = NTShieldTelemetryClient(
        Settings(
            telemetry_callback_url="http://ntshield:8090/v1/redteam/events",
            telemetry_allowed_hosts=["ntshield"],
            telemetry_hmac_secret="secret",
            llm_enabled=False,
        ),
        transport=httpx.MockTransport(handler),
    )
    from ntshield_redteam.schemas import CampaignRequest, ExecutionResult

    _, delivery = await client.publish_execution(
        "cmp_12345678",
        CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="auth-failure-sim",
            target_ip="10.77.1.2",
        ),
        ExecutionResult(
            status="executed",
            action_id="auth-failure-sim",
            target_ip="10.77.1.2",
        ),
    )
    assert delivery.status == "delivered"
    assert verify_signature(seen["body"], seen["signature"], "secret") is True
