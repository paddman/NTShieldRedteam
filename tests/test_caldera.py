import json

import httpx
import pytest

from ntshield_redteam.caldera import CalderaClient, CalderaConfigurationError
from ntshield_redteam.config import Settings


def settings(**overrides) -> Settings:
    values = {
        "caldera_enabled": True,
        "caldera_base_url": "http://caldera:8888/api/v2",
        "caldera_api_key": "red-key",
        "caldera_allowed_hosts": ["caldera"],
        "caldera_profiles": {
            "discovery": {
                "adversary_id": "adv-demo",
                "planner_id": "atomic",
                "source_id": "basic",
                "group": "ntshield-demo",
                "target_cidrs": ["10.77.0.0/16"],
            }
        },
        "llm_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


def test_builds_operation_from_allowlisted_profile_only() -> None:
    payload = CalderaClient(settings()).build_operation_payload(
        "cmp_12345678", "caldera-discovery-emulation", "discovery", "10.77.1.2"
    )
    assert payload["adversary"] == {"adversary_id": "adv-demo"}
    assert payload["planner"] == {"id": "atomic"}
    assert payload["source"] == {"id": "basic"}
    assert "command" not in json.dumps(payload).lower()
    assert "ability" not in json.dumps(payload).lower()


def test_rejects_unknown_profile() -> None:
    with pytest.raises(CalderaConfigurationError):
        CalderaClient(settings()).build_operation_payload(
            "cmp_123", "scenario", "unknown", "10.77.1.2"
        )


def test_rejects_target_outside_profile_cidrs() -> None:
    with pytest.raises(CalderaConfigurationError):
        CalderaClient(settings()).build_operation_payload(
            "cmp_123", "scenario", "discovery", "192.168.1.10"
        )


def test_rejects_public_caldera_host() -> None:
    with pytest.raises(CalderaConfigurationError):
        CalderaClient(
            settings(
                caldera_base_url="https://8.8.8.8/api/v2",
                caldera_allowed_hosts=[],
            )
        )


@pytest.mark.asyncio
async def test_create_operation_uses_v2_operations_endpoint_and_key_header() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/operations"
        assert request.headers["KEY"] == "red-key"
        body = json.loads(request.content)
        assert body["adversary"]["adversary_id"] == "adv-demo"
        return httpx.Response(200, json={"id": "op-123", "state": "running"})

    client = CalderaClient(settings(), transport=httpx.MockTransport(handler))
    operation = await client.create_operation(
        "cmp_12345678",
        "caldera-discovery-emulation",
        "discovery",
        target_ip="10.77.1.2",
        dry_run=False,
    )
    assert operation.operation_id == "op-123"
    assert operation.status == "running"
