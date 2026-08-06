import json

import httpx
import pytest

from ntshield_redteam.caldera import CalderaClient
from ntshield_redteam.config import Settings


def settings(**overrides) -> Settings:
    values = {
        "caldera_enabled": True,
        "caldera_base_url": "http://caldera:8888/api/v2",
        "caldera_api_key": "red-key",
        "caldera_allowed_hosts": ["caldera"],
        "caldera_poll_interval_seconds": 0.1,
        "llm_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.asyncio
async def test_poll_operation_waits_through_cleanup_until_finished() -> None:
    states = iter(["running", "cleanup", "finished"])

    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/operations/op-123"
        assert request.headers["KEY"] == "red-key"
        return httpx.Response(200, json={"id": "op-123", "state": next(states)})

    client = CalderaClient(settings(), transport=httpx.MockTransport(handler))
    result = await client.poll_operation(
        "op-123",
        wait_for_terminal=True,
        timeout_seconds=1,
        poll_interval_seconds=0.001,
    )
    assert result.snapshot.state == "finished"
    assert result.snapshot.terminal is True
    assert result.poll_count == 3
    assert result.timed_out is False


@pytest.mark.asyncio
async def test_poll_once_does_not_wait() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": "op-123", "state": "running"})

    client = CalderaClient(settings(), transport=httpx.MockTransport(handler))
    result = await client.poll_operation(
        "op-123",
        wait_for_terminal=False,
        timeout_seconds=1,
        poll_interval_seconds=0.001,
    )
    assert result.snapshot.state == "running"
    assert result.poll_count == 1


@pytest.mark.asyncio
async def test_report_request_disables_agent_output() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v2/operations/op-123/report"
        assert json.loads(request.content) == {"enable_agent_output": False}
        return httpx.Response(200, json={"name": "demo", "steps": {}})

    client = CalderaClient(settings(), transport=httpx.MockTransport(handler))
    report = await client.get_operation_report("op-123")
    assert report["name"] == "demo"


@pytest.mark.asyncio
async def test_read_only_links_and_ability_endpoints() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/links"):
            return httpx.Response(200, json=[{"id": "l1", "cleanup": 1, "status": 0}])
        return httpx.Response(
            200,
            json={"ability_id": "a1", "technique_id": "T1087", "tactic": "discovery"},
        )

    client = CalderaClient(settings(), transport=httpx.MockTransport(handler))
    links = await client.get_operation_links("op-123")
    ability = await client.get_ability("a1")
    assert links[0]["cleanup"] == 1
    assert ability["technique_id"] == "T1087"
