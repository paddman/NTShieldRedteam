import asyncio

import pytest

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_profiles import ScanProfileDefinition
from ntshield_redteam.scanner import SafeScanner
from ntshield_redteam.schemas import (
    Risk,
    ScanModule,
    ScanProfileName,
    ScanRequest,
    ScanStatus,
)


def settings(**overrides) -> Settings:
    defaults = {
        "env": "lab",
        "allowed_cidrs": ["127.0.0.0/8"],
        "allow_loopback_targets": True,
        "approval_secret": "secret",
        "llm_enabled": False,
        "scan_audit_enabled": False,
        "scan_max_concurrency": 8,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.asyncio
async def test_dry_run_sends_no_network_operations() -> None:
    scanner = SafeScanner(settings())
    result = await scanner.run(
        ScanRequest(
            tenant_id="demo",
            target_ip="127.0.0.1",
            profile=ScanProfileName.STANDARD,
            dry_run=True,
        )
    )
    assert result.status == ScanStatus.SIMULATED
    assert result.summary.network_operations == 0
    assert all(module.status.value in {"completed", "planned"} for module in result.modules)


@pytest.mark.asyncio
async def test_live_tcp_scan_detects_local_open_port(monkeypatch) -> None:
    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"SSH-2.0-NTShield-Test\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    profile = ScanProfileDefinition(
        name=ScanProfileName.QUICK,
        level=1,
        title="test",
        description="test",
        risk=Risk.LOW,
        requires_approval=False,
        requires_exhaustive_enable=False,
        port_ranges=(),
        extra_ports=(port,),
        modules=(
            ScanModule.SCOPE_VALIDATION,
            ScanModule.TCP_CONNECT,
            ScanModule.SERVICE_BANNER,
        ),
        concurrency=2,
        connect_timeout_seconds=1.0,
        max_followup_ports=2,
    )
    monkeypatch.setattr("ntshield_redteam.scanner.get_scan_profile", lambda _: profile)

    try:
        result = await SafeScanner(settings()).run(
            ScanRequest(
                tenant_id="demo",
                target_ip="127.0.0.1",
                profile=ScanProfileName.QUICK,
                dry_run=False,
                authorized=True,
                authorization_ref="TEST-001",
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    assert result.status == ScanStatus.COMPLETED
    assert port in result.summary.open_ports
    assert result.summary.network_operations >= 2
    assert any(finding.title == "Open TCP port" for finding in result.findings)
    assert any(finding.title == "Service banner exposed" for finding in result.findings)
