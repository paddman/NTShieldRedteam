from __future__ import annotations

import asyncio
from collections.abc import Callable

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_orchestrator import ScanOrchestrator
from ntshield_redteam.scan_profiles import get_scan_profile
from ntshield_redteam.scanner import RequestBudget, SafeScanner, _url
from ntshield_redteam.schemas import ScanLevel, ScanRequest, ScanStatus


async def test_request_budget_never_exceeds_maximum() -> None:
    budget = RequestBudget(2)
    results = await asyncio.gather(*(budget.consume() for _ in range(5)))

    assert results.count(True) == 2
    assert results.count(False) == 3
    assert budget.used == 2


def test_ipv6_url_is_bracketed() -> None:
    assert _url("2001:db8::10", 8443, "https", "/") == "https://[2001:db8::10]:8443/"


async def test_dry_run_performs_no_network_activity(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    orchestrator = ScanOrchestrator(settings)
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="127.0.0.1",
        level=ScanLevel.QUICK,
        ports=[1],
        dry_run=True,
    )
    profile, ports, plan = orchestrator._build_plan(request)
    scanner = SafeScanner(settings)

    async def should_not_run(**_kwargs):
        raise AssertionError("network discovery was called during dry-run")

    scanner._discover_ports = should_not_run  # type: ignore[method-assign]
    result = await scanner.execute(
        scan_id="scan_0123456789ab",
        request=request,
        profile=profile,
        ports=ports,
        plan=plan,
    )

    assert result.status == ScanStatus.PLANNED
    assert result.scanned_port_count == 0
    assert result.request_count == 0


async def test_level1_enrichment_is_tcp_metadata_only(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    scanner = SafeScanner(settings)
    profile = get_scan_profile(ScanLevel.QUICK)
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="127.0.0.1",
        level=ScanLevel.QUICK,
        ports=[443],
        dry_run=False,
    )
    _, _, plan = ScanOrchestrator(settings)._build_plan(request)
    budget = RequestBudget(plan.request_budget)

    async def forbidden(**_kwargs):
        raise AssertionError("Level 1 attempted application-layer probing")

    scanner._read_passive_banner = forbidden  # type: ignore[method-assign]
    scanner._probe_tls = forbidden  # type: ignore[method-assign]
    scanner._probe_http_root = forbidden  # type: ignore[method-assign]

    observation = await scanner._enrich_port(
        client=None,  # type: ignore[arg-type]
        scan_id="scan_0123456789ab",
        target_ip="127.0.0.1",
        port=443,
        latency_ms=1.2,
        profile=profile,
        plan=plan,
        budget=budget,
        deadline=asyncio.get_running_loop().time() + 1,
    )

    assert observation.port == 443
    assert observation.service_hint == "https"
    assert observation.http == {}
    assert observation.tls == {}
    assert budget.used == 0


async def test_scanner_detects_a_local_open_tcp_port(
    make_settings: Callable[..., Settings],
) -> None:
    async def close_connection(
        _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(close_connection, "127.0.0.1", 0)
    try:
        socket = server.sockets[0]
        port = int(socket.getsockname()[1])
        settings = make_settings(scan_concurrency_cap=4)
        request = ScanRequest(
            tenant_id="demo-tenant",
            target_ip="127.0.0.1",
            level=ScanLevel.QUICK,
            ports=[port],
            dry_run=False,
        )
        profile, ports, plan = ScanOrchestrator(settings)._build_plan(request)
        result = await SafeScanner(settings).execute(
            scan_id="scan_0123456789ab",
            request=request,
            profile=profile,
            ports=ports,
            plan=plan,
        )
    finally:
        server.close()
        await server.wait_closed()

    assert result.status == ScanStatus.COMPLETED
    assert result.scanned_port_count == 1
    assert result.open_ports == [port]
    assert result.services[0].port == port
    assert result.request_count == 0


async def test_kill_switch_aborts_scanner_before_connecting(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(kill_switch=True)
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="127.0.0.1",
        level=ScanLevel.QUICK,
        ports=[1, 2, 3],
        dry_run=False,
    )
    profile, ports, plan = ScanOrchestrator(settings)._build_plan(request)
    result = await SafeScanner(settings).execute(
        scan_id="scan_0123456789ab",
        request=request,
        profile=profile,
        ports=ports,
        plan=plan,
    )

    assert result.status == ScanStatus.ABORTED
    assert result.scanned_port_count == 0
    assert result.kill_switch_triggered is True
