from __future__ import annotations

from collections.abc import Callable

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_orchestrator import ScanOrchestrator
from ntshield_redteam.scan_profiles import SCAN_PROFILES, list_scan_profiles
from ntshield_redteam.schemas import ScanLevel, ScanRequest


def test_profile_port_counts_increase_by_level() -> None:
    counts = [SCAN_PROFILES[level].port_count for level in ScanLevel]
    assert counts == sorted(counts)
    assert counts[0] == 27
    assert counts[-1] == 65_535


def test_level5_is_reported_disabled_when_server_flag_is_off() -> None:
    profiles = list_scan_profiles(
        max_scan_level=5,
        enable_validation=True,
        enable_level5=False,
    )
    level5 = next(profile for profile in profiles if profile.level == ScanLevel.FULL_SURFACE)
    assert level5.enabled_by_default is False
    assert level5.port_count == 65_535


def test_preview_returns_effective_caps(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(
        scan_concurrency_cap=40,
        scan_duration_cap_seconds=30,
        scan_request_budget_cap=10,
    )
    orchestrator = ScanOrchestrator(settings)
    preview = orchestrator.preview(
        ScanRequest(
            tenant_id="demo-tenant",
            target_ip="10.77.1.10",
            level=ScanLevel.DEEP,
            dry_run=True,
        )
    )
    assert preview.plan.max_concurrency == 40
    assert preview.plan.max_duration_seconds == 30
    assert preview.plan.request_budget == 10
    assert preview.plan.network_activity is False
    assert preview.policy.allowed is True


def test_custom_ports_are_normalized_and_digest_is_deterministic(
    make_settings: Callable[..., Settings],
) -> None:
    orchestrator = ScanOrchestrator(make_settings())
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="10.77.1.10",
        level=ScanLevel.STANDARD,
        ports=[443, 22, 443, 80],
        dry_run=True,
    )
    first = orchestrator.preview(request)
    second = orchestrator.preview(request)
    assert request.ports == [22, 80, 443]
    assert first.plan.port_count == 3
    assert first.plan.port_sample == [22, 80, 443]
    assert first.plan.custom_ports is True
    assert first.plan.port_digest_sha256 == second.plan.port_digest_sha256
