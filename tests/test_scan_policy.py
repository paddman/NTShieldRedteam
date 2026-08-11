from __future__ import annotations

from collections.abc import Callable

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_orchestrator import ScanOrchestrator
from ntshield_redteam.schemas import ScanLevel, ScanRequest


def preview(make_settings: Callable[..., Settings], **request_overrides):
    request_data = {
        "tenant_id": "demo-tenant",
        "operator_id": "operator-1",
        "target_ip": "10.77.1.10",
        "level": ScanLevel.QUICK,
        "dry_run": True,
    }
    request_data.update(request_overrides)
    request = ScanRequest(**request_data)
    return ScanOrchestrator(make_settings()).preview(request)


def test_public_target_is_blocked(make_settings: Callable[..., Settings]) -> None:
    result = preview(make_settings, target_ip="8.8.8.8")
    assert result.policy.allowed is False
    assert result.policy.code == "public_target_forbidden"


def test_deep_active_scan_requires_approval(make_settings: Callable[..., Settings]) -> None:
    result = preview(make_settings, level=ScanLevel.DEEP, dry_run=False)
    assert result.policy.allowed is False
    assert result.policy.code == "approval_required"


def test_deep_dry_run_is_allowed_without_approval(make_settings: Callable[..., Settings]) -> None:
    result = preview(make_settings, level=ScanLevel.DEEP, dry_run=True)
    assert result.policy.allowed is True
    assert result.policy.code == "dry_run_allowed"
    assert result.policy.requires_approval is True


def test_level4_requires_authorization_reference(make_settings: Callable[..., Settings]) -> None:
    result = preview(
        make_settings,
        level=ScanLevel.VALIDATION,
        dry_run=False,
        approval_code="approval-secret",
    )
    assert result.policy.allowed is False
    assert result.policy.code == "authorization_reference_required"


def test_level4_valid_controls_are_allowed(make_settings: Callable[..., Settings]) -> None:
    result = preview(
        make_settings,
        level=ScanLevel.VALIDATION,
        dry_run=False,
        approval_code="approval-secret",
        authorization_ref="CHG-2026-001",
    )
    assert result.policy.allowed is True
    assert result.policy.code == "scan_allowed"


def test_level5_disabled_by_server_flag(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(enable_level5=False)
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="10.77.1.10",
        level=ScanLevel.FULL_SURFACE,
        dry_run=False,
        approval_code="approval-secret",
        authorization_ref="ROE-2026-001",
        level5_acknowledgement="AUTHORIZED_LAB_FULL_SCAN",
    )
    result = ScanOrchestrator(settings).preview(request)
    assert result.policy.allowed is False
    assert result.policy.code == "level5_disabled"


def test_level5_requires_exact_acknowledgement(make_settings: Callable[..., Settings]) -> None:
    result = preview(
        make_settings,
        level=ScanLevel.FULL_SURFACE,
        dry_run=False,
        approval_code="approval-secret",
        authorization_ref="ROE-2026-001",
    )
    assert result.policy.allowed is False
    assert result.policy.code == "level5_acknowledgement_required"


def test_level5_valid_controls_are_allowed(make_settings: Callable[..., Settings]) -> None:
    result = preview(
        make_settings,
        level=ScanLevel.FULL_SURFACE,
        dry_run=False,
        approval_code="approval-secret",
        authorization_ref="ROE-2026-001",
        level5_acknowledgement="AUTHORIZED_LAB_FULL_SCAN",
    )
    assert result.policy.allowed is True


def test_custom_port_budget_is_enforced(make_settings: Callable[..., Settings]) -> None:
    result = preview(
        make_settings,
        level=ScanLevel.QUICK,
        ports=list(range(1, 34)),
    )
    assert result.policy.allowed is False
    assert result.policy.code == "custom_port_budget_exceeded"


def test_scan_level_ceiling_is_enforced(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings(max_scan_level=2)
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="10.77.1.10",
        level=ScanLevel.DEEP,
        dry_run=True,
    )
    result = ScanOrchestrator(settings).preview(request)
    assert result.policy.allowed is False
    assert result.policy.code == "scan_level_above_configured_maximum"


def test_active_scan_rejects_shipped_placeholder_secrets(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(
        api_key="replace-with-a-long-random-api-key",
        approval_secret="replace-with-a-separate-approval-secret",
        audit_signing_key="replace-with-a-separate-audit-signing-key",
    )
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="10.77.1.10",
        level=ScanLevel.STANDARD,
        dry_run=False,
    )
    result = ScanOrchestrator(settings).preview(request)
    assert result.policy.allowed is False
    assert result.policy.code == "insecure_control_secrets"


def test_dry_run_still_works_while_secrets_are_being_configured(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(
        api_key="change-me",
        approval_secret="change-me-too",
        audit_signing_key="change-me-audit-signing-key",
    )
    request = ScanRequest(
        tenant_id="demo-tenant",
        target_ip="10.77.1.10",
        level=ScanLevel.STANDARD,
        dry_run=True,
    )
    result = ScanOrchestrator(settings).preview(request)
    assert result.policy.allowed is True
    assert result.policy.code == "dry_run_allowed"
