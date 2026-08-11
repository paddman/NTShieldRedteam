from ntshield_redteam.config import Settings
from ntshield_redteam.policy import PolicyEngine
from ntshield_redteam.scan_profiles import get_scan_profile
from ntshield_redteam.schemas import ScanProfileName, ScanRequest


def settings(**overrides) -> Settings:
    defaults = {
        "env": "lab",
        "allowed_cidrs": ["10.77.0.0/16"],
        "approval_secret": "secret",
        "llm_enabled": False,
        "scan_audit_enabled": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def request(profile: ScanProfileName, **overrides) -> ScanRequest:
    values = {
        "tenant_id": "demo",
        "target_ip": "10.77.2.3",
        "profile": profile,
        "dry_run": True,
    }
    values.update(overrides)
    return ScanRequest(**values)


def evaluate(engine: PolicyEngine, scan_request: ScanRequest):
    return engine.evaluate_scan(scan_request, get_scan_profile(scan_request.profile))


def test_deep_dry_run_is_allowed_without_approval() -> None:
    decision = evaluate(PolicyEngine(settings()), request(ScanProfileName.DEEP))
    assert decision.allowed is True
    assert decision.requires_approval is True
    assert "no network packets" in decision.reason


def test_live_scan_requires_explicit_authorization() -> None:
    decision = evaluate(
        PolicyEngine(settings()),
        request(ScanProfileName.QUICK, dry_run=False),
    )
    assert decision.allowed is False
    assert "authorized=true" in decision.reason


def test_deep_live_scan_requires_reference_and_approval() -> None:
    engine = PolicyEngine(settings())
    missing_reference = evaluate(
        engine,
        request(ScanProfileName.DEEP, dry_run=False, authorized=True),
    )
    missing_approval = evaluate(
        engine,
        request(
            ScanProfileName.DEEP,
            dry_run=False,
            authorized=True,
            authorization_ref="CHG-2026-001",
        ),
    )
    allowed = evaluate(
        engine,
        request(
            ScanProfileName.DEEP,
            dry_run=False,
            authorized=True,
            authorization_ref="CHG-2026-001",
            approval_code="secret",
        ),
    )
    assert missing_reference.allowed is False
    assert "authorization_ref" in missing_reference.reason
    assert missing_approval.allowed is False
    assert "approval" in missing_approval.reason
    assert allowed.allowed is True


def test_exhaustive_live_scan_is_disabled_by_default() -> None:
    scan_request = request(
        ScanProfileName.EXHAUSTIVE,
        dry_run=False,
        authorized=True,
        authorization_ref="CHG-2026-002",
        approval_code="secret",
    )
    denied = evaluate(PolicyEngine(settings()), scan_request)
    allowed = evaluate(
        PolicyEngine(settings(scan_enable_exhaustive=True)),
        scan_request,
    )
    assert denied.allowed is False
    assert "disabled" in denied.reason
    assert allowed.allowed is True


def test_scan_policy_blocks_public_target() -> None:
    decision = evaluate(
        PolicyEngine(settings(allowed_cidrs=["0.0.0.0/0"])),
        request(ScanProfileName.QUICK, target_ip="8.8.8.8"),
    )
    assert decision.allowed is False
    assert "public" in decision.reason
