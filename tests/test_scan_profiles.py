from ntshield_redteam.scan_profiles import get_scan_profile
from ntshield_redteam.schemas import ScanModule, ScanProfileName


def test_profile_port_counts_increase_by_level() -> None:
    counts = [
        get_scan_profile(profile).port_count
        for profile in (
            ScanProfileName.PASSIVE,
            ScanProfileName.QUICK,
            ScanProfileName.STANDARD,
            ScanProfileName.DEEP,
            ScanProfileName.EXHAUSTIVE,
        )
    ]
    assert counts == sorted(counts)
    assert counts[0] == 0
    assert counts[-1] == 65535
    assert len(set(counts)) == len(counts)


def test_standard_and_deep_modules_expand_coverage() -> None:
    standard = get_scan_profile(ScanProfileName.STANDARD)
    deep = get_scan_profile(ScanProfileName.DEEP)
    assert ScanModule.TLS_INSPECTION in standard.modules
    assert ScanModule.HTTP_METHODS not in standard.modules
    assert ScanModule.HTTP_METHODS in deep.modules
    assert ScanModule.WEB_PATHS in deep.modules
    assert deep.requires_approval is True


def test_plan_respects_global_concurrency_cap() -> None:
    exhaustive = get_scan_profile(ScanProfileName.EXHAUSTIVE)
    plan = exhaustive.to_plan(concurrency_cap=32)
    assert plan.concurrency == 32
    assert plan.estimated_network_operations > plan.port_count
    assert any("disabled" in warning.lower() for warning in plan.warnings)
