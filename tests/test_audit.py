import pytest

from ntshield_redteam.config import Settings
from ntshield_redteam.scanner import SafeScanner
from ntshield_redteam.schemas import ScanProfileName, ScanRequest


@pytest.mark.asyncio
async def test_audit_never_writes_approval_code(tmp_path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    settings = Settings(
        env="lab",
        allowed_cidrs=["10.77.0.0/16"],
        approval_secret="super-secret-approval",
        llm_enabled=False,
        scan_audit_enabled=True,
        scan_audit_path=str(audit_path),
    )
    await SafeScanner(settings).run(
        ScanRequest(
            tenant_id="demo",
            target_ip="10.77.1.20",
            profile=ScanProfileName.DEEP,
            dry_run=True,
            approval_code="super-secret-approval",
        )
    )

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "super-secret-approval" not in audit_text
    assert "scan.requested" in audit_text
    assert "scan.finished" in audit_text
