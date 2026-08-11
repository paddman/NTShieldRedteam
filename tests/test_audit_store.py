from __future__ import annotations

import json
from collections.abc import Callable

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_orchestrator import ScanOrchestrator
from ntshield_redteam.schemas import ScanLevel, ScanRequest, ScanStatus


async def test_scan_result_is_persisted_and_audit_chain_verifies(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    orchestrator = ScanOrchestrator(settings)
    result = await orchestrator.run(
        ScanRequest(
            tenant_id="demo-tenant",
            operator_id="operator-1",
            target_ip="127.0.0.1",
            level=ScanLevel.DEEP,
            dry_run=True,
            approval_code="must-not-be-persisted",
        )
    )

    restored = await orchestrator.store.get(result.scan_id)
    summaries = await orchestrator.store.list_summaries(tenant_id="demo-tenant")
    verification = await orchestrator.audit.verify()

    assert restored is not None
    assert restored.scan_id == result.scan_id
    assert restored.execution.status == ScanStatus.PLANNED
    assert summaries[0].scan_id == result.scan_id
    assert verification.valid is True
    assert verification.record_count == 1

    stored_text = (settings.scan_store_dir / f"{result.scan_id}.json").read_text()
    audit_text = settings.audit_path.read_text()
    assert "must-not-be-persisted" not in stored_text
    assert "must-not-be-persisted" not in audit_text


async def test_audit_verification_detects_tampering(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    orchestrator = ScanOrchestrator(settings)
    await orchestrator.audit.append("scan_result", {"scan_id": "scan_0123456789ab"})
    await orchestrator.audit.append("scan_result", {"scan_id": "scan_abcdef012345"})

    lines = settings.audit_path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["event"]["data"]["scan_id"] = "scan_tampered0000"
    lines[0] = json.dumps(first, separators=(",", ":"), sort_keys=True)
    settings.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    verification = await orchestrator.audit.verify()
    assert verification.valid is False
    assert verification.error_line == 1
    assert "HMAC" in (verification.reason or "")


async def test_store_rejects_invalid_scan_identifier(
    make_settings: Callable[..., Settings],
) -> None:
    orchestrator = ScanOrchestrator(make_settings())
    assert await orchestrator.store.get("../../etc/passwd") is None
