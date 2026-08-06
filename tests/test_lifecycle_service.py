from datetime import UTC, datetime

import pytest

from ntshield_redteam.caldera import (
    CalderaOperationSnapshot,
    CalderaPollResult,
)
from ntshield_redteam.config import Settings
from ntshield_redteam.lifecycle import OperationLifecycleService
from ntshield_redteam.schemas import (
    CampaignRecordResponse,
    EvidenceResponse,
    OperationRecordResponse,
    OperationSyncRequest,
)


class FakeStore:
    def __init__(self) -> None:
        now = datetime.now(UTC)
        self.campaign = CampaignRecordResponse(
            campaign_id="cmp_12345678",
            tenant_id="demo-tenant",
            scenario_id="caldera-discovery-emulation",
            target_ip="10.77.1.2",
            status="queued",
            created_at=now,
        )
        self.operation = OperationRecordResponse(
            id=1,
            campaign_id="cmp_12345678",
            tenant_id="demo-tenant",
            provider="caldera",
            external_id="op-123",
            status="queued",
            request_payload={},
            response_payload={},
            created_at=now,
            updated_at=now,
        )
        self.evidence: dict[tuple[str, str], EvidenceResponse] = {}
        self.coverage = None
        self.finalized = False
        self.lifecycle_updates: list[dict] = []

    async def get_campaign(self, campaign_id, tenant_id):
        return self.campaign if tenant_id == "demo-tenant" else None

    async def get_latest_operation(self, campaign_id, tenant_id, provider):
        return self.operation

    async def record_operation_poll(self, *args, **kwargs):
        return None

    async def record_evidence_once(self, campaign_id, tenant_id, kind, payload):
        key = (kind, str(payload))
        if key in self.evidence:
            return self.evidence[key], False
        record = EvidenceResponse(
            evidence_id=f"evd_{len(self.evidence)+1}",
            campaign_id=campaign_id,
            tenant_id=tenant_id,
            kind=kind,
            sha256="0" * 64,
            payload=payload,
            created_at=datetime.now(UTC),
        )
        self.evidence[key] = record
        return record, True

    async def update_campaign_lifecycle(self, *args, **kwargs):
        self.lifecycle_updates.append(kwargs)

    async def get_mitre_coverage(self, *args):
        return self.coverage

    async def replace_mitre_coverage(self, coverage):
        self.coverage = coverage

    async def finalize_operation(self, *args, **kwargs):
        self.finalized = True


class FakeCaldera:
    def __init__(self, state: str) -> None:
        self.state = state
        self.last_timeout = None

    async def poll_operation(self, operation_id, **kwargs):
        self.last_timeout = kwargs["timeout_seconds"]
        return CalderaPollResult(
            snapshot=CalderaOperationSnapshot(
                operation_id=operation_id,
                state=self.state,
                payload={"id": operation_id, "state": self.state},
            ),
            poll_count=2,
            timed_out=False,
        )

    async def get_operation_report(self, operation_id):
        return {
            "name": "demo",
            "adversary": {"atomic_ordering": ["ability-1"]},
            "steps": {
                "agent-1": {
                    "steps": [
                        {
                            "ability_id": "ability-1",
                            "status": 0,
                            "run": "done",
                            "command": "do-not-store",
                            "attack": {
                                "technique_id": "T1087",
                                "technique_name": "Account Discovery",
                                "tactic": "discovery",
                            },
                        }
                    ]
                }
            },
        }

    async def get_operation_links(self, operation_id):
        return [{"id": "cleanup-1", "cleanup": 1, "status": 0, "finish": "done"}]

    async def get_ability(self, ability_id):
        return {
            "ability_id": ability_id,
            "technique_id": "T1087",
            "technique_name": "Account Discovery",
            "tactic": "discovery",
        }


@pytest.mark.asyncio
async def test_nonterminal_sync_only_records_snapshot() -> None:
    store = FakeStore()
    caldera = FakeCaldera("running")
    service = OperationLifecycleService(Settings(llm_enabled=False), store, caldera)
    result = await service.sync(
        "cmp_12345678", "demo-tenant", OperationSyncRequest(wait_for_terminal=False)
    )
    assert result.terminal is False
    assert result.cleanup.status == "pending"
    assert store.finalized is False


@pytest.mark.asyncio
async def test_terminal_sync_imports_report_cleanup_and_coverage() -> None:
    store = FakeStore()
    caldera = FakeCaldera("finished")
    settings = Settings(
        llm_enabled=False,
        caldera_poll_timeout_seconds=120,
        caldera_poll_max_timeout_seconds=30,
    )
    service = OperationLifecycleService(settings, store, caldera)
    result = await service.sync(
        "cmp_12345678",
        "demo-tenant",
        OperationSyncRequest(wait_for_terminal=True, timeout_seconds=90),
    )
    assert caldera.last_timeout == 30
    assert result.terminal is True
    assert result.final_report_imported is True
    assert result.cleanup.status == "passed"
    assert result.mitre_coverage is not None
    assert result.mitre_coverage.summary.coverage_percent == 100
    assert store.finalized is True
    report = next(
        record for (kind, _), record in store.evidence.items() if kind == "caldera-final-report"
    )
    assert "do-not-store" not in str(report.payload)
