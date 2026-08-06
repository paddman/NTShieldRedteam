import os
from datetime import UTC, datetime

import pytest

from ntshield_redteam.config import Settings
from ntshield_redteam.models import Base
from ntshield_redteam.schemas import (
    CampaignRequest,
    CleanupVerification,
    MitreCoverageResponse,
    MitreCoverageSummary,
    MitreTechniqueCoverage,
)
from ntshield_redteam.storage import PostgresAuditStore


@pytest.mark.asyncio
async def test_postgres_campaign_lifecycle_and_coverage_round_trip() -> None:
    database_url = os.getenv("NTSHIELD_TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("NTSHIELD_TEST_DATABASE_URL is not configured")

    store = PostgresAuditStore(
        Settings(database_url=database_url, database_auto_create=False, llm_enabled=False)
    )
    async with store.engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)

    try:
        request = CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="caldera-discovery-emulation",
            target_ip="10.77.1.2",
            requested_by="ci",
        )
        campaign_id = "cmp_postgres_test"
        await store.create_campaign(campaign_id, request)
        await store.record_operation(
            campaign_id,
            "demo-tenant",
            "caldera",
            "queued",
            {"profile": "discovery"},
            {"state": "running"},
            external_id="op-postgres-test",
        )
        operation = await store.get_latest_operation(campaign_id, "demo-tenant", "caldera")
        assert operation is not None
        await store.record_operation_poll(
            operation.id,
            campaign_id,
            "demo-tenant",
            "finished",
            {"id": "op-postgres-test", "state": "finished"},
            poll_count=3,
            terminal=True,
        )

        evidence1, inserted1 = await store.record_evidence_once(
            campaign_id,
            "demo-tenant",
            "caldera-final-report",
            {"name": "sanitized"},
        )
        evidence2, inserted2 = await store.record_evidence_once(
            campaign_id,
            "demo-tenant",
            "caldera-final-report",
            {"name": "sanitized"},
        )
        assert inserted1 is True
        assert inserted2 is False
        assert evidence1.evidence_id == evidence2.evidence_id

        coverage = MitreCoverageResponse(
            campaign_id=campaign_id,
            tenant_id="demo-tenant",
            generated_at=datetime.now(UTC),
            summary=MitreCoverageSummary(
                planned_techniques=1,
                attempted_techniques=1,
                covered_techniques=1,
                coverage_percent=100,
                attempted_percent=100,
            ),
            techniques=[
                MitreTechniqueCoverage(
                    technique_id="T1087",
                    technique_name="Account Discovery",
                    tactics=["discovery"],
                    planned_abilities=1,
                    executed_steps=1,
                    successful_steps=1,
                    status="covered",
                )
            ],
        )
        await store.replace_mitre_coverage(coverage)
        loaded = await store.get_mitre_coverage(campaign_id, "demo-tenant")
        assert loaded is not None
        assert loaded.summary.coverage_percent == 100

        cleanup = CleanupVerification(
            status="passed",
            operation_state="finished",
            total_cleanup_links=1,
            finished_cleanup_links=1,
            successful_cleanup_links=1,
            reason="all cleanup links finished with CALDERA status 0",
        )
        await store.finalize_operation(
            operation.id,
            campaign_id,
            "demo-tenant",
            state="finished",
            cleanup=cleanup,
        )
        await store.update_campaign_lifecycle(
            campaign_id,
            "demo-tenant",
            status="finished",
            cleanup_status="passed",
            mitre_coverage_percent=100,
            final_report_imported=True,
            completed=True,
        )
        campaign = await store.get_campaign(campaign_id, "demo-tenant")
        assert campaign is not None
        assert campaign.cleanup_status == "passed"
        assert campaign.final_report_imported is True
        assert campaign.mitre_coverage_percent == 100
        assert await store.get_campaign(campaign_id, "other-tenant") is None
    finally:
        async with store.engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await store.close()
