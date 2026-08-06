import os

import pytest

from ntshield_redteam.config import Settings
from ntshield_redteam.models import Base
from ntshield_redteam.schemas import CampaignRequest
from ntshield_redteam.storage import PostgresAuditStore


@pytest.mark.asyncio
async def test_postgres_campaign_and_evidence_round_trip() -> None:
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
            scenario_id="auth-failure-sim",
            target_ip="10.77.1.2",
            requested_by="ci",
        )
        await store.create_campaign("cmp_postgres_test", request)
        evidence = await store.record_evidence(
            "cmp_postgres_test",
            "demo-tenant",
            "execution-result",
            {"status": "simulated"},
        )
        campaign = await store.get_campaign("cmp_postgres_test", "demo-tenant")
        records = await store.list_evidence("cmp_postgres_test", "demo-tenant")
        assert campaign is not None
        assert campaign.tenant_id == "demo-tenant"
        assert records[0].sha256 == evidence.sha256
        assert await store.get_campaign("cmp_postgres_test", "other-tenant") is None
    finally:
        async with store.engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await store.close()
