from __future__ import annotations

from collections.abc import Callable

from ntshield_redteam.config import Settings
from ntshield_redteam.orchestrator import RedTeamOrchestrator
from ntshield_redteam.schemas import CampaignRequest


async def test_catalog_campaign_runs_with_deterministic_fallback(
    make_settings: Callable[..., Settings],
) -> None:
    orchestrator = RedTeamOrchestrator(make_settings())
    result = await orchestrator.run(
        CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="auth-failure-sim",
            target_ip="10.77.1.10",
            dry_run=True,
        )
    )

    assert result.policy.allowed is True
    assert result.execution.status == "simulated"
    assert result.judge_score == 80


async def test_unknown_campaign_is_denied(
    make_settings: Callable[..., Settings],
) -> None:
    orchestrator = RedTeamOrchestrator(make_settings())
    result = await orchestrator.run(
        CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="not-in-the-catalog",
            target_ip="10.77.1.10",
            dry_run=True,
        )
    )

    assert result.policy.allowed is False
    assert result.execution.status == "blocked"


async def test_active_campaign_rejects_placeholder_secrets(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings(
        api_key="change-me",
        approval_secret="change-me-too",
        audit_signing_key="change-me-audit-signing-key",
    )
    orchestrator = RedTeamOrchestrator(settings)
    result = await orchestrator.run(
        CampaignRequest(
            tenant_id="demo-tenant",
            scenario_id="web-waf-probe",
            target_ip="10.77.1.10",
            dry_run=False,
        )
    )

    assert result.policy.allowed is False
    assert result.policy.code == "insecure_control_secrets"
    assert result.execution.status == "blocked"
