from __future__ import annotations

from collections.abc import Callable

from fastapi.testclient import TestClient

from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.main import app, get_campaign_orchestrator, get_scan_orchestrator
from ntshield_redteam.orchestrator import RedTeamOrchestrator
from ntshield_redteam.scan_orchestrator import ScanOrchestrator


def test_api_auth_profiles_and_dry_run_plan(
    make_settings: Callable[..., Settings],
) -> None:
    settings = make_settings()
    scan_orchestrator = ScanOrchestrator(settings)
    campaign_orchestrator = RedTeamOrchestrator(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_scan_orchestrator] = lambda: scan_orchestrator
    app.dependency_overrides[get_campaign_orchestrator] = lambda: campaign_orchestrator

    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            assert client.get("/v1/scan-profiles").status_code == 401

            headers = {"X-API-Key": "api-secret"}
            profiles = client.get("/v1/scan-profiles", headers=headers)
            assert profiles.status_code == 200
            assert len(profiles.json()) == 5

            preview = client.post(
                "/v1/scans/plan",
                headers=headers,
                json={
                    "tenant_id": "demo-tenant",
                    "operator_id": "operator-1",
                    "target_ip": "127.0.0.1",
                    "level": 3,
                    "dry_run": True,
                },
            )
            assert preview.status_code == 200
            body = preview.json()
            assert body["policy"]["allowed"] is True
            assert body["plan"]["network_activity"] is False
            assert body["plan"]["port_count"] >= 1024
    finally:
        app.dependency_overrides.clear()
