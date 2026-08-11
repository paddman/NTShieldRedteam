from fastapi.testclient import TestClient

from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.main import app


def settings_override() -> Settings:
    return Settings(
        env="lab",
        api_key="test-key",
        approval_secret="secret",
        allowed_cidrs=["10.77.0.0/16"],
        llm_enabled=False,
        scan_audit_enabled=False,
    )


def test_scan_profile_and_plan_endpoints() -> None:
    app.dependency_overrides[get_settings] = settings_override
    try:
        with TestClient(app) as client:
            unauthorized = client.get("/v1/scan-profiles")
            profiles = client.get(
                "/v1/scan-profiles",
                headers={"X-API-Key": "test-key"},
            )
            plan = client.post(
                "/v1/scans/plan",
                headers={"X-API-Key": "test-key"},
                json={
                    "tenant_id": "demo",
                    "target_ip": "10.77.1.20",
                    "profile": "deep",
                    "dry_run": True,
                },
            )
    finally:
        app.dependency_overrides.clear()

    assert unauthorized.status_code == 401
    assert profiles.status_code == 200
    assert [row["level"] for row in profiles.json()] == [0, 1, 2, 3, 4]
    assert plan.status_code == 200
    assert plan.json()["policy"]["allowed"] is True
    assert plan.json()["plan"]["port_count"] == 10004
