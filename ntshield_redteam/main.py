from __future__ import annotations

import hmac
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from ntshield_redteam import __version__
from ntshield_redteam.catalog import list_actions
from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.orchestrator import RedTeamOrchestrator
from ntshield_redteam.scan_orchestrator import ScanOrchestrator
from ntshield_redteam.scan_profiles import list_scan_profiles
from ntshield_redteam.schemas import (
    AuditVerification,
    CampaignRequest,
    CampaignResult,
    ScanPreview,
    ScanProfileInfo,
    ScanRequest,
    ScanResult,
    StoredScanSummary,
)

app = FastAPI(
    title="NTShield Red Team Control Plane",
    version=__version__,
    description=(
        "Lab-only, deny-by-default adversary emulation and bounded security scanning control plane."
    ),
)

WEB_DIR = Path(__file__).with_name("web")
if WEB_DIR.exists():
    app.mount("/console", StaticFiles(directory=WEB_DIR, html=True), name="console")


def require_api_key(
    x_api_key: str = Header(default=""), settings: Settings = Depends(get_settings)
) -> None:
    if not hmac.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")


@lru_cache
def get_campaign_orchestrator() -> RedTeamOrchestrator:
    return RedTeamOrchestrator(get_settings())


@lru_cache
def get_scan_orchestrator() -> ScanOrchestrator:
    return ScanOrchestrator(get_settings())


@app.get("/", include_in_schema=False)
async def root() -> RedirectResponse:
    return RedirectResponse(url="/console/")


@app.get("/health")
async def health(settings: Settings = Depends(get_settings)) -> dict:
    return {
        "status": "ok",
        "version": __version__,
        "environment": settings.env,
        "kill_switch": settings.kill_switch_active(),
        "llm_model": settings.llm_model,
        "llm_enabled": settings.llm_enabled,
        "max_scan_level": settings.max_scan_level,
        "level5_enabled": settings.enable_level5,
        "control_secrets_ready": not settings.insecure_secret_names(),
    }


@app.get("/v1/safety", dependencies=[Depends(require_api_key)])
async def safety(settings: Settings = Depends(get_settings)) -> dict:
    return {
        "environment": settings.env,
        "kill_switch": settings.kill_switch_active(),
        "kill_switch_file": str(settings.kill_switch_file) if settings.kill_switch_file else None,
        "allowed_cidrs": settings.allowed_cidrs,
        "max_scan_level": settings.max_scan_level,
        "validation_enabled": settings.enable_validation,
        "level5_enabled": settings.enable_level5,
        "scan_concurrency_cap": settings.scan_concurrency_cap,
        "scan_duration_cap_seconds": settings.scan_duration_cap_seconds,
        "scan_parallel_jobs": settings.scan_parallel_jobs,
        "control_secrets_ready": not settings.insecure_secret_names(),
        "insecure_secret_names": settings.insecure_secret_names(),
        "public_targets": "deny",
        "arbitrary_shell": "deny",
        "redirect_following": "deny",
        "credential_submission": "deny",
    }


@app.get("/v1/scenarios", dependencies=[Depends(require_api_key)])
async def scenarios() -> list[dict]:
    return list_actions()


@app.post(
    "/v1/campaigns/run",
    response_model=CampaignResult,
    dependencies=[Depends(require_api_key)],
)
async def run_campaign(
    request: CampaignRequest,
    orchestrator: RedTeamOrchestrator = Depends(get_campaign_orchestrator),
) -> CampaignResult:
    return await orchestrator.run(request)


@app.get(
    "/v1/scan-profiles",
    response_model=list[ScanProfileInfo],
    dependencies=[Depends(require_api_key)],
)
async def scan_profiles(settings: Settings = Depends(get_settings)) -> list[ScanProfileInfo]:
    return list_scan_profiles(
        max_scan_level=settings.max_scan_level,
        enable_validation=settings.enable_validation,
        enable_level5=settings.enable_level5,
    )


@app.post(
    "/v1/scans/plan",
    response_model=ScanPreview,
    dependencies=[Depends(require_api_key)],
)
async def plan_scan(
    request: ScanRequest,
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanPreview:
    return orchestrator.preview(request)


@app.post(
    "/v1/scans/run",
    response_model=ScanResult,
    dependencies=[Depends(require_api_key)],
)
async def run_scan(
    request: ScanRequest,
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanResult:
    return await orchestrator.run(request)


@app.get(
    "/v1/scans",
    response_model=list[StoredScanSummary],
    dependencies=[Depends(require_api_key)],
)
async def list_scans(
    tenant_id: str | None = Query(default=None, min_length=2, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> list[StoredScanSummary]:
    return await orchestrator.store.list_summaries(tenant_id=tenant_id, limit=limit)


@app.get(
    "/v1/scans/{scan_id}",
    response_model=ScanResult,
    dependencies=[Depends(require_api_key)],
)
async def get_scan(
    scan_id: str,
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> ScanResult:
    result = await orchestrator.store.get(scan_id)
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan not found")
    return result


@app.get(
    "/v1/audit/verify",
    response_model=AuditVerification,
    dependencies=[Depends(require_api_key)],
)
async def verify_audit(
    orchestrator: ScanOrchestrator = Depends(get_scan_orchestrator),
) -> AuditVerification:
    return await orchestrator.audit.verify()
