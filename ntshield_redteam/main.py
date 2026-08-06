from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from pydantic import ValidationError

from ntshield_redteam.caldera import CalderaError
from ntshield_redteam.catalog import list_actions
from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.lifecycle import OperationLifecycleService
from ntshield_redteam.orchestrator import RedTeamOrchestrator
from ntshield_redteam.schemas import (
    CalderaLifecycleResponse,
    CampaignRecordResponse,
    CampaignRequest,
    CampaignResult,
    EvidenceResponse,
    MitreCoverageResponse,
    OperationSyncRequest,
    TelemetryCallbackEvent,
)
from ntshield_redteam.storage import PostgresAuditStore
from ntshield_redteam.telemetry import verify_signature

SettingsDependency = Annotated[Settings, Depends(get_settings)]
APIKeyHeader = Annotated[str, Header()]
TenantHeader = Annotated[str, Header(alias="X-Tenant-ID")]
SignatureHeader = Annotated[str, Header(alias="X-NTShield-Signature")]


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    store = PostgresAuditStore(settings)
    if settings.database_auto_create:
        await store.init_schema()
    app.state.store = store
    try:
        yield
    finally:
        await store.close()


app = FastAPI(
    title="NTShield Red Team Control Plane",
    version="0.3.0",
    description="Lab-only, deny-by-default adversary emulation control plane.",
    lifespan=lifespan,
)


def require_api_key(
    settings: SettingsDependency, x_api_key: APIKeyHeader = ""
) -> None:
    if x_api_key != settings.api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")


def get_store(request: Request) -> PostgresAuditStore:
    return request.app.state.store


@app.get("/health")
async def health(
    request: Request,
    settings: SettingsDependency,
) -> dict:
    store = get_store(request)
    database_ok = await store.ping()
    return {
        "status": "ok" if database_ok else "degraded",
        "environment": settings.env,
        "kill_switch": settings.kill_switch,
        "llm_model": settings.llm_model,
        "database": "ok" if database_ok else "unavailable",
        "caldera_enabled": settings.caldera_enabled,
        "caldera_poll_timeout_seconds": settings.caldera_poll_timeout_seconds,
        "telemetry_callback_enabled": bool(settings.telemetry_callback_url),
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
    http_request: Request,
    settings: SettingsDependency,
) -> CampaignResult:
    orchestrator = RedTeamOrchestrator(settings, get_store(http_request))
    return await orchestrator.run(request)


@app.get(
    "/v1/campaigns/{campaign_id}",
    response_model=CampaignRecordResponse,
    dependencies=[Depends(require_api_key)],
)
async def get_campaign(
    campaign_id: str,
    request: Request,
    x_tenant_id: TenantHeader,
) -> CampaignRecordResponse:
    campaign = await get_store(request).get_campaign(campaign_id, x_tenant_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    return campaign


@app.get(
    "/v1/campaigns/{campaign_id}/evidence",
    response_model=list[EvidenceResponse],
    dependencies=[Depends(require_api_key)],
)
async def get_campaign_evidence(
    campaign_id: str,
    request: Request,
    x_tenant_id: TenantHeader,
) -> list[EvidenceResponse]:
    campaign = await get_store(request).get_campaign(campaign_id, x_tenant_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    return await get_store(request).list_evidence(campaign_id, x_tenant_id)


@app.post(
    "/v1/campaigns/{campaign_id}/caldera/sync",
    response_model=CalderaLifecycleResponse,
    dependencies=[Depends(require_api_key)],
)
async def sync_caldera_campaign(
    campaign_id: str,
    sync_request: OperationSyncRequest,
    request: Request,
    x_tenant_id: TenantHeader,
    settings: SettingsDependency,
) -> CalderaLifecycleResponse:
    service = OperationLifecycleService(settings, get_store(request))
    try:
        return await service.sync(campaign_id, x_tenant_id, sync_request)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CalderaError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"CALDERA lifecycle sync failed: {type(exc).__name__}",
        ) from exc


@app.get(
    "/v1/campaigns/{campaign_id}/mitre-coverage",
    response_model=MitreCoverageResponse,
    dependencies=[Depends(require_api_key)],
)
async def get_mitre_coverage(
    campaign_id: str,
    request: Request,
    x_tenant_id: TenantHeader,
) -> MitreCoverageResponse:
    campaign = await get_store(request).get_campaign(campaign_id, x_tenant_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    coverage = await get_store(request).get_mitre_coverage(campaign_id, x_tenant_id)
    if coverage is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="MITRE coverage has not been generated",
        )
    return coverage


@app.post("/v1/telemetry/callback", status_code=status.HTTP_202_ACCEPTED)
async def telemetry_callback(
    request: Request,
    response: Response,
    settings: SettingsDependency,
    x_ntshield_signature: SignatureHeader = "",
) -> dict:
    raw_body = await request.body()
    if not verify_signature(raw_body, x_ntshield_signature, settings.telemetry_hmac_secret):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid signature")
    try:
        event = TelemetryCallbackEvent.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="invalid telemetry event",
        ) from exc

    try:
        inserted = await get_store(request).record_telemetry(event, delivery_status="callback")
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if not inserted:
        response.status_code = status.HTTP_200_OK
    return {"accepted": inserted, "event_id": event.event_id}
