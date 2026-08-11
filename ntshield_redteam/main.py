from __future__ import annotations

import asyncio
import hmac
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status

from ntshield_redteam.catalog import list_actions
from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.scan_profiles import list_scan_profiles
from ntshield_redteam.scanner import SafeScanner
from ntshield_redteam.schemas import (
    CampaignRequest,
    CampaignResult,
    ScanModule,
    ScanPlanResponse,
    ScanRequest,
    ScanResult,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.scan_semaphore = asyncio.Semaphore(settings.scan_max_active_scans)
    yield


app = FastAPI(
    title="NTShield Red Team Control Plane",
    version="0.2.0",
    description=(
        "Lab-only, deny-by-default adversary emulation and bounded security posture scanning."
    ),
    lifespan=lifespan,
)


def require_api_key(
    x_api_key: str = Header(default=""), settings: Settings = Depends(get_settings)
) -> None:
    if not hmac.compare_digest(x_api_key, settings.api_key):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")


@app.get("/health")
async def health(settings: Settings = Depends(get_settings)) -> dict:
    return {
        "status": "ok",
        "version": app.version,
        "environment": settings.env,
        "kill_switch": settings.kill_switch,
        "llm_model": settings.llm_model,
        "scan_max_active": settings.scan_max_active_scans,
        "scan_concurrency_cap": settings.scan_max_concurrency,
        "exhaustive_live_enabled": settings.scan_enable_exhaustive,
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
    request: CampaignRequest, settings: Settings = Depends(get_settings)
) -> CampaignResult:
    from ntshield_redteam.orchestrator import RedTeamOrchestrator

    orchestrator = RedTeamOrchestrator(settings)
    return await orchestrator.run(request)


@app.get("/v1/scan-profiles", dependencies=[Depends(require_api_key)])
async def scan_profiles(settings: Settings = Depends(get_settings)) -> list[dict[str, object]]:
    return list_scan_profiles(concurrency_cap=settings.scan_max_concurrency)


@app.get("/v1/scan-modules", dependencies=[Depends(require_api_key)])
async def scan_modules() -> list[dict[str, str]]:
    descriptions = {
        ScanModule.SCOPE_VALIDATION: "Validate lab mode, target scope and authorization controls.",
        ScanModule.TCP_CONNECT: "Bounded asynchronous TCP connect discovery.",
        ScanModule.EXPOSURE_ANALYSIS: "Offline analysis of sensitive reachable services.",
        ScanModule.SERVICE_BANNER: "Read a limited unauthenticated greeting banner.",
        ScanModule.HTTP_HEADERS: "HEAD request and defensive HTTP header assessment.",
        ScanModule.TLS_INSPECTION: "TLS handshake, certificate lifetime and protocol inspection.",
        ScanModule.HTTP_METHODS: "OPTIONS request to inspect advertised methods.",
        ScanModule.WEB_PATHS: "HEAD requests to a fixed list of safe metadata paths.",
        ScanModule.REVERSE_DNS: "Reverse-DNS lookup for asset context.",
    }
    return [
        {"id": module.value, "description": descriptions[module]}
        for module in ScanModule
    ]


@app.post(
    "/v1/scans/plan",
    response_model=ScanPlanResponse,
    dependencies=[Depends(require_api_key)],
)
async def plan_scan(
    request: ScanRequest, settings: Settings = Depends(get_settings)
) -> ScanPlanResponse:
    return SafeScanner(settings).plan(request)


@app.post(
    "/v1/scans/run",
    response_model=ScanResult,
    dependencies=[Depends(require_api_key)],
)
async def run_scan(
    scan_request: ScanRequest,
    http_request: Request,
    settings: Settings = Depends(get_settings),
) -> ScanResult:
    scanner = SafeScanner(settings)
    semaphore: asyncio.Semaphore = http_request.app.state.scan_semaphore
    async with semaphore:
        return await scanner.run(scan_request)
