from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException, status

from ntshield_redteam.catalog import list_actions
from ntshield_redteam.config import Settings, get_settings
from ntshield_redteam.orchestrator import RedTeamOrchestrator
from ntshield_redteam.schemas import CampaignRequest, CampaignResult

app = FastAPI(
    title="NTShield Red Team Control Plane",
    version="0.1.0",
    description="Lab-only, deny-by-default adversary emulation control plane.",
)


def require_api_key(
    x_api_key: str = Header(default=""), settings: Settings = Depends(get_settings)
) -> None:
    if x_api_key != settings.api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid API key")


@app.get("/health")
async def health(settings: Settings = Depends(get_settings)) -> dict:
    return {
        "status": "ok",
        "environment": settings.env,
        "kill_switch": settings.kill_switch,
        "llm_model": settings.llm_model,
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
    orchestrator = RedTeamOrchestrator(settings)
    return await orchestrator.run(request)
