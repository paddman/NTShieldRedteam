from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, IPvAnyAddress


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class CampaignRequest(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    scenario_id: str = Field(min_length=2, max_length=80)
    target_ip: IPvAnyAddress
    dry_run: bool = True
    approval_code: str | None = Field(default=None, exclude=True)


class PlannedAction(BaseModel):
    action_id: str
    target_ip: str
    risk: Risk
    requires_approval: bool
    parameters: dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    allowed: bool
    reason: str
    requires_approval: bool = False


class ExecutionResult(BaseModel):
    status: Literal["simulated", "executed", "blocked", "failed"]
    action_id: str
    target_ip: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class CampaignResult(BaseModel):
    campaign_id: str
    tenant_id: str
    scenario_id: str
    policy: PolicyDecision
    execution: ExecutionResult
    judge_score: int = Field(ge=0, le=100)
    operator_summary: str
