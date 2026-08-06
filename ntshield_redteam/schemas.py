from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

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
    requested_by: str = Field(default="operator", min_length=2, max_length=120)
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
    status: Literal["simulated", "queued", "executed", "blocked", "failed"]
    action_id: str
    target_ip: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class TelemetryDelivery(BaseModel):
    status: Literal["disabled", "delivered", "failed", "not_attempted"]
    event_id: str | None = None
    status_code: int | None = None
    reason: str | None = None


class CampaignResult(BaseModel):
    campaign_id: str
    tenant_id: str
    scenario_id: str
    policy: PolicyDecision
    execution: ExecutionResult
    judge_score: int = Field(ge=0, le=100)
    operator_summary: str
    telemetry_delivery: TelemetryDelivery = Field(
        default_factory=lambda: TelemetryDelivery(status="not_attempted")
    )


class TelemetryCallbackEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex}")
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    campaign_id: str = Field(min_length=8, max_length=64)
    source: str = Field(min_length=2, max_length=80)
    event_type: str = Field(min_length=2, max_length=120)
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    observed_at: datetime
    target_ip: IPvAnyAddress | None = None
    correlation_id: str | None = Field(default=None, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)


class CampaignRecordResponse(BaseModel):
    campaign_id: str
    tenant_id: str
    scenario_id: str
    target_ip: str
    status: str
    policy_allowed: bool | None = None
    judge_score: int | None = None
    operator_summary: str | None = None
    created_at: datetime
    completed_at: datetime | None = None


class EvidenceResponse(BaseModel):
    evidence_id: str
    campaign_id: str
    tenant_id: str
    kind: str
    sha256: str
    payload: dict[str, Any]
    created_at: datetime
