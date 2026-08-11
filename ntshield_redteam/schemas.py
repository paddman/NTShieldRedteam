from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, IPvAnyAddress


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanProfileName(StrEnum):
    PASSIVE = "passive"
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    EXHAUSTIVE = "exhaustive"


class ScanModule(StrEnum):
    SCOPE_VALIDATION = "scope_validation"
    TCP_CONNECT = "tcp_connect"
    EXPOSURE_ANALYSIS = "exposure_analysis"
    SERVICE_BANNER = "service_banner"
    HTTP_HEADERS = "http_headers"
    TLS_INSPECTION = "tls_inspection"
    HTTP_METHODS = "http_methods"
    WEB_PATHS = "web_paths"
    REVERSE_DNS = "reverse_dns"


class ModuleStatus(StrEnum):
    PLANNED = "planned"
    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    FAILED = "failed"


class ScanStatus(StrEnum):
    SIMULATED = "simulated"
    COMPLETED = "completed"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    FAILED = "failed"


class CampaignRequest(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    scenario_id: str = Field(min_length=2, max_length=80)
    target_ip: IPvAnyAddress
    dry_run: bool = True
    approval_code: str | None = Field(default=None, exclude=True)


class ScanRequest(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    target_ip: IPvAnyAddress
    profile: ScanProfileName = ScanProfileName.QUICK
    dry_run: bool = True
    authorized: bool = False
    authorization_ref: str | None = Field(default=None, min_length=3, max_length=128)
    operator_id: str = Field(
        default="api-operator",
        min_length=2,
        max_length=80,
        pattern=r"^[a-zA-Z0-9_.@-]+$",
    )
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
    constraints: dict[str, Any] = Field(default_factory=dict)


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


class ScanPlan(BaseModel):
    profile: ScanProfileName
    level: int = Field(ge=0, le=4)
    title: str
    risk: Risk
    requires_approval: bool
    port_count: int = Field(ge=0, le=65535)
    port_preview: list[int] = Field(default_factory=list)
    modules: list[ScanModule]
    concurrency: int = Field(ge=0)
    connect_timeout_seconds: float = Field(ge=0)
    max_followup_ports: int = Field(ge=0)
    estimated_network_operations: int = Field(ge=0)
    warnings: list[str] = Field(default_factory=list)


class ScanPlanResponse(BaseModel):
    target_ip: str
    policy: PolicyDecision
    plan: ScanPlan


class ScanFinding(BaseModel):
    finding_id: str
    module: ScanModule
    severity: Severity
    title: str
    description: str
    target_ip: str
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["tcp", "http", "https", "tls", "dns", "local"] = "tcp"
    confidence: int = Field(default=80, ge=0, le=100)
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str | None = None


class ScanModuleResult(BaseModel):
    module: ScanModule
    status: ModuleStatus
    duration_ms: int = Field(default=0, ge=0)
    network_operations: int = Field(default=0, ge=0)
    findings: list[ScanFinding] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class ScanSummary(BaseModel):
    finding_counts: dict[str, int] = Field(default_factory=dict)
    open_ports: list[int] = Field(default_factory=list)
    highest_severity: Severity | None = None
    risk_score: int = Field(default=0, ge=0, le=100)
    coverage_percent: int = Field(default=0, ge=0, le=100)
    modules_completed: int = Field(default=0, ge=0)
    modules_planned: int = Field(default=0, ge=0)
    network_operations: int = Field(default=0, ge=0)


class ScanResult(BaseModel):
    scan_id: str
    tenant_id: str
    target_ip: str
    profile: ScanProfileName
    status: ScanStatus
    started_at: str
    finished_at: str
    policy: PolicyDecision
    plan: ScanPlan
    modules: list[ScanModuleResult] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
    summary: ScanSummary
    operator_summary: str
