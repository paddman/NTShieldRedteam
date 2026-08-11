from __future__ import annotations

from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator


class Risk(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ScanLevel(IntEnum):
    QUICK = 1
    STANDARD = 2
    DEEP = 3
    VALIDATION = 4
    FULL_SURFACE = 5


class ScanStatus(StrEnum):
    PLANNED = "planned"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    ABORTED = "aborted"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CampaignRequest(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    scenario_id: str = Field(min_length=2, max_length=80)
    target_ip: IPvAnyAddress
    dry_run: bool = True
    approval_code: str | None = Field(default=None, exclude=True, max_length=256)


class PlannedAction(BaseModel):
    action_id: str
    target_ip: str
    risk: Risk
    requires_approval: bool
    parameters: dict[str, Any] = Field(default_factory=dict)


class PolicyDecision(BaseModel):
    allowed: bool
    reason: str
    code: str = "policy_decision"
    requires_approval: bool = False
    effective_limits: dict[str, Any] = Field(default_factory=dict)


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


class ScanRequest(BaseModel):
    tenant_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    target_ip: IPvAnyAddress
    level: ScanLevel = ScanLevel.QUICK
    dry_run: bool = True
    ports: list[int] | None = Field(default=None, max_length=65_535)
    approval_code: str | None = Field(default=None, exclude=True, max_length=256)
    operator_id: str = Field(
        default="api-operator",
        min_length=2,
        max_length=80,
        pattern=r"^[a-zA-Z0-9_.@-]+$",
    )
    authorization_ref: str | None = Field(default=None, min_length=2, max_length=120)
    purpose: str | None = Field(default=None, max_length=240)
    level5_acknowledgement: Literal["AUTHORIZED_LAB_FULL_SCAN"] | None = None

    @field_validator("ports")
    @classmethod
    def normalize_ports(cls, value: list[int] | None) -> list[int] | None:
        if value is None:
            return None
        normalized = sorted(set(value))
        if not normalized:
            raise ValueError("ports must not be empty")
        invalid = [port for port in normalized if port < 1 or port > 65_535]
        if invalid:
            raise ValueError("ports must be between 1 and 65535")
        return normalized


class ScanProfileInfo(BaseModel):
    level: ScanLevel
    profile_id: str
    name: str
    description: str
    risk: Risk
    requires_approval: bool
    requires_authorization_ref: bool
    port_count: int
    port_scope: str
    port_sample: list[int]
    checks: list[str]
    max_concurrency: int
    connect_timeout_seconds: float
    request_timeout_seconds: float
    max_duration_seconds: int
    request_budget: int
    max_custom_ports: int
    enabled_by_default: bool


class ScanPlan(BaseModel):
    level: ScanLevel
    profile_id: str
    profile_name: str
    risk: Risk
    requires_approval: bool
    requires_authorization_ref: bool
    port_count: int
    port_sample: list[int]
    port_digest_sha256: str
    checks: list[str]
    max_concurrency: int
    connect_timeout_seconds: float
    request_timeout_seconds: float
    max_duration_seconds: int
    request_budget: int
    custom_ports: bool
    network_activity: bool


class ScanPreview(BaseModel):
    target_ip: str
    plan: ScanPlan
    policy: PolicyDecision


class ServiceObservation(BaseModel):
    port: int = Field(ge=1, le=65_535)
    transport: Literal["tcp"] = "tcp"
    service_hint: str | None = None
    latency_ms: float | None = Field(default=None, ge=0)
    banner: str | None = None
    tls: dict[str, Any] = Field(default_factory=dict)
    http: dict[str, Any] = Field(default_factory=dict)
    paths: list[dict[str, Any]] = Field(default_factory=list)
    validation: dict[str, Any] = Field(default_factory=dict)


class ScanFinding(BaseModel):
    finding_id: str
    check_id: str
    title: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    target_ip: str
    port: int | None = Field(default=None, ge=1, le=65_535)
    protocol: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str
    tags: list[str] = Field(default_factory=list)


class ScanExecution(BaseModel):
    status: ScanStatus
    started_at: datetime
    completed_at: datetime
    duration_ms: int = Field(ge=0)
    scanned_port_count: int = Field(ge=0)
    timed_out_port_count: int = Field(ge=0)
    open_ports: list[int] = Field(default_factory=list)
    services: list[ServiceObservation] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
    request_count: int = Field(default=0, ge=0)
    reached_deadline: bool = False
    kill_switch_triggered: bool = False
    errors: list[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    open_port_count: int = Field(ge=0)
    service_count: int = Field(ge=0)
    finding_count: int = Field(ge=0)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    highest_severity: Severity | None = None
    top_findings: list[str] = Field(default_factory=list)


class ScanResult(BaseModel):
    scan_id: str
    tenant_id: str
    operator_id: str
    authorization_ref: str | None = None
    purpose: str | None = None
    target_ip: str
    level: ScanLevel
    dry_run: bool
    plan: ScanPlan
    policy: PolicyDecision
    execution: ScanExecution
    summary: ScanSummary
    evidence_digest_sha256: str
    operator_summary: str


class StoredScanSummary(BaseModel):
    scan_id: str
    tenant_id: str
    target_ip: str
    level: ScanLevel
    status: ScanStatus
    risk_score: int
    open_port_count: int
    finding_count: int
    completed_at: datetime


class AuditVerification(BaseModel):
    valid: bool
    record_count: int = Field(ge=0)
    last_chain_hash: str | None = None
    error_line: int | None = Field(default=None, ge=1)
    reason: str | None = None
