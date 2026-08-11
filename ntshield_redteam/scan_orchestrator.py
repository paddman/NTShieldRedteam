from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from hashlib import sha256
from time import monotonic
from typing import Sequence
from uuid import uuid4

from ntshield_redteam.audit import AuditLog
from ntshield_redteam.config import Settings
from ntshield_redteam.findings import build_summary
from ntshield_redteam.llm import RedDirectorLLM
from ntshield_redteam.policy import PolicyEngine
from ntshield_redteam.scan_profiles import ScanProfile, get_scan_profile
from ntshield_redteam.scanner import SafeScanner
from ntshield_redteam.schemas import (
    PolicyDecision,
    ScanExecution,
    ScanPlan,
    ScanPreview,
    ScanRequest,
    ScanResult,
    ScanStatus,
)
from ntshield_redteam.store import ScanStore


class ScanRateLimiter:
    """Process-local cooldown guard. Distributed deployments should replace it with Redis."""

    def __init__(self, minimum_interval_seconds: float) -> None:
        self.minimum_interval_seconds = minimum_interval_seconds
        self._last_started: dict[tuple[str, str], float] = {}
        self._lock = asyncio.Lock()

    async def reserve(self, tenant_id: str, target_ip: str) -> tuple[bool, float]:
        if self.minimum_interval_seconds <= 0:
            return True, 0.0
        key = (tenant_id, target_ip)
        async with self._lock:
            now = monotonic()
            previous = self._last_started.get(key)
            if previous is not None:
                retry_after = self.minimum_interval_seconds - (now - previous)
                if retry_after > 0:
                    return False, retry_after
            self._last_started[key] = now
            return True, 0.0


class ScanOrchestrator:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.policy_engine = PolicyEngine(settings)
        self.scanner = SafeScanner(settings)
        self.director = RedDirectorLLM(settings)
        self.audit = AuditLog(settings)
        self.store = ScanStore(settings)
        self.rate_limiter = ScanRateLimiter(settings.scan_min_interval_seconds)
        self.parallel_guard = asyncio.Semaphore(settings.scan_parallel_jobs)

    def preview(self, request: ScanRequest) -> ScanPreview:
        profile, ports, plan = self._build_plan(request)
        policy = self.policy_engine.evaluate_scan(
            request=request,
            profile=profile,
            plan=plan,
        )
        return ScanPreview(target_ip=str(request.target_ip), plan=plan, policy=policy)

    async def run(self, request: ScanRequest) -> ScanResult:
        scan_id = f"scan_{uuid4().hex[:12]}"
        profile, ports, plan = self._build_plan(request)
        policy = self.policy_engine.evaluate_scan(
            request=request,
            profile=profile,
            plan=plan,
        )

        if policy.allowed and not request.dry_run:
            rate_allowed, retry_after = await self.rate_limiter.reserve(
                request.tenant_id,
                str(request.target_ip),
            )
            if not rate_allowed:
                policy = PolicyDecision(
                    allowed=False,
                    code="scan_rate_limited",
                    reason=f"scan cooldown is active; retry after {retry_after:.1f} seconds",
                    requires_approval=profile.requires_approval,
                    effective_limits=policy.effective_limits,
                )

        if not policy.allowed:
            execution = self._blocked_execution(policy.reason)
        else:
            async with self.parallel_guard:
                execution = await self.scanner.execute(
                    scan_id=scan_id,
                    request=request,
                    profile=profile,
                    ports=ports,
                    plan=plan,
                )

        summary = build_summary(
            execution.findings,
            open_port_count=len(execution.open_ports),
            service_count=len(execution.services),
        )
        evidence_digest = _result_digest(
            {
                "scan_id": scan_id,
                "target_ip": str(request.target_ip),
                "plan": plan.model_dump(mode="json"),
                "policy": policy.model_dump(mode="json"),
                "execution": execution.model_dump(mode="json"),
                "summary": summary.model_dump(mode="json"),
            }
        )
        operator_summary = await self.director.summarize_scan(
            request=request,
            execution=execution,
            summary=summary,
        )

        result = ScanResult(
            scan_id=scan_id,
            tenant_id=request.tenant_id,
            operator_id=request.operator_id,
            authorization_ref=request.authorization_ref,
            purpose=request.purpose,
            target_ip=str(request.target_ip),
            level=request.level,
            dry_run=request.dry_run,
            plan=plan,
            policy=policy,
            execution=execution,
            summary=summary,
            evidence_digest_sha256=evidence_digest,
            operator_summary=operator_summary,
        )

        await self._persist_and_audit(result)
        return result

    def _build_plan(
        self, request: ScanRequest
    ) -> tuple[ScanProfile, Sequence[int], ScanPlan]:
        profile = get_scan_profile(request.level)
        ports: Sequence[int]
        if request.ports is not None:
            ports = tuple(request.ports)
        else:
            ports = profile.ports

        max_concurrency = min(profile.max_concurrency, self.settings.scan_concurrency_cap)
        max_duration = min(
            profile.max_duration_seconds,
            self.settings.scan_duration_cap_seconds,
        )
        request_budget = min(
            profile.request_budget,
            self.settings.scan_request_budget_cap,
        )
        plan = ScanPlan(
            level=request.level,
            profile_id=profile.profile_id,
            profile_name=profile.name,
            risk=profile.risk,
            requires_approval=profile.requires_approval,
            requires_authorization_ref=profile.requires_authorization_ref,
            port_count=len(ports),
            port_sample=list(ports[: min(20, len(ports))]),
            port_digest_sha256=_port_digest(ports),
            checks=list(profile.checks),
            max_concurrency=max_concurrency,
            connect_timeout_seconds=profile.connect_timeout_seconds,
            request_timeout_seconds=profile.request_timeout_seconds,
            max_duration_seconds=max_duration,
            request_budget=request_budget,
            custom_ports=request.ports is not None,
            network_activity=not request.dry_run,
        )
        return profile, ports, plan

    @staticmethod
    def _blocked_execution(reason: str) -> ScanExecution:
        now = datetime.now(UTC)
        return ScanExecution(
            status=ScanStatus.BLOCKED,
            started_at=now,
            completed_at=now,
            duration_ms=0,
            scanned_port_count=0,
            timed_out_port_count=0,
            open_ports=[],
            services=[],
            findings=[],
            request_count=0,
            errors=[reason],
        )

    async def _persist_and_audit(self, result: ScanResult) -> None:
        try:
            await self.store.save(result)
        except Exception:
            # Scanning evidence has already been returned; persistence failure must not erase it.
            pass

        try:
            await self.audit.append(
                "scan_result",
                {
                    "scan_id": result.scan_id,
                    "tenant_id": result.tenant_id,
                    "operator_id": result.operator_id,
                    "authorization_ref": result.authorization_ref,
                    "purpose": result.purpose,
                    "target_ip": result.target_ip,
                    "level": int(result.level),
                    "dry_run": result.dry_run,
                    "policy_code": result.policy.code,
                    "status": result.execution.status.value,
                    "risk_score": result.summary.risk_score,
                    "open_port_count": result.summary.open_port_count,
                    "finding_count": result.summary.finding_count,
                    "evidence_digest_sha256": result.evidence_digest_sha256,
                },
            )
        except Exception:
            pass


def _port_digest(ports: Sequence[int]) -> str:
    digest = sha256()
    for port in ports:
        digest.update(int(port).to_bytes(2, byteorder="big", signed=False))
    return digest.hexdigest()


def _result_digest(value: dict) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return sha256(encoded).hexdigest()
