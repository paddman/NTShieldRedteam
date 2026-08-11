from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any, Awaitable, Callable
from uuid import uuid4

from ntshield_redteam.audit import AuditLogger
from ntshield_redteam.config import Settings
from ntshield_redteam.llm import RedDirectorLLM
from ntshield_redteam.policy import PolicyEngine
from ntshield_redteam.scan_analysis import ScanAnalysisMixin
from ntshield_redteam.scan_profiles import get_scan_profile
from ntshield_redteam.scan_runtime import (
    SEVERITY_RANK,
    SEVERITY_WEIGHT,
    OperationBudget,
    ScanContext,
)
from ntshield_redteam.scan_tcp import TcpScanMixin
from ntshield_redteam.scan_web import WebScanMixin
from ntshield_redteam.schemas import (
    ModuleStatus,
    ScanFinding,
    ScanModule,
    ScanModuleResult,
    ScanPlanResponse,
    ScanRequest,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Severity,
)


class SafeScanner(TcpScanMixin, WebScanMixin, ScanAnalysisMixin):
    """Bounded TCP/HTTP/TLS discovery for allowlisted private lab targets only."""
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.policy = PolicyEngine(settings)
        self.director = RedDirectorLLM(settings)
        self.audit = AuditLogger(settings)

    def plan(self, request: ScanRequest) -> ScanPlanResponse:
        profile = get_scan_profile(request.profile)
        plan = profile.to_plan(concurrency_cap=self.settings.scan_max_concurrency)
        decision = self.policy.evaluate_scan(request, profile)
        return ScanPlanResponse(target_ip=str(request.target_ip), policy=decision, plan=plan)

    async def run(self, request: ScanRequest) -> ScanResult:
        started = datetime.now(UTC)
        scan_id = f"scan_{uuid4().hex[:12]}"
        profile = get_scan_profile(request.profile)
        plan = profile.to_plan(concurrency_cap=self.settings.scan_max_concurrency)
        decision = self.policy.evaluate_scan(request, profile)
        target_ip = str(request.target_ip)

        self.audit.write(
            "scan.requested",
            {
                "scan_id": scan_id,
                "tenant_id": request.tenant_id,
                "target_ip": target_ip,
                "profile": request.profile.value,
                "dry_run": request.dry_run,
                "authorized": request.authorized,
                "authorization_ref": request.authorization_ref,
                "operator_id": request.operator_id,
                "policy_allowed": decision.allowed,
                "policy_reason": decision.reason,
            },
        )

        if not decision.allowed:
            result = self._blocked_result(
                scan_id=scan_id,
                request=request,
                started=started,
                decision=decision,
                plan=plan,
            )
            self._audit_result(result)
            return result

        if request.dry_run or profile.level == 0:
            finished = datetime.now(UTC)
            modules = [
                ScanModuleResult(
                    module=module,
                    status=(
                        ModuleStatus.COMPLETED
                        if module == ScanModule.SCOPE_VALIDATION
                        else ModuleStatus.PLANNED
                    ),
                    evidence={
                        "network_packets_sent": 0,
                        "profile": profile.name.value,
                    },
                )
                for module in profile.modules
            ]
            summary = self._build_summary(modules, [], [])
            result = ScanResult(
                scan_id=scan_id,
                tenant_id=request.tenant_id,
                target_ip=target_ip,
                profile=request.profile,
                status=ScanStatus.SIMULATED,
                started_at=started.isoformat(),
                finished_at=finished.isoformat(),
                policy=decision,
                plan=plan,
                modules=modules,
                findings=[],
                summary=summary,
                operator_summary=(
                    f"แผนสแกน {profile.name.value} ผ่าน policy แล้วและยังไม่ได้ส่ง packet "
                    f"จำนวนพอร์ตตามแผน {plan.port_count:,} พอร์ต"
                ),
            )
            self._audit_result(result)
            return result

        concurrency = max(1, min(profile.concurrency, self.settings.scan_max_concurrency))
        context = ScanContext(
            request=request,
            profile=profile,
            settings=self.settings,
            target_ip=target_ip,
            concurrency=concurrency,
            budget=OperationBudget(plan.estimated_network_operations),
            semaphore=asyncio.Semaphore(concurrency),
        )

        handlers: dict[ScanModule, Callable[[ScanContext], Awaitable[ScanModuleResult]]] = {
            ScanModule.SCOPE_VALIDATION: self._scope_validation,
            ScanModule.TCP_CONNECT: self._tcp_connect,
            ScanModule.EXPOSURE_ANALYSIS: self._exposure_analysis,
            ScanModule.SERVICE_BANNER: self._service_banner,
            ScanModule.HTTP_HEADERS: self._http_headers,
            ScanModule.TLS_INSPECTION: self._tls_inspection,
            ScanModule.HTTP_METHODS: self._http_methods,
            ScanModule.WEB_PATHS: self._web_paths,
            ScanModule.REVERSE_DNS: self._reverse_dns,
        }

        modules: list[ScanModuleResult] = []
        for module in profile.modules:
            before = context.budget.used
            try:
                module_result = await handlers[module](context)
            except Exception as exc:  # last-resort module isolation
                module_result = ScanModuleResult(
                    module=module,
                    status=ModuleStatus.FAILED,
                    network_operations=context.budget.used - before,
                    error=type(exc).__name__,
                    evidence={"detail": "module failed safely; remaining modules may continue"},
                )
            if module_result.network_operations == 0:
                module_result.network_operations = context.budget.used - before
            modules.append(module_result)

        findings = self._deduplicate_findings(
            finding for module in modules for finding in module.findings
        )
        summary = self._build_summary(modules, findings, sorted(context.open_ports))
        failed = any(module.status == ModuleStatus.FAILED for module in modules)
        partial = any(module.status == ModuleStatus.PARTIAL for module in modules)
        status = ScanStatus.PARTIAL if failed or partial else ScanStatus.COMPLETED
        finished = datetime.now(UTC)

        fallback = self._fallback_summary(profile.name.value, summary)
        operator_summary = await self.director.summarize_scan(
            target_ip=target_ip,
            profile=profile.name.value,
            summary=summary,
            findings=findings,
            fallback=fallback,
        )
        result = ScanResult(
            scan_id=scan_id,
            tenant_id=request.tenant_id,
            target_ip=target_ip,
            profile=request.profile,
            status=status,
            started_at=started.isoformat(),
            finished_at=finished.isoformat(),
            policy=decision,
            plan=plan,
            modules=modules,
            findings=findings,
            summary=summary,
            operator_summary=operator_summary,
        )
        self._audit_result(result)
        return result

    def _blocked_result(
        self,
        *,
        scan_id: str,
        request: ScanRequest,
        started: datetime,
        decision: Any,
        plan: Any,
    ) -> ScanResult:
        finished = datetime.now(UTC)
        return ScanResult(
            scan_id=scan_id,
            tenant_id=request.tenant_id,
            target_ip=str(request.target_ip),
            profile=request.profile,
            status=ScanStatus.BLOCKED,
            started_at=started.isoformat(),
            finished_at=finished.isoformat(),
            policy=decision,
            plan=plan,
            modules=[],
            findings=[],
            summary=ScanSummary(modules_planned=len(plan.modules)),
            operator_summary=f"การสแกนถูก policy บล็อก: {decision.reason}",
        )

    def _build_summary(
        self,
        modules: list[ScanModuleResult],
        findings: list[ScanFinding],
        open_ports: list[int],
    ) -> ScanSummary:
        counts = {severity.value: 0 for severity in Severity}
        score = 0.0
        highest: Severity | None = None
        for finding in findings:
            counts[finding.severity.value] += 1
            score += SEVERITY_WEIGHT[finding.severity] * (finding.confidence / 100)
            if highest is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[highest]:
                highest = finding.severity

        completed = sum(module.status == ModuleStatus.COMPLETED for module in modules)
        partial = sum(module.status == ModuleStatus.PARTIAL for module in modules)
        planned = len(modules)
        coverage = int(((completed + (partial * 0.5)) / planned) * 100) if planned else 0
        network_operations = sum(module.network_operations for module in modules)
        return ScanSummary(
            finding_counts=counts,
            open_ports=open_ports[: self.settings.scan_max_reported_open_ports],
            highest_severity=highest,
            risk_score=min(100, round(score)),
            coverage_percent=coverage,
            modules_completed=completed,
            modules_planned=planned,
            network_operations=network_operations,
        )

    def _audit_result(self, result: ScanResult) -> None:
        self.audit.write(
            "scan.finished",
            {
                "scan_id": result.scan_id,
                "tenant_id": result.tenant_id,
                "target_ip": result.target_ip,
                "profile": result.profile.value,
                "status": result.status.value,
                "risk_score": result.summary.risk_score,
                "finding_counts": result.summary.finding_counts,
                "open_ports": result.summary.open_ports,
                "network_operations": result.summary.network_operations,
                "policy_allowed": result.policy.allowed,
            },
        )

    @staticmethod
    def _fallback_summary(profile: str, summary: ScanSummary) -> str:
        highest = summary.highest_severity.value if summary.highest_severity else "none"
        return (
            f"สแกนระดับ {profile} เสร็จแล้ว พบพอร์ตเปิด {len(summary.open_ports)} พอร์ต "
            f"ความรุนแรงสูงสุด {highest} คะแนนความเสี่ยง {summary.risk_score}/100 "
            f"coverage {summary.coverage_percent}% ควรตรวจ finding ระดับสูงก่อน"
        )

