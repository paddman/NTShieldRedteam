from __future__ import annotations

import hashlib
from time import perf_counter
from typing import Any, Iterable

from ntshield_redteam.scan_runtime import SERVICE_EXPOSURE, SEVERITY_RANK, ScanContext
from ntshield_redteam.schemas import (
    ModuleStatus,
    ScanFinding,
    ScanModule,
    ScanModuleResult,
    Severity,
)


class ScanAnalysisMixin:
    async def _scope_validation(self, context: ScanContext) -> ScanModuleResult:
        return ScanModuleResult(
            module=ScanModule.SCOPE_VALIDATION,
            status=ModuleStatus.COMPLETED,
            evidence={
                "target_ip": context.target_ip,
                "profile": context.profile.name.value,
                "allowed_cidrs": context.settings.allowed_cidrs,
                "authorization_ref": context.request.authorization_ref,
                "operator_id": context.request.operator_id,
            },
        )

    async def _exposure_analysis(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        findings: list[ScanFinding] = []
        for port in sorted(context.open_ports):
            exposure = SERVICE_EXPOSURE.get(port)
            if exposure is None:
                continue
            service, severity, remediation = exposure
            findings.append(
                self._finding(
                    module=ScanModule.EXPOSURE_ANALYSIS,
                    severity=severity,
                    title=f"Sensitive service reachable: {service}",
                    description=(
                        f"TCP/{port} accepted a connection inside the authorized lab scope. "
                        "Reachability alone does not prove a vulnerability, but it merits "
                        "access review."
                    ),
                    target_ip=context.target_ip,
                    port=port,
                    protocol="tcp",
                    confidence=90,
                    evidence={"service_hint": service, "source": "port-exposure-map"},
                    remediation=remediation,
                )
            )
        return ScanModuleResult(
            module=ScanModule.EXPOSURE_ANALYSIS,
            status=ModuleStatus.COMPLETED,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"sensitive_services_found": len(findings)},
        )

    def _header_findings(
        self,
        *,
        target_ip: str,
        port: int,
        scheme: str,
        headers: dict[str, str],
    ) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        checks = {
            "x-content-type-options": (
                "X-Content-Type-Options header missing",
                "Set X-Content-Type-Options: nosniff.",
            ),
        }
        if "text/html" in headers.get("content-type", "").lower():
            checks.update(
                {
                    "content-security-policy": (
                        "Content-Security-Policy header missing",
                        "Define a restrictive CSP appropriate for the application.",
                    ),
                    "referrer-policy": (
                        "Referrer-Policy header missing",
                        "Set a Referrer-Policy suitable for the application.",
                    ),
                }
            )
        for header, (title, remediation) in checks.items():
            if header not in headers:
                findings.append(
                    self._finding(
                        module=ScanModule.HTTP_HEADERS,
                        severity=Severity.LOW,
                        title=title,
                        description=f"The HTTP response did not include {header}.",
                        target_ip=target_ip,
                        port=port,
                        protocol=scheme,
                        confidence=70,
                        evidence={"missing_header": header},
                        remediation=remediation,
                    )
                )
        if scheme == "https" and "strict-transport-security" not in headers:
            findings.append(
                self._finding(
                    module=ScanModule.HTTP_HEADERS,
                    severity=Severity.MEDIUM,
                    title="HSTS header missing",
                    description="The HTTPS response did not include Strict-Transport-Security.",
                    target_ip=target_ip,
                    port=port,
                    protocol="https",
                    confidence=80,
                    evidence={"missing_header": "strict-transport-security"},
                    remediation="Enable HSTS after confirming all application paths support HTTPS.",
                )
            )
        server = headers.get("server")
        if server:
            findings.append(
                self._finding(
                    module=ScanModule.HTTP_HEADERS,
                    severity=Severity.LOW,
                    title="HTTP server banner exposed",
                    description="The Server response header discloses implementation detail.",
                    target_ip=target_ip,
                    port=port,
                    protocol=scheme,
                    confidence=85,
                    evidence={"server": server},
                    remediation="Minimize detailed server version disclosure where practical.",
                )
            )
        return findings

    def _certificate_findings(
        self,
        *,
        target_ip: str,
        port: int,
        version: str,
        days_remaining: int,
        self_signed: bool,
    ) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        if version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
            findings.append(
                self._finding(
                    module=ScanModule.TLS_INSPECTION,
                    severity=Severity.HIGH,
                    title="Legacy TLS protocol negotiated",
                    description=f"The service negotiated {version}.",
                    target_ip=target_ip,
                    port=port,
                    protocol="tls",
                    confidence=95,
                    evidence={"tls_version": version},
                    remediation="Require TLS 1.2 or newer and disable legacy protocol versions.",
                )
            )
        if days_remaining < 0:
            severity = Severity.CRITICAL
            title = "TLS certificate expired"
        elif days_remaining <= 14:
            severity = Severity.HIGH
            title = "TLS certificate expires within 14 days"
        elif days_remaining <= 30:
            severity = Severity.MEDIUM
            title = "TLS certificate expires within 30 days"
        elif days_remaining <= 60:
            severity = Severity.LOW
            title = "TLS certificate expires within 60 days"
        else:
            severity = None
            title = ""
        if severity is not None:
            findings.append(
                self._finding(
                    module=ScanModule.TLS_INSPECTION,
                    severity=severity,
                    title=title,
                    description=f"Certificate lifetime remaining: {days_remaining} days.",
                    target_ip=target_ip,
                    port=port,
                    protocol="tls",
                    confidence=100,
                    evidence={"days_remaining": days_remaining},
                    remediation="Renew and deploy the certificate before service impact occurs.",
                )
            )
        if self_signed:
            findings.append(
                self._finding(
                    module=ScanModule.TLS_INSPECTION,
                    severity=Severity.LOW,
                    title="Self-signed TLS certificate",
                    description="The certificate subject and issuer are identical.",
                    target_ip=target_ip,
                    port=port,
                    protocol="tls",
                    confidence=85,
                    evidence={"self_signed": True},
                    remediation=(
                        "Use a trusted internal or public CA where client trust distribution "
                        "is required."
                    ),
                )
            )
        return findings

    def _path_finding(
        self,
        *,
        target_ip: str,
        port: int,
        scheme: str,
        path: str,
        status_code: int,
    ) -> ScanFinding | None:
        if status_code < 200 or status_code >= 400:
            return None
        if path in {"/metrics", "/server-status"}:
            severity = Severity.MEDIUM
            title = "Operational telemetry endpoint reachable"
            remediation = "Restrict operational telemetry endpoints to trusted monitoring networks."
        elif path in {"/openapi.json", "/swagger.json"}:
            severity = Severity.LOW
            title = "API schema endpoint reachable"
            remediation = "Confirm public schema exposure is intentional and contains no secrets."
        elif path == "/actuator/health":
            severity = Severity.LOW
            title = "Application health endpoint reachable"
            remediation = (
                "Expose only minimal health data and restrict detailed actuator endpoints."
            )
        elif path == "/admin/":
            severity = Severity.INFO
            title = "Administrative path reachable"
            remediation = "Require strong authentication and restrict the administrative interface."
        else:
            return None
        return self._finding(
            module=ScanModule.WEB_PATHS,
            severity=severity,
            title=title,
            description=f"HEAD {path} returned HTTP {status_code}.",
            target_ip=target_ip,
            port=port,
            protocol=scheme,
            confidence=75,
            evidence={"path": path, "status_code": status_code},
            remediation=remediation,
        )

    def _finding(
        self,
        *,
        module: ScanModule,
        severity: Severity,
        title: str,
        description: str,
        target_ip: str,
        port: int | None,
        protocol: str,
        confidence: int,
        evidence: dict[str, Any],
        remediation: str | None,
    ) -> ScanFinding:
        raw_id = f"{module.value}|{target_ip}|{port}|{protocol}|{title}"
        finding_id = f"fnd_{hashlib.sha256(raw_id.encode()).hexdigest()[:16]}"
        return ScanFinding(
            finding_id=finding_id,
            module=module,
            severity=severity,
            title=title,
            description=description,
            target_ip=target_ip,
            port=port,
            protocol=protocol,  # type: ignore[arg-type]
            confidence=confidence,
            evidence=evidence,
            remediation=remediation,
        )

    @staticmethod
    def _deduplicate_findings(findings: Iterable[ScanFinding]) -> list[ScanFinding]:
        unique: dict[str, ScanFinding] = {}
        for finding in findings:
            unique[finding.finding_id] = finding
        return sorted(
            unique.values(),
            key=lambda finding: (
                -SEVERITY_RANK[finding.severity],
                finding.port or 0,
                finding.title,
            ),
        )

    @staticmethod
    def _duration_ms(started: float) -> int:
        return max(0, round((perf_counter() - started) * 1000))

