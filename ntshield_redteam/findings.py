from __future__ import annotations

from typing import Iterable

from ntshield_redteam.findings_core import infer_service, make_finding
from ntshield_redteam.findings_data import (
    EXPOSURE_RULES,
    GREETING_PORTS,
    HTTP_PORTS,
    SEVERITY_ORDER,
    SEVERITY_WEIGHT,
    TLS_PORTS,
)
from ntshield_redteam.findings_http import analyze_http
from ntshield_redteam.findings_tls import analyze_tls
from ntshield_redteam.findings_web import analyze_paths, analyze_validation
from ntshield_redteam.schemas import ScanFinding, ScanSummary, ServiceObservation, Severity


def analyze_observation(target_ip: str, observation: ServiceObservation) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    port = observation.port

    rule = EXPOSURE_RULES.get(port)
    if rule:
        severity, title, remediation, tags = rule
        findings.append(
            make_finding(
                check_id="service-exposure",
                title=title,
                severity=severity,
                confidence=0.72,
                target_ip=target_ip,
                port=port,
                protocol="tcp",
                evidence={"service_hint": observation.service_hint, "state": "open"},
                remediation=remediation,
                tags=tags,
            )
        )

    findings.extend(analyze_http(target_ip, observation))
    findings.extend(analyze_tls(target_ip, observation))
    findings.extend(analyze_paths(target_ip, observation))
    findings.extend(analyze_validation(target_ip, observation))
    return findings


def deduplicate_findings(findings: Iterable[ScanFinding]) -> list[ScanFinding]:
    unique: dict[str, ScanFinding] = {}
    for finding in findings:
        existing = unique.get(finding.finding_id)
        if existing is None or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[existing.severity]:
            unique[finding.finding_id] = finding
    return sorted(
        unique.values(),
        key=lambda item: (-SEVERITY_ORDER[item.severity], -item.confidence, item.title),
    )


def build_summary(
    findings: list[ScanFinding], *, open_port_count: int, service_count: int
) -> ScanSummary:
    counts = {severity.value: 0 for severity in Severity}
    score = 0
    highest: Severity | None = None
    for finding in findings:
        counts[finding.severity.value] += 1
        score += SEVERITY_WEIGHT[finding.severity]
        if highest is None or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[highest]:
            highest = finding.severity

    return ScanSummary(
        risk_score=min(score, 100),
        open_port_count=open_port_count,
        service_count=service_count,
        finding_count=len(findings),
        severity_counts=counts,
        highest_severity=highest,
        top_findings=[finding.title for finding in findings[:5]],
    )
