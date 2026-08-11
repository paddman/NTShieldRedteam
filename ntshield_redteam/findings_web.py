from __future__ import annotations

from ntshield_redteam.findings_core import make_finding
from ntshield_redteam.findings_data import SAFE_PATH_RULES
from ntshield_redteam.schemas import ScanFinding, ServiceObservation, Severity


def analyze_paths(target_ip: str, observation: ServiceObservation) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    scheme = str(observation.http.get("scheme", "http"))
    for path_result in observation.paths:
        path = str(path_result.get("path", ""))
        status_code = path_result.get("status_code")
        if status_code not in {200, 201, 202, 204}:
            continue
        rule = SAFE_PATH_RULES.get(path)
        if not rule:
            continue
        severity, title, remediation, tags = rule
        findings.append(
            make_finding(
                check_id="http-safe-path-exposure",
                title=title,
                severity=severity,
                confidence=0.78,
                target_ip=target_ip,
                port=observation.port,
                protocol=scheme,
                evidence={
                    "path": path,
                    "status_code": status_code,
                    "content_type": path_result.get("content_type"),
                },
                remediation=remediation,
                tags=tags,
                discriminator=path,
            )
        )
    return findings


def analyze_validation(target_ip: str, observation: ServiceObservation) -> list[ScanFinding]:
    validation = observation.validation
    if not validation:
        return []

    findings: list[ScanFinding] = []
    scheme = str(observation.http.get("scheme", "http"))
    port = observation.port

    cors = validation.get("cors") or {}
    allow_origin = str(cors.get("allow_origin", ""))
    allow_credentials = str(cors.get("allow_credentials", "")).lower() == "true"
    if allow_origin == "*" and allow_credentials:
        findings.append(
            make_finding(
                check_id="cors-policy",
                title="CORS allows wildcard origin with credentials",
                severity=Severity.HIGH,
                confidence=0.92,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"allow_origin": "*", "allow_credentials": True},
                remediation="Do not combine wildcard origins with credentialed cross-origin access; allow only trusted origins.",
                tags=["web", "cors", "access-control"],
                discriminator="wildcard-credentials",
            )
        )
    elif allow_origin == "*":
        findings.append(
            make_finding(
                check_id="cors-policy",
                title="CORS allows any origin",
                severity=Severity.LOW,
                confidence=0.76,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"allow_origin": "*", "allow_credentials": allow_credentials},
                remediation="Confirm public cross-origin access is intentional; otherwise restrict allowed origins.",
                tags=["web", "cors", "access-control"],
                discriminator="wildcard-origin",
            )
        )

    methods = {str(method).upper() for method in validation.get("allowed_methods", [])}
    dangerous = sorted(methods.intersection({"TRACE", "CONNECT"}))
    if dangerous:
        findings.append(
            make_finding(
                check_id="http-methods",
                title="Potentially dangerous HTTP methods are advertised",
                severity=Severity.MEDIUM,
                confidence=0.62,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"methods": dangerous},
                remediation="Disable HTTP methods that are not explicitly required by the application or reverse proxy.",
                tags=["web", "http-method", "hardening"],
                discriminator=",".join(dangerous),
            )
        )

    return findings
