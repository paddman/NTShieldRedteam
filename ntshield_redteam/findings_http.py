from __future__ import annotations

from ntshield_redteam.findings_core import make_finding
from ntshield_redteam.schemas import ScanFinding, ServiceObservation, Severity


def analyze_http(target_ip: str, observation: ServiceObservation) -> list[ScanFinding]:
    http = observation.http
    if not http or "status_code" not in http:
        return []

    findings: list[ScanFinding] = []
    headers = {str(k).lower(): str(v) for k, v in http.get("headers", {}).items()}
    scheme = str(http.get("scheme", "http"))
    port = observation.port

    if "content-security-policy" not in headers:
        findings.append(
            make_finding(
                check_id="http-security-headers",
                title="Content-Security-Policy header is missing",
                severity=Severity.LOW,
                confidence=0.88,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"status_code": http.get("status_code")},
                remediation="Deploy a restrictive Content-Security-Policy tailored to the application.",
                tags=["web", "security-header", "hardening"],
                discriminator="missing-csp",
            )
        )

    has_frame_control = "x-frame-options" in headers or "frame-ancestors" in headers.get(
        "content-security-policy", ""
    ).lower()
    if not has_frame_control:
        findings.append(
            make_finding(
                check_id="http-security-headers",
                title="Anti-clickjacking control is missing",
                severity=Severity.LOW,
                confidence=0.82,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"checked": ["X-Frame-Options", "CSP frame-ancestors"]},
                remediation="Set CSP frame-ancestors and/or X-Frame-Options according to embedding requirements.",
                tags=["web", "security-header", "clickjacking"],
                discriminator="missing-frame-control",
            )
        )

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            make_finding(
                check_id="http-security-headers",
                title="X-Content-Type-Options nosniff is missing",
                severity=Severity.LOW,
                confidence=0.84,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"observed": headers.get("x-content-type-options")},
                remediation="Set X-Content-Type-Options: nosniff on web responses.",
                tags=["web", "security-header", "hardening"],
                discriminator="missing-nosniff",
            )
        )

    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            make_finding(
                check_id="http-security-headers",
                title="HSTS is missing on an HTTPS service",
                severity=Severity.MEDIUM,
                confidence=0.86,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"status_code": http.get("status_code")},
                remediation="Enable Strict-Transport-Security after confirming all application paths support HTTPS.",
                tags=["web", "security-header", "tls"],
                discriminator="missing-hsts",
            )
        )

    server = headers.get("server")
    if server:
        findings.append(
            make_finding(
                check_id="http-information-disclosure",
                title="HTTP Server header discloses implementation details",
                severity=Severity.INFO,
                confidence=0.95,
                target_ip=target_ip,
                port=port,
                protocol=scheme,
                evidence={"server": server[:160]},
                remediation="Reduce unnecessary server/version disclosure where operationally practical.",
                tags=["web", "information-disclosure"],
                discriminator="server-header",
            )
        )

    for cookie in http.get("cookies", []):
        name = str(cookie.get("name", "cookie"))[:80]
        if scheme == "https" and not bool(cookie.get("secure")):
            findings.append(
                make_finding(
                    check_id="http-cookie-flags",
                    title=f"Cookie {name} is missing the Secure flag",
                    severity=Severity.MEDIUM,
                    confidence=0.90,
                    target_ip=target_ip,
                    port=port,
                    protocol=scheme,
                    evidence={"cookie_name": name},
                    remediation="Mark session and sensitive cookies Secure when they are delivered over HTTPS.",
                    tags=["web", "cookie", "session"],
                    discriminator=f"cookie-secure:{name}",
                )
            )
        if not bool(cookie.get("httponly")):
            findings.append(
                make_finding(
                    check_id="http-cookie-flags",
                    title=f"Cookie {name} is missing the HttpOnly flag",
                    severity=Severity.LOW,
                    confidence=0.86,
                    target_ip=target_ip,
                    port=port,
                    protocol=scheme,
                    evidence={"cookie_name": name},
                    remediation="Mark cookies that do not require JavaScript access as HttpOnly.",
                    tags=["web", "cookie", "session"],
                    discriminator=f"cookie-httponly:{name}",
                )
            )
        if not cookie.get("samesite"):
            findings.append(
                make_finding(
                    check_id="http-cookie-flags",
                    title=f"Cookie {name} has no SameSite attribute",
                    severity=Severity.LOW,
                    confidence=0.80,
                    target_ip=target_ip,
                    port=port,
                    protocol=scheme,
                    evidence={"cookie_name": name},
                    remediation="Set an appropriate SameSite policy for session and state-changing workflows.",
                    tags=["web", "cookie", "csrf"],
                    discriminator=f"cookie-samesite:{name}",
                )
            )

    return findings
