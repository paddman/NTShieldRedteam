from __future__ import annotations

from ntshield_redteam.findings import analyze_observation, build_summary, deduplicate_findings
from ntshield_redteam.schemas import ServiceObservation, Severity


def test_high_risk_management_service_exposure_is_reported() -> None:
    observation = ServiceObservation(port=2375, service_hint="docker-api-plain")
    findings = analyze_observation("10.77.1.10", observation)

    exposure = next(item for item in findings if item.check_id == "service-exposure")
    assert exposure.severity == Severity.HIGH
    assert "Docker API" in exposure.title
    assert exposure.evidence["state"] == "open"


def test_http_headers_and_cookie_flags_are_analyzed() -> None:
    observation = ServiceObservation(
        port=443,
        service_hint="https",
        http={
            "scheme": "https",
            "status_code": 200,
            "headers": {"server": "Example/1.2"},
            "cookies": [
                {
                    "name": "session",
                    "secure": False,
                    "httponly": False,
                    "samesite": None,
                }
            ],
        },
    )
    findings = analyze_observation("10.77.1.10", observation)
    titles = {item.title for item in findings}

    assert "Content-Security-Policy header is missing" in titles
    assert "HSTS is missing on an HTTPS service" in titles
    assert "Cookie session is missing the Secure flag" in titles
    assert "Cookie session is missing the HttpOnly flag" in titles
    assert "Cookie session has no SameSite attribute" in titles


def test_tls_and_controlled_validation_findings_are_reported() -> None:
    observation = ServiceObservation(
        port=8443,
        http={"scheme": "https", "status_code": 200, "headers": {}, "cookies": []},
        tls={
            "negotiated": True,
            "version": "TLSv1.0",
            "cipher": "RC4-SHA",
            "days_remaining": -2,
            "self_signed": True,
            "subject": "CN=lab",
            "issuer": "CN=lab",
        },
        validation={
            "cors": {"allow_origin": "*", "allow_credentials": "true"},
            "allowed_methods": ["GET", "TRACE"],
        },
    )
    findings = analyze_observation("10.77.1.10", observation)
    titles = {item.title for item in findings}

    assert "TLS certificate is expired" in titles
    assert "Legacy TLS protocol negotiated: TLSv1.0" in titles
    assert "Weak TLS cipher was negotiated" in titles
    assert "CORS allows wildcard origin with credentials" in titles
    assert "Potentially dangerous HTTP methods are advertised" in titles


def test_deduplication_and_summary_are_deterministic() -> None:
    observation = ServiceObservation(port=5900, service_hint="vnc")
    findings = analyze_observation("10.77.1.10", observation)
    deduplicated = deduplicate_findings([*findings, *findings])
    summary = build_summary(deduplicated, open_port_count=1, service_count=1)

    assert len(deduplicated) == len(findings)
    assert summary.highest_severity == Severity.HIGH
    assert summary.risk_score > 0
    assert summary.open_port_count == 1
    assert summary.finding_count == len(deduplicated)
