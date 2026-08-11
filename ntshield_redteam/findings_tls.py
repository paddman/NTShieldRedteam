from __future__ import annotations

from ntshield_redteam.findings_core import make_finding
from ntshield_redteam.schemas import ScanFinding, ServiceObservation, Severity


def analyze_tls(target_ip: str, observation: ServiceObservation) -> list[ScanFinding]:
    tls = observation.tls
    if not tls or not tls.get("negotiated"):
        return []

    findings: list[ScanFinding] = []
    port = observation.port
    days_remaining = tls.get("days_remaining")
    if isinstance(days_remaining, int):
        if days_remaining < 0:
            findings.append(
                make_finding(
                    check_id="tls-certificate",
                    title="TLS certificate is expired",
                    severity=Severity.HIGH,
                    confidence=0.99,
                    target_ip=target_ip,
                    port=port,
                    protocol="tls",
                    evidence={"not_after": tls.get("not_after"), "days_remaining": days_remaining},
                    remediation="Replace the expired certificate and verify automated renewal and deployment.",
                    tags=["tls", "certificate", "availability"],
                    discriminator="certificate-expired",
                )
            )
        elif days_remaining <= 30:
            findings.append(
                make_finding(
                    check_id="tls-certificate",
                    title="TLS certificate expires within 30 days",
                    severity=Severity.MEDIUM,
                    confidence=0.98,
                    target_ip=target_ip,
                    port=port,
                    protocol="tls",
                    evidence={"not_after": tls.get("not_after"), "days_remaining": days_remaining},
                    remediation="Renew and deploy the certificate before expiration; validate renewal monitoring.",
                    tags=["tls", "certificate", "availability"],
                    discriminator="certificate-expiring",
                )
            )

    if tls.get("self_signed"):
        findings.append(
            make_finding(
                check_id="tls-certificate",
                title="TLS certificate appears self-signed",
                severity=Severity.LOW,
                confidence=0.82,
                target_ip=target_ip,
                port=port,
                protocol="tls",
                evidence={"subject": tls.get("subject"), "issuer": tls.get("issuer")},
                remediation="Use a certificate issued by the organization's trusted CA where clients require trust validation.",
                tags=["tls", "certificate", "trust"],
                discriminator="certificate-self-signed",
            )
        )

    version = str(tls.get("version", ""))
    if version in {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"}:
        findings.append(
            make_finding(
                check_id="tls-protocol",
                title=f"Legacy TLS protocol negotiated: {version}",
                severity=Severity.HIGH,
                confidence=0.96,
                target_ip=target_ip,
                port=port,
                protocol="tls",
                evidence={"version": version, "cipher": tls.get("cipher")},
                remediation="Disable obsolete SSL/TLS protocol versions and require TLS 1.2 or newer.",
                tags=["tls", "cryptography", "legacy-protocol"],
                discriminator=f"legacy:{version}",
            )
        )

    cipher = str(tls.get("cipher", "")).upper()
    if any(token in cipher for token in ("NULL", "EXPORT", "RC4", "3DES", "DES-CBC")):
        findings.append(
            make_finding(
                check_id="tls-cipher",
                title="Weak TLS cipher was negotiated",
                severity=Severity.HIGH,
                confidence=0.92,
                target_ip=target_ip,
                port=port,
                protocol="tls",
                evidence={"cipher": tls.get("cipher"), "version": version},
                remediation="Disable weak cipher suites and prefer modern AEAD suites.",
                tags=["tls", "cryptography", "weak-cipher"],
                discriminator=f"weak-cipher:{cipher}",
            )
        )

    return findings
