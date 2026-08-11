from __future__ import annotations

from hashlib import sha256
from typing import Any

from ntshield_redteam.findings_data import SERVICE_HINTS
from ntshield_redteam.schemas import ScanFinding, Severity


def infer_service(port: int, banner: str | None = None) -> str | None:
    if banner:
        normalized = banner.lower()
        if normalized.startswith("ssh-"):
            return "ssh"
        if "smtp" in normalized:
            return "smtp"
        if "ftp" in normalized:
            return "ftp"
    return SERVICE_HINTS.get(port)


def _finding_id(check_id: str, target_ip: str, port: int | None, discriminator: str) -> str:
    raw = f"{check_id}|{target_ip}|{port or 0}|{discriminator}".encode()
    return f"fnd_{sha256(raw).hexdigest()[:16]}"


def make_finding(
    *,
    check_id: str,
    title: str,
    severity: Severity,
    confidence: float,
    target_ip: str,
    port: int | None,
    protocol: str | None,
    evidence: dict[str, Any],
    remediation: str,
    tags: list[str],
    discriminator: str | None = None,
) -> ScanFinding:
    return ScanFinding(
        finding_id=_finding_id(check_id, target_ip, port, discriminator or title),
        check_id=check_id,
        title=title,
        severity=severity,
        confidence=confidence,
        target_ip=target_ip,
        port=port,
        protocol=protocol,
        evidence=evidence,
        remediation=remediation,
        tags=tags,
    )
