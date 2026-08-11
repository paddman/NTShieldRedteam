from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from ntshield_redteam.config import Settings
from ntshield_redteam.scan_profiles import HTTP_PORTS, TLS_PORTS, ScanProfileDefinition
from ntshield_redteam.schemas import ScanRequest, Severity


SERVICE_EXPOSURE: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP", Severity.MEDIUM, "Prefer SFTP/FTPS and restrict administrative access."),
    23: ("Telnet", Severity.HIGH, "Disable Telnet and use SSH with strong authentication."),
    111: ("RPCBind", Severity.MEDIUM, "Restrict RPC services to the required management segment."),
    139: ("NetBIOS", Severity.MEDIUM, "Restrict legacy Windows file-sharing exposure."),
    445: ("SMB", Severity.MEDIUM, "Limit SMB to approved hosts and require modern SMB security."),
    1433: ("Microsoft SQL Server", Severity.MEDIUM, "Restrict database access by network policy."),
    1521: ("Oracle Database", Severity.MEDIUM, "Restrict database listeners to application tiers."),
    2049: ("NFS", Severity.MEDIUM, "Restrict NFS exports and validate root-squash settings."),
    2375: (
        "Docker API without TLS",
        Severity.CRITICAL,
        "Disable unauthenticated Docker TCP access or protect it with mTLS and firewall rules.",
    ),
    3306: ("MySQL", Severity.MEDIUM, "Restrict database access to approved application hosts."),
    3389: ("RDP", Severity.MEDIUM, "Use an access gateway, MFA and network-level restrictions."),
    5432: (
        "PostgreSQL",
        Severity.MEDIUM,
        "Restrict database access to approved application hosts.",
    ),
    5900: (
        "VNC",
        Severity.HIGH,
        "Place VNC behind a secure gateway and require strong encryption.",
    ),
    6379: (
        "Redis",
        Severity.HIGH,
        "Bind Redis to trusted interfaces and require authentication/TLS.",
    ),
    9200: (
        "Elasticsearch",
        Severity.HIGH,
        "Require authentication and restrict the REST API to trusted application tiers.",
    ),
    10250: (
        "Kubernetes kubelet",
        Severity.HIGH,
        "Restrict kubelet access and enforce authenticated, authorized requests.",
    ),
    11211: (
        "Memcached",
        Severity.HIGH,
        "Bind Memcached to private interfaces and restrict access at the network layer.",
    ),
    27017: (
        "MongoDB",
        Severity.HIGH,
        "Require authentication/TLS and restrict database access to approved hosts.",
    ),
}

SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
SEVERITY_WEIGHT = {
    Severity.INFO: 0.5,
    Severity.LOW: 3.0,
    Severity.MEDIUM: 8.0,
    Severity.HIGH: 20.0,
    Severity.CRITICAL: 35.0,
}


class OperationBudget:
    def __init__(self, maximum: int) -> None:
        self.maximum = max(0, maximum)
        self.used = 0
        self._lock = asyncio.Lock()

    async def take(self, count: int = 1) -> bool:
        async with self._lock:
            if self.used + count > self.maximum:
                return False
            self.used += count
            return True

    @property
    def exhausted(self) -> bool:
        return self.used >= self.maximum


@dataclass(slots=True)
class ScanContext:
    request: ScanRequest
    profile: ScanProfileDefinition
    settings: Settings
    target_ip: str
    concurrency: int
    budget: OperationBudget
    semaphore: asyncio.Semaphore
    open_ports: dict[int, float] = field(default_factory=dict)
    banners: dict[int, str] = field(default_factory=dict)

    def followup_ports(self) -> list[int]:
        limit = min(self.profile.max_followup_ports, self.settings.scan_max_followup_ports)
        priority = set(SERVICE_EXPOSURE) | set(HTTP_PORTS) | set(TLS_PORTS)
        return sorted(self.open_ports, key=lambda port: (port not in priority, port))[:limit]

    def web_ports(self) -> list[tuple[int, str]]:
        candidates: list[tuple[int, str]] = []
        for port in self.followup_ports():
            if port in TLS_PORTS:
                candidates.append((port, "https"))
            elif port in HTTP_PORTS:
                candidates.append((port, "http"))
        return candidates
