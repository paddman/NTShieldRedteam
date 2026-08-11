from __future__ import annotations

from dataclasses import dataclass

from ntshield_redteam.schemas import Risk, ScanModule, ScanPlan, ScanProfileName


QUICK_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    389,
    443,
    445,
    465,
    587,
    636,
    993,
    995,
    1433,
    1521,
    2049,
    2375,
    2376,
    3000,
    3306,
    3389,
    5432,
    5601,
    5672,
    5900,
    5985,
    5986,
    6379,
    6443,
    8080,
    8081,
    8443,
    8888,
    9000,
    9090,
    9200,
    9300,
    10250,
    11211,
    27017,
)

HIGH_VALUE_PORTS = (
    1080,
    1883,
    2181,
    2375,
    2376,
    3000,
    3306,
    3389,
    4369,
    5000,
    5432,
    5601,
    5672,
    5900,
    5985,
    5986,
    6379,
    6443,
    7001,
    8000,
    8080,
    8081,
    8200,
    8443,
    8888,
    9000,
    9090,
    9200,
    9300,
    10250,
    11211,
    15672,
    27017,
)

HTTP_PORTS = frozenset(
    {
        80,
        3000,
        5000,
        5601,
        5985,
        7001,
        8000,
        8080,
        8081,
        8200,
        8888,
        9000,
        9090,
        9200,
        15672,
    }
)
TLS_PORTS = frozenset({443, 465, 636, 993, 995, 2376, 5986, 6443, 8443})

SAFE_WEB_PATHS = (
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/metrics",
    "/server-status",
    "/actuator/health",
    "/admin/",
)


@dataclass(frozen=True, slots=True)
class ScanProfileDefinition:
    name: ScanProfileName
    level: int
    title: str
    description: str
    risk: Risk
    requires_approval: bool
    requires_exhaustive_enable: bool
    port_ranges: tuple[tuple[int, int], ...]
    extra_ports: tuple[int, ...]
    modules: tuple[ScanModule, ...]
    concurrency: int
    connect_timeout_seconds: float
    max_followup_ports: int

    def ports(self) -> list[int]:
        ports: set[int] = set(self.extra_ports)
        for start, end in self.port_ranges:
            ports.update(range(start, end + 1))
        return sorted(port for port in ports if 1 <= port <= 65535)

    @property
    def port_count(self) -> int:
        return len(self.ports())

    def estimated_network_operations(self) -> int:
        operations = self.port_count if ScanModule.TCP_CONNECT in self.modules else 0
        followups = min(self.max_followup_ports, self.port_count)
        if ScanModule.SERVICE_BANNER in self.modules:
            operations += followups
        if ScanModule.HTTP_HEADERS in self.modules:
            operations += followups
        if ScanModule.TLS_INSPECTION in self.modules:
            operations += followups
        if ScanModule.HTTP_METHODS in self.modules:
            operations += followups
        if ScanModule.WEB_PATHS in self.modules:
            operations += followups * len(SAFE_WEB_PATHS)
        if ScanModule.REVERSE_DNS in self.modules:
            operations += 1
        return operations

    def to_plan(self, *, concurrency_cap: int) -> ScanPlan:
        ports = self.ports()
        preview = ports[:16]
        if ports and len(ports) > 16:
            preview.extend(
                port for port in self.extra_ports if port not in preview
            )
            preview = sorted(set(preview))[:32]

        warnings = [
            "Live scans require authorized=true and an allowlisted private target.",
            (
                "The scanner performs bounded discovery only; exploit payloads and "
                "credential attacks are absent."
            ),
        ]
        if self.requires_approval:
            warnings.append("Live execution requires a valid human approval code.")
        if self.requires_exhaustive_enable:
            warnings.append(
                "Exhaustive live execution is disabled unless NTSHIELD_SCAN_ENABLE_EXHAUSTIVE=true."
            )

        return ScanPlan(
            profile=self.name,
            level=self.level,
            title=self.title,
            risk=self.risk,
            requires_approval=self.requires_approval,
            port_count=len(ports),
            port_preview=preview,
            modules=list(self.modules),
            concurrency=min(self.concurrency, concurrency_cap) if self.concurrency else 0,
            connect_timeout_seconds=self.connect_timeout_seconds,
            max_followup_ports=self.max_followup_ports,
            estimated_network_operations=self.estimated_network_operations(),
            warnings=warnings,
        )


PROFILES: dict[ScanProfileName, ScanProfileDefinition] = {
    ScanProfileName.PASSIVE: ScanProfileDefinition(
        name=ScanProfileName.PASSIVE,
        level=0,
        title="L0 Passive plan and scope validation",
        description="No packets are sent. Validates scope and renders the exact execution plan.",
        risk=Risk.LOW,
        requires_approval=False,
        requires_exhaustive_enable=False,
        port_ranges=(),
        extra_ports=(),
        modules=(ScanModule.SCOPE_VALIDATION,),
        concurrency=0,
        connect_timeout_seconds=0,
        max_followup_ports=0,
    ),
    ScanProfileName.QUICK: ScanProfileDefinition(
        name=ScanProfileName.QUICK,
        level=1,
        title="L1 Quick exposure scan",
        description=(
            "TCP connect discovery on a compact set of common and high-value service ports."
        ),
        risk=Risk.LOW,
        requires_approval=False,
        requires_exhaustive_enable=False,
        port_ranges=(),
        extra_ports=QUICK_PORTS,
        modules=(
            ScanModule.SCOPE_VALIDATION,
            ScanModule.TCP_CONNECT,
            ScanModule.EXPOSURE_ANALYSIS,
        ),
        concurrency=32,
        connect_timeout_seconds=0.6,
        max_followup_ports=64,
    ),
    ScanProfileName.STANDARD: ScanProfileDefinition(
        name=ScanProfileName.STANDARD,
        level=2,
        title="L2 Standard service posture scan",
        description=(
            "Scans TCP 1-1024 plus selected infrastructure ports, then performs bounded banner, "
            "HTTP header and TLS certificate inspection."
        ),
        risk=Risk.MEDIUM,
        requires_approval=False,
        requires_exhaustive_enable=False,
        port_ranges=((1, 1024),),
        extra_ports=HIGH_VALUE_PORTS,
        modules=(
            ScanModule.SCOPE_VALIDATION,
            ScanModule.TCP_CONNECT,
            ScanModule.EXPOSURE_ANALYSIS,
            ScanModule.SERVICE_BANNER,
            ScanModule.HTTP_HEADERS,
            ScanModule.TLS_INSPECTION,
        ),
        concurrency=64,
        connect_timeout_seconds=0.8,
        max_followup_ports=96,
    ),
    ScanProfileName.DEEP: ScanProfileDefinition(
        name=ScanProfileName.DEEP,
        level=3,
        title="L3 Deep configuration validation",
        description=(
            "Scans TCP 1-10000 plus selected infrastructure ports and adds HTTP method, safe-path "
            "and reverse-DNS checks. Human approval is mandatory for live execution."
        ),
        risk=Risk.HIGH,
        requires_approval=True,
        requires_exhaustive_enable=False,
        port_ranges=((1, 10000),),
        extra_ports=HIGH_VALUE_PORTS,
        modules=(
            ScanModule.SCOPE_VALIDATION,
            ScanModule.TCP_CONNECT,
            ScanModule.EXPOSURE_ANALYSIS,
            ScanModule.SERVICE_BANNER,
            ScanModule.HTTP_HEADERS,
            ScanModule.TLS_INSPECTION,
            ScanModule.HTTP_METHODS,
            ScanModule.WEB_PATHS,
            ScanModule.REVERSE_DNS,
        ),
        concurrency=96,
        connect_timeout_seconds=1.0,
        max_followup_ports=128,
    ),
    ScanProfileName.EXHAUSTIVE: ScanProfileDefinition(
        name=ScanProfileName.EXHAUSTIVE,
        level=4,
        title="L4 Exhaustive TCP exposure assessment",
        description=(
            "Scans all TCP ports and applies the same non-exploit follow-up checks as L3. "
            "It is disabled by default and intended only for isolated maintenance windows."
        ),
        risk=Risk.CRITICAL,
        requires_approval=True,
        requires_exhaustive_enable=True,
        port_ranges=((1, 65535),),
        extra_ports=(),
        modules=(
            ScanModule.SCOPE_VALIDATION,
            ScanModule.TCP_CONNECT,
            ScanModule.EXPOSURE_ANALYSIS,
            ScanModule.SERVICE_BANNER,
            ScanModule.HTTP_HEADERS,
            ScanModule.TLS_INSPECTION,
            ScanModule.HTTP_METHODS,
            ScanModule.WEB_PATHS,
            ScanModule.REVERSE_DNS,
        ),
        concurrency=128,
        connect_timeout_seconds=0.75,
        max_followup_ports=256,
    ),
}


def get_scan_profile(name: ScanProfileName | str) -> ScanProfileDefinition:
    return PROFILES[ScanProfileName(name)]


def list_scan_profiles(*, concurrency_cap: int) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for definition in sorted(PROFILES.values(), key=lambda item: item.level):
        plan = definition.to_plan(concurrency_cap=concurrency_cap)
        rows.append(
            {
                **plan.model_dump(mode="json"),
                "description": definition.description,
                "live_enabled_by_default": not definition.requires_exhaustive_enable,
            }
        )
    return rows
