from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ntshield_redteam.schemas import Risk, ScanLevel, ScanProfileInfo

HIGH_VALUE_PORTS: tuple[int, ...] = (
    443,
    1080,
    1433,
    1521,
    1883,
    2049,
    2375,
    2376,
    3000,
    3128,
    3306,
    3389,
    4369,
    5000,
    5432,
    5601,
    5672,
    5900,
    5984,
    5985,
    5986,
    6379,
    6443,
    7001,
    8000,
    8008,
    8080,
    8081,
    8088,
    8181,
    8443,
    8500,
    8888,
    9000,
    9090,
    9092,
    9100,
    9200,
    9300,
    9443,
    10000,
    10250,
    11211,
    15672,
    27017,
)

QUICK_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1433,
    1521,
    2375,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
    9200,
    11211,
    27017,
)


def _range_plus_high(end_inclusive: int) -> tuple[int, ...]:
    return tuple(sorted(set(range(1, end_inclusive + 1)).union(HIGH_VALUE_PORTS)))


STANDARD_PORTS = _range_plus_high(256)
DEEP_PORTS = _range_plus_high(1024)
VALIDATION_PORTS = _range_plus_high(10_000)
FULL_SURFACE_PORTS = range(1, 65_536)


@dataclass(frozen=True, slots=True)
class ScanProfile:
    level: ScanLevel
    profile_id: str
    name: str
    description: str
    risk: Risk
    requires_approval: bool
    requires_authorization_ref: bool
    ports: Sequence[int]
    port_scope: str
    checks: tuple[str, ...]
    max_concurrency: int
    enrichment_concurrency: int
    connect_timeout_seconds: float
    request_timeout_seconds: float
    max_duration_seconds: int
    request_budget: int
    max_custom_ports: int
    max_banner_bytes: int
    path_probe_limit: int
    probe_http_on_all_open_ports: bool
    validation_enabled: bool

    @property
    def port_count(self) -> int:
        return len(self.ports)

    def public_info(self, *, enabled_by_default: bool) -> ScanProfileInfo:
        sample = list(self.ports[: min(20, len(self.ports))])
        return ScanProfileInfo(
            level=self.level,
            profile_id=self.profile_id,
            name=self.name,
            description=self.description,
            risk=self.risk,
            requires_approval=self.requires_approval,
            requires_authorization_ref=self.requires_authorization_ref,
            port_count=self.port_count,
            port_scope=self.port_scope,
            port_sample=sample,
            checks=list(self.checks),
            max_concurrency=self.max_concurrency,
            connect_timeout_seconds=self.connect_timeout_seconds,
            request_timeout_seconds=self.request_timeout_seconds,
            max_duration_seconds=self.max_duration_seconds,
            request_budget=self.request_budget,
            max_custom_ports=self.max_custom_ports,
            enabled_by_default=enabled_by_default,
        )


SCAN_PROFILES: dict[ScanLevel, ScanProfile] = {
    ScanLevel.QUICK: ScanProfile(
        level=ScanLevel.QUICK,
        profile_id="level-1-quick",
        name="Level 1 — Quick Discovery",
        description="ตรวจ TCP service สำคัญแบบเร็ว ไม่อ่าน payload และไม่ทำ validation เพิ่มเติม",
        risk=Risk.LOW,
        requires_approval=False,
        requires_authorization_ref=False,
        ports=QUICK_PORTS,
        port_scope="27 common infrastructure and application ports",
        checks=("tcp-connect", "service-hint", "exposure-review"),
        max_concurrency=32,
        enrichment_concurrency=8,
        connect_timeout_seconds=0.8,
        request_timeout_seconds=2.0,
        max_duration_seconds=20,
        request_budget=12,
        max_custom_ports=32,
        max_banner_bytes=0,
        path_probe_limit=0,
        probe_http_on_all_open_ports=False,
        validation_enabled=False,
    ),
    ScanLevel.STANDARD: ScanProfile(
        level=ScanLevel.STANDARD,
        profile_id="level-2-standard",
        name="Level 2 — Standard Surface",
        description="ตรวจพอร์ต 1–256 ร่วมกับพอร์ตบริการสำคัญ พร้อม HTTP/TLS metadata แบบ bounded",
        risk=Risk.LOW,
        requires_approval=False,
        requires_authorization_ref=False,
        ports=STANDARD_PORTS,
        port_scope="TCP 1-256 plus selected high-value service ports",
        checks=(
            "tcp-connect",
            "service-hint",
            "passive-banner",
            "http-headers",
            "tls-metadata",
            "exposure-review",
        ),
        max_concurrency=64,
        enrichment_concurrency=12,
        connect_timeout_seconds=0.9,
        request_timeout_seconds=3.0,
        max_duration_seconds=45,
        request_budget=40,
        max_custom_ports=512,
        max_banner_bytes=256,
        path_probe_limit=0,
        probe_http_on_all_open_ports=False,
        validation_enabled=False,
    ),
    ScanLevel.DEEP: ScanProfile(
        level=ScanLevel.DEEP,
        profile_id="level-3-deep",
        name="Level 3 — Deep Configuration",
        description="ตรวจพอร์ต 1–1024 และบริการสำคัญ พร้อม banner, TLS, HTTP, cookie และ path exposure",
        risk=Risk.MEDIUM,
        requires_approval=True,
        requires_authorization_ref=False,
        ports=DEEP_PORTS,
        port_scope="TCP 1-1024 plus selected high-value service ports",
        checks=(
            "tcp-connect",
            "service-hint",
            "passive-banner",
            "http-headers",
            "http-cookies",
            "http-safe-paths",
            "tls-certificate",
            "management-exposure",
            "exposure-review",
        ),
        max_concurrency=96,
        enrichment_concurrency=16,
        connect_timeout_seconds=1.0,
        request_timeout_seconds=3.5,
        max_duration_seconds=90,
        request_budget=100,
        max_custom_ports=2048,
        max_banner_bytes=512,
        path_probe_limit=5,
        probe_http_on_all_open_ports=False,
        validation_enabled=False,
    ),
    ScanLevel.VALIDATION: ScanProfile(
        level=ScanLevel.VALIDATION,
        profile_id="level-4-validation",
        name="Level 4 — Controlled Validation",
        description="ตรวจพอร์ต 1–10000 และทำ HTTP method/CORS/WAF canary validation แบบไม่ exploit",
        risk=Risk.HIGH,
        requires_approval=True,
        requires_authorization_ref=True,
        ports=VALIDATION_PORTS,
        port_scope="TCP 1-10000 plus selected high-value service ports",
        checks=(
            "tcp-connect",
            "service-hint",
            "passive-banner",
            "http-headers",
            "http-cookies",
            "http-safe-paths",
            "http-methods",
            "cors-preflight",
            "waf-benign-canary",
            "tls-certificate",
            "management-exposure",
            "exposure-review",
        ),
        max_concurrency=160,
        enrichment_concurrency=24,
        connect_timeout_seconds=1.0,
        request_timeout_seconds=4.0,
        max_duration_seconds=180,
        request_budget=220,
        max_custom_ports=10_000,
        max_banner_bytes=768,
        path_probe_limit=8,
        probe_http_on_all_open_ports=True,
        validation_enabled=True,
    ),
    ScanLevel.FULL_SURFACE: ScanProfile(
        level=ScanLevel.FULL_SURFACE,
        profile_id="level-5-full-surface",
        name="Level 5 — Full TCP Surface",
        description="ตรวจ TCP 1–65535 พร้อม controlled validation; ปิดไว้โดยค่าเริ่มต้นและต้องยืนยันสิทธิ์",
        risk=Risk.HIGH,
        requires_approval=True,
        requires_authorization_ref=True,
        ports=FULL_SURFACE_PORTS,
        port_scope="Full TCP port range 1-65535",
        checks=(
            "tcp-connect-full-range",
            "service-hint",
            "passive-banner",
            "http-headers",
            "http-cookies",
            "http-safe-paths",
            "http-methods",
            "cors-preflight",
            "waf-benign-canary",
            "tls-certificate",
            "management-exposure",
            "exposure-review",
        ),
        max_concurrency=256,
        enrichment_concurrency=32,
        connect_timeout_seconds=0.8,
        request_timeout_seconds=4.0,
        max_duration_seconds=600,
        request_budget=300,
        max_custom_ports=65_535,
        max_banner_bytes=1024,
        path_probe_limit=8,
        probe_http_on_all_open_ports=True,
        validation_enabled=True,
    ),
}


def get_scan_profile(level: ScanLevel | int) -> ScanProfile:
    return SCAN_PROFILES[ScanLevel(level)]


def list_scan_profiles(*, max_scan_level: int, enable_validation: bool, enable_level5: bool) -> list[ScanProfileInfo]:
    result: list[ScanProfileInfo] = []
    for level in ScanLevel:
        profile = SCAN_PROFILES[level]
        enabled = int(level) <= max_scan_level
        if level == ScanLevel.VALIDATION:
            enabled = enabled and enable_validation
        if level == ScanLevel.FULL_SURFACE:
            enabled = enabled and enable_level5
        result.append(profile.public_info(enabled_by_default=enabled))
    return result
