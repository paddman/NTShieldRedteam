from __future__ import annotations

import asyncio
from contextlib import suppress
from time import perf_counter
from typing import Any

from ntshield_redteam.scan_runtime import ScanContext
from ntshield_redteam.schemas import (
    ModuleStatus,
    ScanFinding,
    ScanModule,
    ScanModuleResult,
    Severity,
)


class TcpScanMixin:
    async def _tcp_connect(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        ports = context.profile.ports()
        scanned = 0
        chunk_size = max(64, context.concurrency * 4)

        async def check(port: int) -> tuple[int, float] | None:
            if not await context.budget.take():
                return None
            start = perf_counter()
            writer: asyncio.StreamWriter | None = None
            try:
                async with context.semaphore:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(context.target_ip, port),
                        timeout=context.profile.connect_timeout_seconds,
                    )
                return port, round((perf_counter() - start) * 1000, 2)
            except (TimeoutError, OSError, asyncio.CancelledError):
                return None
            finally:
                if writer is not None:
                    writer.close()
                    with suppress(Exception):
                        await writer.wait_closed()

        for offset in range(0, len(ports), chunk_size):
            if context.budget.exhausted:
                break
            chunk = ports[offset : offset + chunk_size]
            results = await asyncio.gather(*(check(port) for port in chunk))
            scanned += len(chunk)
            for item in results:
                if item is not None:
                    port, latency_ms = item
                    context.open_ports[port] = latency_ms

        reported_ports = sorted(context.open_ports)[: self.settings.scan_max_reported_open_ports]
        findings = [
            self._finding(
                module=ScanModule.TCP_CONNECT,
                severity=Severity.INFO,
                title="Open TCP port",
                description="A TCP connection completed within the configured scan timeout.",
                target_ip=context.target_ip,
                port=port,
                protocol="tcp",
                confidence=95,
                evidence={"latency_ms": context.open_ports[port]},
                remediation=(
                    "Confirm the service is required and restricted to approved network zones."
                ),
            )
            for port in reported_ports
        ]
        status = ModuleStatus.PARTIAL if scanned < len(ports) else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.TCP_CONNECT,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={
                "ports_planned": len(ports),
                "ports_scanned": scanned,
                "open_port_count": len(context.open_ports),
                "open_ports_reported": reported_ports,
                "report_truncated": len(context.open_ports) > len(reported_ports),
                "budget_exhausted": context.budget.exhausted,
            },
        )

    async def _service_banner(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        ports = context.followup_ports()
        banners: list[dict[str, Any]] = []
        findings: list[ScanFinding] = []
        budget_limited = False

        async def inspect(port: int) -> tuple[int, str] | None:
            nonlocal budget_limited
            if not await context.budget.take():
                budget_limited = True
                return None
            writer: asyncio.StreamWriter | None = None
            try:
                async with context.semaphore:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(context.target_ip, port),
                        timeout=context.profile.connect_timeout_seconds,
                    )
                    data = await asyncio.wait_for(
                        reader.read(context.settings.scan_max_response_bytes),
                        timeout=min(1.0, context.profile.connect_timeout_seconds),
                    )
                if not data:
                    return None
                text = data.decode("utf-8", errors="replace").strip().replace("\x00", "")
                return port, text[:512]
            except (TimeoutError, OSError, asyncio.CancelledError):
                return None
            finally:
                if writer is not None:
                    writer.close()
                    with suppress(Exception):
                        await writer.wait_closed()

        results = await asyncio.gather(*(inspect(port) for port in ports)) if ports else []
        for item in results:
            if item is None:
                continue
            port, banner = item
            context.banners[port] = banner
            service_hint = self._fingerprint_banner(port, banner)
            banners.append({"port": port, "service_hint": service_hint, "banner": banner})
            severity = Severity.HIGH if banner.startswith("SSH-1.") else Severity.LOW
            title = (
                "Legacy SSH protocol banner detected"
                if severity == Severity.HIGH
                else "Service banner exposed"
            )
            remediation = (
                "Disable SSH protocol version 1 and require modern SSH algorithms."
                if severity == Severity.HIGH
                else "Minimize unnecessary version detail in service banners where practical."
            )
            findings.append(
                self._finding(
                    module=ScanModule.SERVICE_BANNER,
                    severity=severity,
                    title=title,
                    description="The service returned an unauthenticated greeting banner.",
                    target_ip=context.target_ip,
                    port=port,
                    protocol="tcp",
                    confidence=85,
                    evidence={"service_hint": service_hint, "banner": banner},
                    remediation=remediation,
                )
            )

        status = ModuleStatus.PARTIAL if budget_limited else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.SERVICE_BANNER,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"ports_considered": ports, "banners": banners},
        )

    @staticmethod
    def _fingerprint_banner(port: int, banner: str) -> str:
        upper = banner.upper()
        if banner.startswith("SSH-"):
            return "ssh"
        if upper.startswith("220") and "SMTP" in upper:
            return "smtp"
        if upper.startswith("220") and ("FTP" in upper or port == 21):
            return "ftp"
        if "HTTP/" in upper:
            return "http"
        if "REDIS" in upper or upper.startswith("-ERR"):
            return "redis"
        return SERVICE_EXPOSURE.get(port, (f"tcp/{port}", Severity.INFO, ""))[0]

