from __future__ import annotations

import asyncio
import socket
import ssl
from contextlib import suppress
from datetime import UTC, datetime
from time import perf_counter
from typing import Any

import httpx
from cryptography import x509

from ntshield_redteam.scan_profiles import SAFE_WEB_PATHS, TLS_PORTS
from ntshield_redteam.scan_runtime import ScanContext
from ntshield_redteam.schemas import (
    ModuleStatus,
    ScanFinding,
    ScanModule,
    ScanModuleResult,
    Severity,
)


class WebScanMixin:
    async def _http_headers(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        endpoints = context.web_ports()
        findings: list[ScanFinding] = []
        responses: list[dict[str, Any]] = []
        budget_limited = False
        timeout = httpx.Timeout(max(1.0, context.profile.connect_timeout_seconds * 2))

        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": context.settings.scan_user_agent},
        ) as client:
            for port, scheme in endpoints:
                if not await context.budget.take():
                    budget_limited = True
                    break
                url = f"{scheme}://{context.target_ip}:{port}/"
                try:
                    async with context.semaphore:
                        response = await client.head(url)
                except httpx.HTTPError:
                    continue

                headers = {key.lower(): value[:512] for key, value in response.headers.items()}
                responses.append(
                    {
                        "url": url,
                        "status_code": response.status_code,
                        "headers": self._selected_headers(headers),
                    }
                )
                findings.extend(
                    self._header_findings(
                        target_ip=context.target_ip,
                        port=port,
                        scheme=scheme,
                        headers=headers,
                    )
                )

        status = ModuleStatus.PARTIAL if budget_limited else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.HTTP_HEADERS,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"endpoints_considered": endpoints, "responses": responses},
        )

    async def _tls_inspection(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        ports = [port for port in context.followup_ports() if port in TLS_PORTS]
        findings: list[ScanFinding] = []
        certificates: list[dict[str, Any]] = []
        budget_limited = False
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

        for port in ports:
            if not await context.budget.take():
                budget_limited = True
                break
            writer: asyncio.StreamWriter | None = None
            try:
                async with context.semaphore:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(
                            context.target_ip,
                            port,
                            ssl=ssl_context,
                            server_hostname=context.target_ip,
                        ),
                        timeout=max(1.0, context.profile.connect_timeout_seconds * 2),
                    )
                ssl_object = writer.get_extra_info("ssl_object")
                if ssl_object is None:
                    continue
                version = ssl_object.version() or "unknown"
                cipher_tuple = ssl_object.cipher()
                cipher = cipher_tuple[0] if cipher_tuple else "unknown"
                der = ssl_object.getpeercert(binary_form=True)
                certificate: dict[str, Any] = {
                    "port": port,
                    "tls_version": version,
                    "cipher": cipher,
                }
                if der:
                    cert = x509.load_der_x509_certificate(der)
                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc
                    days_remaining = int((not_after - datetime.now(UTC)).total_seconds() // 86400)
                    certificate.update(
                        {
                            "subject": cert.subject.rfc4514_string(),
                            "issuer": cert.issuer.rfc4514_string(),
                            "not_before": not_before.isoformat(),
                            "not_after": not_after.isoformat(),
                            "days_remaining": days_remaining,
                            "self_signed": cert.subject == cert.issuer,
                        }
                    )
                    findings.extend(
                        self._certificate_findings(
                            target_ip=context.target_ip,
                            port=port,
                            version=version,
                            days_remaining=days_remaining,
                            self_signed=cert.subject == cert.issuer,
                        )
                    )
                certificates.append(certificate)
            except (TimeoutError, OSError, ssl.SSLError, ValueError):
                continue
            finally:
                if writer is not None:
                    writer.close()
                    with suppress(Exception):
                        await writer.wait_closed()

        status = ModuleStatus.PARTIAL if budget_limited else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.TLS_INSPECTION,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"ports_considered": ports, "certificates": certificates},
        )

    async def _http_methods(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        endpoints = context.web_ports()
        findings: list[ScanFinding] = []
        methods: list[dict[str, Any]] = []
        budget_limited = False
        timeout = httpx.Timeout(max(1.0, context.profile.connect_timeout_seconds * 2))

        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": context.settings.scan_user_agent},
        ) as client:
            for port, scheme in endpoints:
                if not await context.budget.take():
                    budget_limited = True
                    break
                url = f"{scheme}://{context.target_ip}:{port}/"
                try:
                    async with context.semaphore:
                        response = await client.options(url)
                except httpx.HTTPError:
                    continue
                advertised = sorted(
                    method.strip().upper()
                    for method in response.headers.get("allow", "").split(",")
                    if method.strip()
                )
                methods.append(
                    {"url": url, "status_code": response.status_code, "allow": advertised}
                )
                dangerous = sorted(set(advertised) & {"TRACE", "CONNECT"})
                state_changing = sorted(set(advertised) & {"PUT", "DELETE"})
                if dangerous:
                    findings.append(
                        self._finding(
                            module=ScanModule.HTTP_METHODS,
                            severity=Severity.MEDIUM,
                            title="Risky HTTP methods advertised",
                            description="The server advertised TRACE or CONNECT through OPTIONS.",
                            target_ip=context.target_ip,
                            port=port,
                            protocol=scheme,
                            confidence=80,
                            evidence={"methods": dangerous, "status_code": response.status_code},
                            remediation=(
                                "Disable methods not required by the application or proxy role."
                            ),
                        )
                    )
                elif state_changing:
                    findings.append(
                        self._finding(
                            module=ScanModule.HTTP_METHODS,
                            severity=Severity.LOW,
                            title="State-changing HTTP methods advertised",
                            description=(
                                "The server advertised PUT or DELETE. This can be legitimate, "
                                "but authorization controls should be verified."
                            ),
                            target_ip=context.target_ip,
                            port=port,
                            protocol=scheme,
                            confidence=65,
                            evidence={
                                "methods": state_changing,
                                "status_code": response.status_code,
                            },
                            remediation=(
                                "Verify authentication and authorization for "
                                "state-changing methods."
                            ),
                        )
                    )

        status = ModuleStatus.PARTIAL if budget_limited else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.HTTP_METHODS,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"endpoints_considered": endpoints, "responses": methods},
        )

    async def _web_paths(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        endpoints = context.web_ports()
        findings: list[ScanFinding] = []
        responses: list[dict[str, Any]] = []
        budget_limited = False
        timeout = httpx.Timeout(max(1.0, context.profile.connect_timeout_seconds * 2))

        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
            trust_env=False,
            timeout=timeout,
            headers={"User-Agent": context.settings.scan_user_agent},
        ) as client:
            for port, scheme in endpoints:
                for path in SAFE_WEB_PATHS:
                    if not await context.budget.take():
                        budget_limited = True
                        break
                    url = f"{scheme}://{context.target_ip}:{port}{path}"
                    try:
                        async with context.semaphore:
                            response = await client.head(url)
                    except httpx.HTTPError:
                        continue
                    responses.append(
                        {"url": url, "status_code": response.status_code, "path": path}
                    )
                    finding = self._path_finding(
                        target_ip=context.target_ip,
                        port=port,
                        scheme=scheme,
                        path=path,
                        status_code=response.status_code,
                    )
                    if finding:
                        findings.append(finding)
                if budget_limited:
                    break

        status = ModuleStatus.PARTIAL if budget_limited else ModuleStatus.COMPLETED
        return ScanModuleResult(
            module=ScanModule.WEB_PATHS,
            status=status,
            duration_ms=self._duration_ms(started),
            findings=findings,
            evidence={"endpoints_considered": endpoints, "responses": responses},
        )

    async def _reverse_dns(self, context: ScanContext) -> ScanModuleResult:
        started = perf_counter()
        if not context.settings.scan_dns_enabled:
            return ScanModuleResult(
                module=ScanModule.REVERSE_DNS,
                status=ModuleStatus.SKIPPED,
                duration_ms=self._duration_ms(started),
                evidence={"reason": "reverse DNS disabled by configuration"},
            )
        if not await context.budget.take():
            return ScanModuleResult(
                module=ScanModule.REVERSE_DNS,
                status=ModuleStatus.PARTIAL,
                duration_ms=self._duration_ms(started),
                evidence={"reason": "network operation budget exhausted"},
            )
        try:
            hostname, aliases, addresses = await asyncio.to_thread(
                socket.gethostbyaddr,
                context.target_ip,
            )
            evidence = {"hostname": hostname, "aliases": aliases, "addresses": addresses}
        except (OSError, socket.herror):
            evidence = {"hostname": None}
        return ScanModuleResult(
            module=ScanModule.REVERSE_DNS,
            status=ModuleStatus.COMPLETED,
            duration_ms=self._duration_ms(started),
            evidence=evidence,
        )

    @staticmethod
    def _selected_headers(headers: dict[str, str]) -> dict[str, str]:
        selected = {
            "server",
            "content-type",
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "allow",
        }
        return {key: value for key, value in headers.items() if key in selected}

