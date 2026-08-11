from __future__ import annotations

import asyncio
import ipaddress
import socket
from contextlib import suppress

import httpx

from ntshield_redteam.findings_core import infer_service
from ntshield_redteam.findings_data import GREETING_PORTS, HTTP_PORTS, TLS_PORTS
from ntshield_redteam.scan_profiles import ScanProfile
from ntshield_redteam.scanner_types import RequestBudget
from ntshield_redteam.scanner_utils import _sanitize_text
from ntshield_redteam.schemas import ScanPlan, ServiceObservation


class EnrichmentMixin:
    async def _enrich_open_ports(
        self,
        *,
        scan_id: str,
        target_ip: str,
        open_latencies: dict[int, float],
        profile: ScanProfile,
        plan: ScanPlan,
        budget: RequestBudget,
        deadline: float,
    ) -> tuple[list[ServiceObservation], list[str], bool, bool]:
        if not open_latencies:
            return [], [], False, False

        queue: asyncio.Queue[tuple[int, float]] = asyncio.Queue()
        for item in sorted(open_latencies.items()):
            queue.put_nowait(item)

        observations: list[ServiceObservation] = []
        errors: list[str] = []
        reached_deadline = False
        kill_switch_triggered = False
        worker_count = min(profile.enrichment_concurrency, len(open_latencies))

        limits = httpx.Limits(
            max_connections=max(4, profile.enrichment_concurrency),
            max_keepalive_connections=max(2, profile.enrichment_concurrency // 2),
        )
        timeout = httpx.Timeout(plan.request_timeout_seconds)

        async with httpx.AsyncClient(
            timeout=timeout,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            limits=limits,
        ) as client:

            async def worker() -> None:
                nonlocal reached_deadline, kill_switch_triggered
                while True:
                    if self.settings.kill_switch_active():
                        kill_switch_triggered = True
                        return
                    if asyncio.get_running_loop().time() >= deadline:
                        reached_deadline = True
                        return
                    try:
                        port, latency_ms = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return

                    try:
                        observation = await self._enrich_port(
                            client=client,
                            scan_id=scan_id,
                            target_ip=target_ip,
                            port=port,
                            latency_ms=latency_ms,
                            profile=profile,
                            plan=plan,
                            budget=budget,
                            deadline=deadline,
                        )
                        observations.append(observation)
                    except Exception as exc:
                        if len(errors) < 20:
                            errors.append(f"enrichment-{port}:{type(exc).__name__}")
                    finally:
                        queue.task_done()

            await asyncio.gather(*(worker() for _ in range(worker_count)))

        return observations, errors, reached_deadline, kill_switch_triggered

    async def _enrich_port(
        self,
        *,
        client: httpx.AsyncClient,
        scan_id: str,
        target_ip: str,
        port: int,
        latency_ms: float,
        profile: ScanProfile,
        plan: ScanPlan,
        budget: RequestBudget,
        deadline: float,
    ) -> ServiceObservation:
        observation = ServiceObservation(port=port, latency_ms=latency_ms)
        observation.service_hint = infer_service(port)
        enabled_checks = set(profile.checks)
        banner_enabled = "passive-banner" in enabled_checks
        tls_enabled = bool(
            {"tls-metadata", "tls-certificate"}.intersection(enabled_checks)
        )
        http_enabled = any(
            check.startswith("http-") or check == "waf-benign-canary"
            for check in enabled_checks
        )

        if (
            banner_enabled
            and profile.max_banner_bytes > 0
            and port in GREETING_PORTS
            and await budget.consume()
        ):
            observation.banner = await self._read_passive_banner(
                target_ip=target_ip,
                port=port,
                timeout_seconds=min(1.0, plan.request_timeout_seconds),
                maximum_bytes=profile.max_banner_bytes,
            )
            observation.service_hint = infer_service(port, observation.banner)

        if tls_enabled and port in TLS_PORTS and await budget.consume():
            observation.tls = await self._probe_tls(
                target_ip=target_ip,
                port=port,
                timeout_seconds=plan.request_timeout_seconds,
            )

        should_probe_http = http_enabled and (
            port in HTTP_PORTS
            or port in TLS_PORTS
            or profile.probe_http_on_all_open_ports
        )
        if should_probe_http and asyncio.get_running_loop().time() < deadline:
            preferred_scheme = "https" if port in TLS_PORTS else "http"
            if await budget.consume():
                observation.http = await self._probe_http_root(
                    client=client,
                    scan_id=scan_id,
                    target_ip=target_ip,
                    port=port,
                    scheme=preferred_scheme,
                )

            if (
                not observation.http
                and profile.probe_http_on_all_open_ports
                and preferred_scheme == "http"
                and await budget.consume()
            ):
                observation.http = await self._probe_http_root(
                    client=client,
                    scan_id=scan_id,
                    target_ip=target_ip,
                    port=port,
                    scheme="https",
                )

        if observation.http and profile.path_probe_limit > 0:
            observation.paths = await self._probe_safe_paths(
                client=client,
                scan_id=scan_id,
                target_ip=target_ip,
                port=port,
                scheme=str(observation.http.get("scheme", "http")),
                maximum=profile.path_probe_limit,
                budget=budget,
                deadline=deadline,
            )

        if observation.http and profile.validation_enabled:
            observation.validation = await self._controlled_validation(
                client=client,
                scan_id=scan_id,
                target_ip=target_ip,
                port=port,
                scheme=str(observation.http.get("scheme", "http")),
                budget=budget,
                deadline=deadline,
            )

        return observation

    async def _read_passive_banner(
        self,
        *,
        target_ip: str,
        port: int,
        timeout_seconds: float,
        maximum_bytes: int,
    ) -> str | None:
        family = socket.AF_INET6 if ipaddress.ip_address(target_ip).version == 6 else socket.AF_INET
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port, family=family),
                timeout=timeout_seconds,
            )
            data = await asyncio.wait_for(reader.read(maximum_bytes), timeout=timeout_seconds)
            return _sanitize_text(data.decode("utf-8", errors="replace"), maximum_bytes)
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            return None
        finally:
            if writer is not None:
                writer.close()
                with suppress(Exception):
                    await writer.wait_closed()
