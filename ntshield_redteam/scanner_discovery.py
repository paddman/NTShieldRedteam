from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Sequence
from contextlib import suppress
from time import monotonic

from ntshield_redteam.scanner_types import DiscoveryResult


class DiscoveryMixin:
    async def _discover_ports(
        self,
        *,
        target_ip: str,
        ports: Sequence[int],
        concurrency: int,
        timeout_seconds: float,
        deadline: float,
    ) -> DiscoveryResult:
        result = DiscoveryResult()
        queue: asyncio.Queue[int] = asyncio.Queue()
        for port in ports:
            queue.put_nowait(port)

        worker_count = min(max(1, concurrency), len(ports))

        async def worker() -> None:
            while True:
                if self.settings.kill_switch_active():
                    result.kill_switch_triggered = True
                    return
                if asyncio.get_running_loop().time() >= deadline:
                    result.reached_deadline = True
                    return
                try:
                    port = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return

                try:
                    state, latency_ms = await self._connect_port(
                        target_ip=target_ip,
                        port=port,
                        timeout_seconds=timeout_seconds,
                    )
                    result.scanned_count += 1
                    if state == "open" and latency_ms is not None:
                        result.open_latencies[port] = latency_ms
                    elif state == "timeout":
                        result.timed_out_count += 1
                except Exception as exc:
                    if len(result.errors) < 20:
                        result.errors.append(f"port-{port}:{type(exc).__name__}")
                finally:
                    queue.task_done()

        await asyncio.gather(*(worker() for _ in range(worker_count)))
        return result

    async def _connect_port(
        self, *, target_ip: str, port: int, timeout_seconds: float
    ) -> tuple[str, float | None]:
        family = socket.AF_INET6 if ipaddress.ip_address(target_ip).version == 6 else socket.AF_INET
        started = monotonic()
        writer: asyncio.StreamWriter | None = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(target_ip, port, family=family),
                timeout=timeout_seconds,
            )
            latency_ms = max(0.0, (monotonic() - started) * 1000)
            return "open", round(latency_ms, 2)
        except TimeoutError:
            return "timeout", None
        except OSError:
            return "closed", None
        finally:
            if writer is not None:
                writer.close()
                with suppress(Exception):
                    await writer.wait_closed()
