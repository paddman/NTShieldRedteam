from __future__ import annotations

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime
from time import monotonic

from ntshield_redteam.config import Settings
from ntshield_redteam.findings import analyze_observation, deduplicate_findings
from ntshield_redteam.scan_profiles import ScanProfile
from ntshield_redteam.scanner_discovery import DiscoveryMixin
from ntshield_redteam.scanner_enrichment import EnrichmentMixin
from ntshield_redteam.scanner_http import HTTPProbeMixin
from ntshield_redteam.scanner_tls import TLSProbeMixin
from ntshield_redteam.scanner_types import RequestBudget
from ntshield_redteam.scanner_utils import _url as _url
from ntshield_redteam.schemas import ScanExecution, ScanPlan, ScanRequest, ScanStatus


class SafeScanner(DiscoveryMixin, EnrichmentMixin, TLSProbeMixin, HTTPProbeMixin):
    """Bounded TCP/HTTP/TLS scanner for allowlisted lab IPs only.

    The scanner never invokes a shell, executes exploit payloads, submits credentials,
    follows redirects, resolves user-controlled hostnames, or sends state-changing requests.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def execute(
        self,
        *,
        scan_id: str,
        request: ScanRequest,
        profile: ScanProfile,
        ports: Sequence[int],
        plan: ScanPlan,
    ) -> ScanExecution:
        started_at = datetime.now(UTC)
        started_clock = monotonic()

        if request.dry_run:
            completed_at = datetime.now(UTC)
            return ScanExecution(
                status=ScanStatus.PLANNED,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=max(0, int((monotonic() - started_clock) * 1000)),
                scanned_port_count=0,
                timed_out_port_count=0,
                open_ports=[],
                services=[],
                findings=[],
                request_count=0,
            )

        deadline = asyncio.get_running_loop().time() + plan.max_duration_seconds
        try:
            discovery = await self._discover_ports(
                target_ip=str(request.target_ip),
                ports=ports,
                concurrency=plan.max_concurrency,
                timeout_seconds=plan.connect_timeout_seconds,
                deadline=deadline,
            )

            budget = RequestBudget(plan.request_budget)
            observations, enrichment_errors, enrichment_deadline, enrichment_kill = (
                await self._enrich_open_ports(
                    scan_id=scan_id,
                    target_ip=str(request.target_ip),
                    open_latencies=discovery.open_latencies,
                    profile=profile,
                    plan=plan,
                    budget=budget,
                    deadline=deadline,
                )
            )

            findings = deduplicate_findings(
                finding
                for observation in observations
                for finding in analyze_observation(str(request.target_ip), observation)
            )

            reached_deadline = discovery.reached_deadline or enrichment_deadline
            kill_switch_triggered = discovery.kill_switch_triggered or enrichment_kill
            if kill_switch_triggered:
                status = ScanStatus.ABORTED
            elif reached_deadline or discovery.scanned_count < len(ports):
                status = ScanStatus.PARTIAL
            else:
                status = ScanStatus.COMPLETED

            completed_at = datetime.now(UTC)
            return ScanExecution(
                status=status,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=max(0, int((monotonic() - started_clock) * 1000)),
                scanned_port_count=discovery.scanned_count,
                timed_out_port_count=discovery.timed_out_count,
                open_ports=sorted(discovery.open_latencies),
                services=sorted(observations, key=lambda item: item.port),
                findings=findings,
                request_count=budget.used,
                reached_deadline=reached_deadline,
                kill_switch_triggered=kill_switch_triggered,
                errors=(discovery.errors + enrichment_errors)[:20],
            )
        except Exception as exc:  # defensive boundary: never leak target-side details
            completed_at = datetime.now(UTC)
            return ScanExecution(
                status=ScanStatus.FAILED,
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=max(0, int((monotonic() - started_clock) * 1000)),
                scanned_port_count=0,
                timed_out_port_count=0,
                open_ports=[],
                services=[],
                findings=[],
                request_count=0,
                errors=[f"scanner-internal:{type(exc).__name__}"],
            )
