from __future__ import annotations

from collections import defaultdict
from collections.abc import Awaitable, Callable
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

from ntshield_redteam.caldera import CALDERA_TERMINAL_STATES, CalderaClient, CalderaError
from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import (
    CalderaLifecycleResponse,
    CleanupVerification,
    MitreCoverageResponse,
    MitreCoverageSummary,
    MitreTechniqueCoverage,
    OperationSyncRequest,
)
from ntshield_redteam.storage import PostgresAuditStore

AbilityLookup = Callable[[str], Awaitable[dict[str, Any]]]

_STEP_FIELDS = {
    "link_id",
    "ability_id",
    "delegated",
    "run",
    "status",
    "platform",
    "executor",
    "description",
    "name",
    "attack",
    "agent_reported_time",
}
_AGENT_FIELDS = {"paw", "group", "host", "platform", "architecture", "privilege"}
_ADVERSARY_FIELDS = {"adversary_id", "name", "description", "atomic_ordering", "objective"}


def sanitize_caldera_report(report: dict[str, Any]) -> dict[str, Any]:
    """Keep detection evidence while removing commands, outputs, usernames and fact values."""

    sanitized: dict[str, Any] = {
        "name": report.get("name"),
        "start": report.get("start"),
        "finish": report.get("finish"),
        "planner": report.get("planner"),
        "jitter": report.get("jitter"),
        "facts_count": len(report.get("facts", []))
        if isinstance(report.get("facts"), list)
        else 0,
        "redaction": {
            "commands": True,
            "agent_output": True,
            "fact_values": True,
            "usernames": True,
        },
    }

    adversary = report.get("adversary")
    if isinstance(adversary, dict):
        sanitized["adversary"] = {
            key: deepcopy(value)
            for key, value in adversary.items()
            if key in _ADVERSARY_FIELDS
        }

    host_group = report.get("host_group")
    sanitized["host_group"] = []
    if isinstance(host_group, list):
        for agent in host_group:
            if not isinstance(agent, dict):
                continue
            sanitized["host_group"].append(
                {key: deepcopy(value) for key, value in agent.items() if key in _AGENT_FIELDS}
            )

    sanitized_steps: dict[str, dict[str, list[dict[str, Any]]]] = {}
    steps_by_agent = report.get("steps")
    if isinstance(steps_by_agent, dict):
        for paw, entry in steps_by_agent.items():
            if not isinstance(entry, dict):
                continue
            safe_steps: list[dict[str, Any]] = []
            raw_steps = entry.get("steps", [])
            if isinstance(raw_steps, list):
                for step in raw_steps:
                    if isinstance(step, dict):
                        safe_steps.append(
                            {
                                key: deepcopy(value)
                                for key, value in step.items()
                                if key in _STEP_FIELDS
                            }
                        )
            sanitized_steps[str(paw)] = {"steps": safe_steps}
    sanitized["steps"] = sanitized_steps

    skipped = report.get("skipped_abilities")
    sanitized["skipped_abilities"] = deepcopy(skipped) if isinstance(skipped, list) else []
    return sanitized


def verify_cleanup(operation_state: str, links: list[dict[str, Any]]) -> CleanupVerification:
    state = operation_state.strip().lower()
    cleanup_links = [link for link in links if bool(link.get("cleanup"))]
    failed_ids: list[str] = []
    pending_ids: list[str] = []
    successful = 0
    finished = 0

    for link in cleanup_links:
        link_id = str(link.get("id") or link.get("link_id") or "unknown")
        finish = link.get("finish")
        status = link.get("status")
        if isinstance(status, str) and status.lstrip("-").isdigit():
            status = int(status)
        if finish:
            finished += 1
            if status == 0:
                successful += 1
            else:
                failed_ids.append(link_id)
        else:
            pending_ids.append(link_id)

    if state not in CALDERA_TERMINAL_STATES:
        return CleanupVerification(
            status="pending",
            operation_state=state,
            total_cleanup_links=len(cleanup_links),
            finished_cleanup_links=finished,
            successful_cleanup_links=successful,
            failed_link_ids=failed_ids,
            pending_link_ids=pending_ids,
            reason="operation has not reached a terminal state",
        )

    if state == "out_of_time":
        return CleanupVerification(
            status="failed",
            operation_state=state,
            total_cleanup_links=len(cleanup_links),
            finished_cleanup_links=finished,
            successful_cleanup_links=successful,
            failed_link_ids=failed_ids,
            pending_link_ids=pending_ids,
            reason="CALDERA operation timed out before a clean finish",
        )

    if not cleanup_links:
        return CleanupVerification(
            status="not_required",
            operation_state=state,
            reason="operation declared no cleanup links",
        )

    if pending_ids or failed_ids:
        return CleanupVerification(
            status="failed",
            operation_state=state,
            total_cleanup_links=len(cleanup_links),
            finished_cleanup_links=finished,
            successful_cleanup_links=successful,
            failed_link_ids=failed_ids,
            pending_link_ids=pending_ids,
            reason="one or more cleanup links did not finish successfully",
        )

    return CleanupVerification(
        status="passed",
        operation_state=state,
        total_cleanup_links=len(cleanup_links),
        finished_cleanup_links=finished,
        successful_cleanup_links=successful,
        reason="all cleanup links finished with CALDERA status 0",
    )


def _iter_report_steps(report: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    entries = report.get("steps")
    if not isinstance(entries, dict):
        return result
    for entry in entries.values():
        if isinstance(entry, dict) and isinstance(entry.get("steps"), list):
            result.extend(step for step in entry["steps"] if isinstance(step, dict))
    return result


def _iter_skipped(report: dict[str, Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    skipped = report.get("skipped_abilities")
    if not isinstance(skipped, list):
        return result
    for agent_entry in skipped:
        if not isinstance(agent_entry, dict):
            continue
        for values in agent_entry.values():
            if isinstance(values, list):
                result.extend(item for item in values if isinstance(item, dict))
    return result


async def build_mitre_coverage(
    campaign_id: str,
    tenant_id: str,
    report: dict[str, Any],
    ability_lookup: AbilityLookup,
) -> MitreCoverageResponse:
    steps = _iter_report_steps(report)
    skipped = _iter_skipped(report)

    planned_ids: list[str] = []
    adversary = report.get("adversary")
    if isinstance(adversary, dict) and isinstance(adversary.get("atomic_ordering"), list):
        planned_ids.extend(str(value) for value in adversary["atomic_ordering"] if value)
    planned_ids.extend(str(step.get("ability_id")) for step in steps if step.get("ability_id"))
    planned_ids.extend(str(item.get("ability_id")) for item in skipped if item.get("ability_id"))
    planned_ids = list(dict.fromkeys(planned_ids))

    metadata: dict[str, dict[str, str]] = {}
    for step in steps:
        ability_id = str(step.get("ability_id") or "")
        attack = step.get("attack")
        if ability_id and isinstance(attack, dict) and attack.get("technique_id"):
            metadata[ability_id] = {
                "technique_id": str(attack.get("technique_id")),
                "technique_name": str(attack.get("technique_name") or "Unknown"),
                "tactic": str(attack.get("tactic") or "unknown"),
            }

    unmapped: list[str] = []
    for ability_id in planned_ids:
        if ability_id in metadata:
            continue
        try:
            ability = await ability_lookup(ability_id)
        except CalderaError:
            unmapped.append(ability_id)
            continue
        technique_id = str(ability.get("technique_id") or "").strip()
        if not technique_id:
            unmapped.append(ability_id)
            continue
        metadata[ability_id] = {
            "technique_id": technique_id,
            "technique_name": str(ability.get("technique_name") or "Unknown"),
            "tactic": str(ability.get("tactic") or "unknown"),
        }

    buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "technique_name": "Unknown",
            "tactics": set(),
            "planned_abilities": set(),
            "executed_steps": 0,
            "successful_steps": 0,
            "failed_steps": 0,
            "skipped_abilities": set(),
        }
    )

    for ability_id in planned_ids:
        info = metadata.get(ability_id)
        if not info:
            continue
        bucket = buckets[info["technique_id"]]
        bucket["technique_name"] = info["technique_name"]
        bucket["tactics"].add(info["tactic"])
        bucket["planned_abilities"].add(ability_id)

    for step in steps:
        ability_id = str(step.get("ability_id") or "")
        info = metadata.get(ability_id)
        if not info:
            continue
        status = step.get("status")
        if isinstance(status, str) and status.lstrip("-").isdigit():
            status = int(status)
        if not isinstance(status, int) or status < 0:
            continue
        bucket = buckets[info["technique_id"]]
        bucket["executed_steps"] += 1
        if status == 0:
            bucket["successful_steps"] += 1
        else:
            bucket["failed_steps"] += 1

    for item in skipped:
        ability_id = str(item.get("ability_id") or "")
        info = metadata.get(ability_id)
        if info:
            buckets[info["technique_id"]]["skipped_abilities"].add(ability_id)

    techniques: list[MitreTechniqueCoverage] = []
    for technique_id, bucket in sorted(buckets.items()):
        if bucket["successful_steps"]:
            status = "covered"
        elif bucket["executed_steps"]:
            status = "attempted"
        elif bucket["skipped_abilities"]:
            status = "skipped"
        else:
            status = "not_run"
        techniques.append(
            MitreTechniqueCoverage(
                technique_id=technique_id,
                technique_name=bucket["technique_name"],
                tactics=sorted(bucket["tactics"]),
                planned_abilities=len(bucket["planned_abilities"]),
                executed_steps=bucket["executed_steps"],
                successful_steps=bucket["successful_steps"],
                failed_steps=bucket["failed_steps"],
                skipped_abilities=len(bucket["skipped_abilities"]),
                status=status,
            )
        )

    planned = len(techniques)
    attempted = sum(1 for item in techniques if item.executed_steps > 0)
    covered = sum(1 for item in techniques if item.successful_steps > 0)
    generated_at = datetime(1970, 1, 1, tzinfo=UTC)
    for field in ("finish", "start"):
        raw_timestamp = report.get(field)
        if not raw_timestamp:
            continue
        try:
            generated_at = datetime.fromisoformat(str(raw_timestamp))
            break
        except ValueError:
            continue

    return MitreCoverageResponse(
        campaign_id=campaign_id,
        tenant_id=tenant_id,
        generated_at=generated_at,
        summary=MitreCoverageSummary(
            planned_techniques=planned,
            attempted_techniques=attempted,
            covered_techniques=covered,
            coverage_percent=round((covered / planned * 100) if planned else 0.0, 2),
            attempted_percent=round((attempted / planned * 100) if planned else 0.0, 2),
            unmapped_abilities=sorted(set(unmapped)),
        ),
        techniques=techniques,
    )


class OperationLifecycleService:
    def __init__(
        self,
        settings: Settings,
        store: PostgresAuditStore,
        caldera: CalderaClient | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.caldera = caldera or CalderaClient(settings)

    async def sync(
        self,
        campaign_id: str,
        tenant_id: str,
        request: OperationSyncRequest,
    ) -> CalderaLifecycleResponse:
        campaign = await self.store.get_campaign(campaign_id, tenant_id)
        if campaign is None:
            raise LookupError("campaign not found for tenant")
        operation = await self.store.get_latest_operation(campaign_id, tenant_id, "caldera")
        if operation is None or not operation.external_id:
            raise LookupError("CALDERA operation not found for campaign")

        requested_timeout = request.timeout_seconds or self.settings.caldera_poll_timeout_seconds
        timeout = min(requested_timeout, self.settings.caldera_poll_max_timeout_seconds)
        poll = await self.caldera.poll_operation(
            operation.external_id,
            wait_for_terminal=request.wait_for_terminal,
            timeout_seconds=timeout,
            poll_interval_seconds=self.settings.caldera_poll_interval_seconds,
        )
        snapshot = poll.snapshot
        await self.store.record_operation_poll(
            operation.id,
            campaign_id,
            tenant_id,
            snapshot.state,
            snapshot.payload,
            poll.poll_count,
            snapshot.terminal,
        )
        await self.store.record_evidence_once(
            campaign_id,
            tenant_id,
            "caldera-operation-snapshot",
            {
                "operation_id": snapshot.operation_id,
                "state": snapshot.state,
                "timed_out": poll.timed_out,
                "poll_count": poll.poll_count,
            },
        )

        if not snapshot.terminal:
            cleanup = verify_cleanup(snapshot.state, [])
            await self.store.update_campaign_lifecycle(
                campaign_id,
                tenant_id,
                status=snapshot.state,
                cleanup_status=cleanup.status,
                completed=False,
            )
            return CalderaLifecycleResponse(
                campaign_id=campaign_id,
                tenant_id=tenant_id,
                operation_id=snapshot.operation_id,
                operation_state=snapshot.state,
                terminal=False,
                timed_out=poll.timed_out,
                poll_count=poll.poll_count,
                cleanup=cleanup,
                mitre_coverage=await self.store.get_mitre_coverage(campaign_id, tenant_id),
            )

        report = await self.caldera.get_operation_report(snapshot.operation_id)
        links = await self.caldera.get_operation_links(snapshot.operation_id)
        sanitized_report = sanitize_caldera_report(report)
        report_evidence, _ = await self.store.record_evidence_once(
            campaign_id,
            tenant_id,
            "caldera-final-report",
            sanitized_report,
        )
        cleanup = verify_cleanup(snapshot.state, links)
        await self.store.record_evidence_once(
            campaign_id,
            tenant_id,
            "caldera-cleanup-verification",
            cleanup.model_dump(mode="json"),
        )
        coverage = await build_mitre_coverage(
            campaign_id,
            tenant_id,
            report,
            self.caldera.get_ability,
        )
        await self.store.replace_mitre_coverage(coverage)
        await self.store.record_evidence_once(
            campaign_id,
            tenant_id,
            "mitre-coverage",
            coverage.model_dump(mode="json"),
        )
        await self.store.finalize_operation(
            operation.id,
            campaign_id,
            tenant_id,
            state=snapshot.state,
            cleanup=cleanup,
        )
        await self.store.update_campaign_lifecycle(
            campaign_id,
            tenant_id,
            status=snapshot.state,
            cleanup_status=cleanup.status,
            mitre_coverage_percent=coverage.summary.coverage_percent,
            final_report_imported=True,
            completed=True,
        )
        return CalderaLifecycleResponse(
            campaign_id=campaign_id,
            tenant_id=tenant_id,
            operation_id=snapshot.operation_id,
            operation_state=snapshot.state,
            terminal=True,
            timed_out=poll.timed_out,
            poll_count=poll.poll_count,
            final_report_imported=True,
            report_evidence_id=report_evidence.evidence_id,
            cleanup=cleanup,
            mitre_coverage=coverage,
        )
