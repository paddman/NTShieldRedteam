from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from ntshield_redteam.config import Settings
from ntshield_redteam.models import (
    AuditEventRecord,
    Base,
    CampaignRecord,
    EvidenceRecord,
    MitreCoverageRecord,
    OperationRecord,
    TelemetryRecord,
)
from ntshield_redteam.schemas import (
    CampaignRecordResponse,
    CampaignRequest,
    CampaignResult,
    CleanupVerification,
    EvidenceResponse,
    MitreCoverageResponse,
    MitreCoverageSummary,
    MitreTechniqueCoverage,
    OperationRecordResponse,
    TelemetryCallbackEvent,
)


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def evidence_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _evidence_response(record: EvidenceRecord) -> EvidenceResponse:
    return EvidenceResponse(
        evidence_id=record.evidence_id,
        campaign_id=record.campaign_id,
        tenant_id=record.tenant_id,
        kind=record.kind,
        sha256=record.sha256,
        payload=record.payload,
        created_at=record.created_at,
    )


def _operation_response(record: OperationRecord) -> OperationRecordResponse:
    return OperationRecordResponse(
        id=record.id,
        campaign_id=record.campaign_id,
        tenant_id=record.tenant_id,
        provider=record.provider,
        external_id=record.external_id,
        status=record.status,
        request_payload=record.request_payload,
        response_payload=record.response_payload,
        poll_count=record.poll_count,
        cleanup_status=record.cleanup_status,
        cleanup_detail=record.cleanup_detail,
        report_imported_at=record.report_imported_at,
        terminal_at=record.terminal_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


class PostgresAuditStore:
    """PostgreSQL store for campaigns plus append-only evidence and audit events."""

    def __init__(self, settings: Settings, engine: AsyncEngine | None = None) -> None:
        self.settings = settings
        self.engine = engine or create_async_engine(
            settings.database_url,
            echo=settings.database_echo,
            pool_pre_ping=True,
        )
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def init_schema(self) -> None:
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def ping(self) -> bool:
        try:
            async with self.sessions() as session:
                await session.execute(text("SELECT 1"))
            return True
        except SQLAlchemyError:
            return False

    async def close(self) -> None:
        await self.engine.dispose()

    async def create_campaign(self, campaign_id: str, request: CampaignRequest) -> None:
        async with self.sessions.begin() as session:
            session.add(
                CampaignRecord(
                    campaign_id=campaign_id,
                    tenant_id=request.tenant_id,
                    scenario_id=request.scenario_id,
                    target_ip=str(request.target_ip),
                    requested_by=request.requested_by,
                    status="running",
                )
            )
            await session.flush()
            session.add(
                AuditEventRecord(
                    campaign_id=campaign_id,
                    tenant_id=request.tenant_id,
                    actor=request.requested_by,
                    action="campaign.create",
                    outcome="accepted",
                    detail={"scenario_id": request.scenario_id, "dry_run": request.dry_run},
                )
            )

    async def record_policy(
        self,
        campaign_id: str,
        tenant_id: str,
        actor: str,
        allowed: bool,
        reason: str,
    ) -> None:
        async with self.sessions.begin() as session:
            campaign = await session.get(CampaignRecord, campaign_id)
            if campaign is None or campaign.tenant_id != tenant_id:
                raise LookupError("campaign not found for tenant")
            campaign.policy_allowed = allowed
            campaign.policy_reason = reason
            session.add(
                AuditEventRecord(
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    actor=actor,
                    action="policy.evaluate",
                    outcome="allowed" if allowed else "blocked",
                    detail={"reason": reason},
                )
            )

    async def record_operation(
        self,
        campaign_id: str,
        tenant_id: str,
        provider: str,
        status: str,
        request_payload: dict[str, Any],
        response_payload: dict[str, Any],
        external_id: str | None = None,
    ) -> None:
        async with self.sessions.begin() as session:
            session.add(
                OperationRecord(
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    provider=provider,
                    external_id=external_id,
                    status=status,
                    request_payload=request_payload,
                    response_payload=response_payload,
                )
            )

    async def get_latest_operation(
        self,
        campaign_id: str,
        tenant_id: str,
        provider: str,
    ) -> OperationRecordResponse | None:
        async with self.sessions() as session:
            statement = (
                select(OperationRecord)
                .where(
                    OperationRecord.campaign_id == campaign_id,
                    OperationRecord.tenant_id == tenant_id,
                    OperationRecord.provider == provider,
                )
                .order_by(OperationRecord.id.desc())
                .limit(1)
            )
            record = (await session.execute(statement)).scalar_one_or_none()
            return _operation_response(record) if record else None

    async def record_operation_poll(
        self,
        operation_row_id: int,
        campaign_id: str,
        tenant_id: str,
        state: str,
        snapshot: dict[str, Any],
        poll_count: int,
        terminal: bool,
    ) -> None:
        now = datetime.now(UTC)
        async with self.sessions.begin() as session:
            record = await session.get(OperationRecord, operation_row_id)
            if (
                record is None
                or record.campaign_id != campaign_id
                or record.tenant_id != tenant_id
            ):
                raise LookupError("operation not found for tenant")
            record.status = state
            record.poll_count += poll_count
            record.response_payload = {
                "create": record.response_payload.get("create", record.response_payload),
                "latest_snapshot": snapshot,
            }
            record.updated_at = now
            if terminal and record.terminal_at is None:
                record.terminal_at = now
            session.add(
                AuditEventRecord(
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    actor="system",
                    action="caldera.operation.poll",
                    outcome=state,
                    detail={
                        "operation_id": record.external_id,
                        "poll_count": poll_count,
                        "terminal": terminal,
                    },
                )
            )

    async def finalize_operation(
        self,
        operation_row_id: int,
        campaign_id: str,
        tenant_id: str,
        *,
        state: str,
        cleanup: CleanupVerification,
    ) -> None:
        now = datetime.now(UTC)
        async with self.sessions.begin() as session:
            record = await session.get(OperationRecord, operation_row_id)
            if (
                record is None
                or record.campaign_id != campaign_id
                or record.tenant_id != tenant_id
            ):
                raise LookupError("operation not found for tenant")
            record.status = state
            record.cleanup_status = cleanup.status
            record.cleanup_detail = cleanup.model_dump(mode="json")
            record.report_imported_at = record.report_imported_at or now
            record.terminal_at = record.terminal_at or now
            record.updated_at = now
            session.add(
                AuditEventRecord(
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    actor="system",
                    action="caldera.operation.finalize",
                    outcome=cleanup.status,
                    detail={"operation_id": record.external_id, "state": state},
                )
            )

    async def record_evidence(
        self,
        campaign_id: str,
        tenant_id: str,
        kind: str,
        payload: dict[str, Any],
    ) -> EvidenceResponse:
        response, _ = await self.record_evidence_once(
            campaign_id, tenant_id, kind, payload
        )
        return response

    async def record_evidence_once(
        self,
        campaign_id: str,
        tenant_id: str,
        kind: str,
        payload: dict[str, Any],
    ) -> tuple[EvidenceResponse, bool]:
        digest = evidence_sha256(payload)
        statement = select(EvidenceRecord).where(
            EvidenceRecord.campaign_id == campaign_id,
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.kind == kind,
            EvidenceRecord.sha256 == digest,
        )
        try:
            async with self.sessions.begin() as session:
                existing = (await session.execute(statement)).scalar_one_or_none()
                if existing:
                    return _evidence_response(existing), False

                evidence_id = f"evd_{uuid4().hex}"
                record = EvidenceRecord(
                    evidence_id=evidence_id,
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    kind=kind,
                    sha256=digest,
                    payload=payload,
                )
                session.add(record)
                session.add(
                    AuditEventRecord(
                        campaign_id=campaign_id,
                        tenant_id=tenant_id,
                        actor="system",
                        action="evidence.append",
                        outcome="stored",
                        detail={"evidence_id": evidence_id, "kind": kind, "sha256": digest},
                    )
                )
                await session.flush()
                return _evidence_response(record), True
        except IntegrityError:
            async with self.sessions() as session:
                existing = (await session.execute(statement)).scalar_one()
                return _evidence_response(existing), False

    async def record_telemetry(
        self,
        event: TelemetryCallbackEvent,
        delivery_status: str | None = None,
    ) -> bool:
        record = TelemetryRecord(
            event_id=event.event_id,
            campaign_id=event.campaign_id,
            tenant_id=event.tenant_id,
            source=event.source,
            event_type=event.event_type,
            severity=event.severity,
            target_ip=str(event.target_ip) if event.target_ip else None,
            correlation_id=event.correlation_id,
            observed_at=event.observed_at,
            delivery_status=delivery_status,
            payload=event.payload,
        )
        try:
            async with self.sessions.begin() as session:
                campaign = await session.get(CampaignRecord, event.campaign_id)
                if campaign is None or campaign.tenant_id != event.tenant_id:
                    raise LookupError("campaign not found for tenant")
                existing = await session.get(TelemetryRecord, event.event_id)
                if existing is not None:
                    return False
                session.add(record)
                session.add(
                    AuditEventRecord(
                        campaign_id=event.campaign_id,
                        tenant_id=event.tenant_id,
                        actor=event.source,
                        action="telemetry.ingest",
                        outcome="stored",
                        detail={"event_id": event.event_id, "event_type": event.event_type},
                    )
                )
            return True
        except IntegrityError:
            return False

    async def complete_campaign(self, result: CampaignResult) -> None:
        async with self.sessions.begin() as session:
            campaign = await session.get(CampaignRecord, result.campaign_id)
            if campaign is None or campaign.tenant_id != result.tenant_id:
                raise LookupError("campaign not found for tenant")
            campaign.status = result.execution.status
            campaign.judge_score = result.judge_score
            campaign.operator_summary = result.operator_summary
            if result.execution.status != "queued":
                campaign.completed_at = datetime.now(UTC)
            session.add(
                AuditEventRecord(
                    campaign_id=result.campaign_id,
                    tenant_id=result.tenant_id,
                    actor="system",
                    action="campaign.complete",
                    outcome=result.execution.status,
                    detail={
                        "judge_score": result.judge_score,
                        "telemetry_delivery": result.telemetry_delivery.model_dump(mode="json"),
                    },
                )
            )

    async def update_campaign_lifecycle(
        self,
        campaign_id: str,
        tenant_id: str,
        *,
        status: str,
        cleanup_status: str | None = None,
        mitre_coverage_percent: float | None = None,
        final_report_imported: bool | None = None,
        completed: bool,
    ) -> None:
        async with self.sessions.begin() as session:
            campaign = await session.get(CampaignRecord, campaign_id)
            if campaign is None or campaign.tenant_id != tenant_id:
                raise LookupError("campaign not found for tenant")
            campaign.status = status
            if cleanup_status is not None:
                campaign.cleanup_status = cleanup_status
            if mitre_coverage_percent is not None:
                campaign.mitre_coverage_percent = mitre_coverage_percent
            if final_report_imported is not None:
                campaign.final_report_imported = final_report_imported
            if completed:
                campaign.completed_at = campaign.completed_at or datetime.now(UTC)
            session.add(
                AuditEventRecord(
                    campaign_id=campaign_id,
                    tenant_id=tenant_id,
                    actor="system",
                    action="campaign.lifecycle.sync",
                    outcome=status,
                    detail={
                        "cleanup_status": cleanup_status,
                        "mitre_coverage_percent": mitre_coverage_percent,
                        "final_report_imported": final_report_imported,
                        "completed": completed,
                    },
                )
            )

    async def fail_campaign(
        self, campaign_id: str, tenant_id: str, actor: str, error_type: str
    ) -> None:
        async with self.sessions.begin() as session:
            campaign = await session.get(CampaignRecord, campaign_id)
            if campaign is not None and campaign.tenant_id == tenant_id:
                campaign.status = "failed"
                campaign.completed_at = datetime.now(UTC)
                session.add(
                    AuditEventRecord(
                        campaign_id=campaign_id,
                        tenant_id=tenant_id,
                        actor=actor,
                        action="campaign.fail",
                        outcome="failed",
                        detail={"error_type": error_type},
                    )
                )

    async def get_campaign(
        self, campaign_id: str, tenant_id: str
    ) -> CampaignRecordResponse | None:
        async with self.sessions() as session:
            statement = select(CampaignRecord).where(
                CampaignRecord.campaign_id == campaign_id,
                CampaignRecord.tenant_id == tenant_id,
            )
            record = (await session.execute(statement)).scalar_one_or_none()
            if record is None:
                return None
            return CampaignRecordResponse(
                campaign_id=record.campaign_id,
                tenant_id=record.tenant_id,
                scenario_id=record.scenario_id,
                target_ip=record.target_ip,
                status=record.status,
                policy_allowed=record.policy_allowed,
                judge_score=record.judge_score,
                operator_summary=record.operator_summary,
                cleanup_status=record.cleanup_status,
                mitre_coverage_percent=record.mitre_coverage_percent,
                final_report_imported=record.final_report_imported,
                created_at=record.created_at,
                completed_at=record.completed_at,
            )

    async def list_evidence(self, campaign_id: str, tenant_id: str) -> list[EvidenceResponse]:
        async with self.sessions() as session:
            statement = (
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.campaign_id == campaign_id,
                    EvidenceRecord.tenant_id == tenant_id,
                )
                .order_by(EvidenceRecord.created_at.asc())
            )
            records = (await session.execute(statement)).scalars().all()
            return [_evidence_response(record) for record in records]

    async def replace_mitre_coverage(self, coverage: MitreCoverageResponse) -> None:
        async with self.sessions.begin() as session:
            await session.execute(
                delete(MitreCoverageRecord).where(
                    MitreCoverageRecord.campaign_id == coverage.campaign_id,
                    MitreCoverageRecord.tenant_id == coverage.tenant_id,
                )
            )
            for technique in coverage.techniques:
                session.add(
                    MitreCoverageRecord(
                        campaign_id=coverage.campaign_id,
                        tenant_id=coverage.tenant_id,
                        technique_id=technique.technique_id,
                        technique_name=technique.technique_name,
                        tactics=technique.tactics,
                        planned_abilities=technique.planned_abilities,
                        executed_steps=technique.executed_steps,
                        successful_steps=technique.successful_steps,
                        failed_steps=technique.failed_steps,
                        skipped_abilities=technique.skipped_abilities,
                        status=technique.status,
                        updated_at=coverage.generated_at,
                    )
                )
            session.add(
                AuditEventRecord(
                    campaign_id=coverage.campaign_id,
                    tenant_id=coverage.tenant_id,
                    actor="system",
                    action="mitre.coverage.replace",
                    outcome="stored",
                    detail=coverage.summary.model_dump(mode="json"),
                )
            )

    async def get_mitre_coverage(
        self, campaign_id: str, tenant_id: str
    ) -> MitreCoverageResponse | None:
        async with self.sessions() as session:
            evidence_statement = (
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.campaign_id == campaign_id,
                    EvidenceRecord.tenant_id == tenant_id,
                    EvidenceRecord.kind == "mitre-coverage",
                )
                .order_by(EvidenceRecord.created_at.desc())
                .limit(1)
            )
            evidence = (await session.execute(evidence_statement)).scalar_one_or_none()
            if evidence is not None:
                return MitreCoverageResponse.model_validate(evidence.payload)

            statement = (
                select(MitreCoverageRecord)
                .where(
                    MitreCoverageRecord.campaign_id == campaign_id,
                    MitreCoverageRecord.tenant_id == tenant_id,
                )
                .order_by(MitreCoverageRecord.technique_id.asc())
            )
            records = (await session.execute(statement)).scalars().all()
            if not records:
                return None
            techniques = [
                MitreTechniqueCoverage(
                    technique_id=record.technique_id,
                    technique_name=record.technique_name,
                    tactics=record.tactics,
                    planned_abilities=record.planned_abilities,
                    executed_steps=record.executed_steps,
                    successful_steps=record.successful_steps,
                    failed_steps=record.failed_steps,
                    skipped_abilities=record.skipped_abilities,
                    status=record.status,
                )
                for record in records
            ]
            planned = len(techniques)
            attempted = sum(1 for item in techniques if item.executed_steps > 0)
            covered = sum(1 for item in techniques if item.successful_steps > 0)
            generated_at = max(record.updated_at for record in records)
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
                    unmapped_abilities=[],
                ),
                techniques=techniques,
            )
