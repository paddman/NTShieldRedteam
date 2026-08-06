from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

from ntshield_redteam.config import Settings
from ntshield_redteam.models import (
    AuditEventRecord,
    Base,
    CampaignRecord,
    EvidenceRecord,
    OperationRecord,
    TelemetryRecord,
)
from ntshield_redteam.schemas import (
    CampaignRecordResponse,
    CampaignRequest,
    CampaignResult,
    EvidenceResponse,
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


class PostgresAuditStore:
    """Append-oriented PostgreSQL store for campaigns, telemetry, evidence and audit events."""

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
            # Flush the parent row before appending its first audit event. The models do not expose
            # an ORM relationship on purpose, so SQLAlchemy cannot otherwise infer dependency order.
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

    async def record_evidence(
        self,
        campaign_id: str,
        tenant_id: str,
        kind: str,
        payload: dict[str, Any],
    ) -> EvidenceResponse:
        evidence_id = f"evd_{uuid4().hex}"
        digest = evidence_sha256(payload)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            campaign_id=campaign_id,
            tenant_id=tenant_id,
            kind=kind,
            sha256=digest,
            payload=payload,
        )
        async with self.sessions.begin() as session:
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
        return EvidenceResponse(
            evidence_id=evidence_id,
            campaign_id=campaign_id,
            tenant_id=tenant_id,
            kind=kind,
            sha256=digest,
            payload=payload,
            created_at=record.created_at or datetime.now(UTC),
        )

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
            return [
                EvidenceResponse(
                    evidence_id=record.evidence_id,
                    campaign_id=record.campaign_id,
                    tenant_id=record.tenant_id,
                    kind=record.kind,
                    sha256=record.sha256,
                    payload=record.payload,
                    created_at=record.created_at,
                )
                for record in records
            ]
