from __future__ import annotations

from typing import TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from ntshield_redteam.caldera import CalderaClient
from ntshield_redteam.catalog import get_action
from ntshield_redteam.config import Settings
from ntshield_redteam.executor import SafeExecutor
from ntshield_redteam.llm import RedDirectorLLM
from ntshield_redteam.policy import PolicyEngine
from ntshield_redteam.schemas import (
    CampaignRequest,
    CampaignResult,
    ExecutionResult,
    PlannedAction,
    PolicyDecision,
    Risk,
)
from ntshield_redteam.storage import PostgresAuditStore
from ntshield_redteam.telemetry import NTShieldTelemetryClient


class CampaignState(TypedDict, total=False):
    request: CampaignRequest
    campaign_id: str
    action: PlannedAction
    policy: PolicyDecision
    execution: ExecutionResult
    judge_score: int
    operator_summary: str


class RedTeamOrchestrator:
    def __init__(self, settings: Settings, store: PostgresAuditStore) -> None:
        self.settings = settings
        self.store = store
        self.policy_engine = PolicyEngine(settings)
        self.caldera = CalderaClient(settings)
        self.executor = SafeExecutor(settings, self.caldera)
        self.telemetry = NTShieldTelemetryClient(settings)
        self.director = RedDirectorLLM(settings)
        self.graph = self._build_graph()

    def _build_graph(self):
        graph = StateGraph(CampaignState)
        graph.add_node("plan", self._plan)
        graph.add_node("policy", self._policy)
        graph.add_node("blocked", self._blocked)
        graph.add_node("execute", self._execute)
        graph.add_node("judge", self._judge)
        graph.add_node("summarize", self._summarize)

        graph.add_edge(START, "plan")
        graph.add_edge("plan", "policy")
        graph.add_conditional_edges(
            "policy",
            lambda state: "execute" if state["policy"].allowed else "blocked",
            {"execute": "execute", "blocked": "blocked"},
        )
        graph.add_edge("blocked", "judge")
        graph.add_edge("execute", "judge")
        graph.add_edge("judge", "summarize")
        graph.add_edge("summarize", END)
        return graph.compile()

    async def run(self, request: CampaignRequest) -> CampaignResult:
        campaign_id = f"cmp_{uuid4().hex[:12]}"
        await self.store.create_campaign(campaign_id, request)
        try:
            state = await self.graph.ainvoke(
                {"request": request, "campaign_id": campaign_id}
            )
            await self.store.record_policy(
                campaign_id=campaign_id,
                tenant_id=request.tenant_id,
                actor=request.requested_by,
                allowed=state["policy"].allowed,
                reason=state["policy"].reason,
            )

            execution = state["execution"]
            provider = str(execution.evidence.get("provider", "safe-catalog"))
            await self.store.record_operation(
                campaign_id=campaign_id,
                tenant_id=request.tenant_id,
                provider=provider,
                status=execution.status,
                external_id=execution.evidence.get("operation_id"),
                request_payload=state["action"].parameters,
                response_payload=execution.evidence,
            )
            await self.store.record_evidence(
                campaign_id=campaign_id,
                tenant_id=request.tenant_id,
                kind="execution-result",
                payload=execution.model_dump(mode="json"),
            )

            telemetry_event, telemetry_delivery = await self.telemetry.publish_execution(
                campaign_id=campaign_id,
                request=request,
                result=execution,
            )
            await self.store.record_telemetry(
                telemetry_event,
                delivery_status=telemetry_delivery.status,
            )

            result = CampaignResult(
                campaign_id=campaign_id,
                tenant_id=request.tenant_id,
                scenario_id=request.scenario_id,
                policy=state["policy"],
                execution=execution,
                judge_score=state["judge_score"],
                operator_summary=state["operator_summary"],
                telemetry_delivery=telemetry_delivery,
            )
            await self.store.complete_campaign(result)
            return result
        except Exception as exc:
            await self.store.fail_campaign(
                campaign_id=campaign_id,
                tenant_id=request.tenant_id,
                actor=request.requested_by,
                error_type=type(exc).__name__,
            )
            raise

    async def _plan(self, state: CampaignState) -> dict:
        request = state["request"]
        catalog = get_action(request.scenario_id)
        if catalog is None:
            action = PlannedAction(
                action_id=request.scenario_id,
                target_ip=str(request.target_ip),
                risk=Risk.HIGH,
                requires_approval=True,
                parameters={"executor": "unknown"},
            )
        else:
            action = PlannedAction(
                action_id=request.scenario_id,
                target_ip=str(request.target_ip),
                risk=Risk(catalog["risk"]),
                requires_approval=bool(catalog["requires_approval"]),
                parameters=catalog,
            )
        return {"action": action}

    async def _policy(self, state: CampaignState) -> dict:
        request = state["request"]
        decision = self.policy_engine.evaluate(state["action"], request.approval_code)
        return {"policy": decision}

    async def _blocked(self, state: CampaignState) -> dict:
        action = state["action"]
        return {
            "execution": ExecutionResult(
                status="blocked",
                action_id=action.action_id,
                target_ip=action.target_ip,
                evidence={"reason": state["policy"].reason},
            )
        }

    async def _execute(self, state: CampaignState) -> dict:
        request = state["request"]
        return {
            "execution": await self.executor.run(
                state["action"],
                request.dry_run,
                state["campaign_id"],
                request.tenant_id,
            )
        }

    async def _judge(self, state: CampaignState) -> dict:
        status_scores = {
            "blocked": 0,
            "failed": 20,
            "simulated": 70,
            "queued": 80,
            "executed": 90,
        }
        score = status_scores[state["execution"].status]
        if state["policy"].allowed:
            score += 10
        return {"judge_score": min(score, 100)}

    async def _summarize(self, state: CampaignState) -> dict:
        summary = await self.director.summarize(state["action"], state["execution"])
        return {"operator_summary": summary}
