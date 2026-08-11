from __future__ import annotations

import json

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import (
    ExecutionResult,
    PlannedAction,
    ScanExecution,
    ScanRequest,
    ScanSummary,
)


class RedDirectorLLM:
    """LLM explains fixed plans and bounded findings; it never emits executable commands."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = None
        if settings.llm_enabled:
            try:
                from openai import AsyncOpenAI

                self.client = AsyncOpenAI(
                    api_key=settings.llm_api_key,
                    base_url=settings.llm_base_url,
                )
            except ImportError:
                # The API remains usable without the optional explanation layer.
                self.client = None

    async def summarize(self, action: PlannedAction, result: ExecutionResult) -> str:
        fallback = (
            f"Scenario {action.action_id} finished with status {result.status}. "
            "Review the expected NTShield telemetry and incident correlation."
        )
        if not self.settings.llm_enabled or self.client is None:
            return fallback

        try:
            response = await self.client.chat.completions.create(
                model=self.settings.llm_model,
                temperature=0.1,
                max_tokens=220,
                messages=[
                    {
                        "role": "system",
                        "content": self._system_prompt(),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"action={action.model_dump_json()}\n"
                            f"result={result.model_dump_json()}"
                        ),
                    },
                ],
            )
            return response.choices[0].message.content or fallback
        except Exception:
            return fallback

    async def summarize_scan(
        self,
        *,
        request: ScanRequest,
        execution: ScanExecution,
        summary: ScanSummary,
    ) -> str:
        fallback = (
            f"สแกนระดับ {int(request.level)} สถานะ {execution.status.value}: "
            f"ตรวจแล้ว {execution.scanned_port_count} พอร์ต พบพอร์ตเปิด "
            f"{summary.open_port_count} พอร์ต, finding {summary.finding_count} รายการ "
            f"และคะแนนความเสี่ยง {summary.risk_score}/100. "
            "ให้ตรวจ finding ระดับสูงก่อนและยืนยันผลกับเจ้าของระบบก่อนแก้ไข."
        )
        if not self.settings.llm_enabled or self.client is None:
            return fallback

        compact_payload = {
            "level": int(request.level),
            "dry_run": request.dry_run,
            "status": execution.status.value,
            "scanned_port_count": execution.scanned_port_count,
            "open_ports": execution.open_ports[:100],
            "risk_score": summary.risk_score,
            "severity_counts": summary.severity_counts,
            "top_findings": [
                {
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "port": finding.port,
                    "remediation": finding.remediation,
                }
                for finding in execution.findings[:12]
            ],
        }
        try:
            response = await self.client.chat.completions.create(
                model=self.settings.llm_model,
                temperature=0.1,
                max_tokens=360,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            self._system_prompt()
                            + " สรุปผลสแกนเป็นภาษาไทย 4 ส่วนสั้น ๆ: ภาพรวม, ความเสี่ยงสำคัญ, "
                            "ลำดับแก้ไข, และข้อจำกัดของผลตรวจ. ห้ามกล่าวว่าพอร์ตเปิดเพียงอย่างเดียว "
                            "พิสูจน์ว่ามีช่องโหว่แล้ว."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(compact_payload, ensure_ascii=False),
                    },
                ],
            )
            return response.choices[0].message.content or fallback
        except Exception:
            return fallback

    @staticmethod
    def _system_prompt() -> str:
        return (
            "You are the NTShield Red Team Director for an isolated authorized lab. "
            "Summarize results for a SOC operator. Do not provide exploit steps, payloads, "
            "shell commands, credential attacks, persistence instructions, destructive actions, "
            "evasion, or activity outside the supplied catalog and scan evidence. Reply in concise Thai."
        )
