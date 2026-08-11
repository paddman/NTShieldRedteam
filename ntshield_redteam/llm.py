from __future__ import annotations

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import (
    ExecutionResult,
    PlannedAction,
    ScanFinding,
    ScanSummary,
)


class RedDirectorLLM:
    """LLM explains fixed plans and findings; it never emits executable commands."""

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
                        "content": (
                            "You are the NTShield Red Team Director for an isolated "
                            "authorized lab. "
                            "Summarize results for a SOC operator. Do not provide exploit steps, "
                            "payloads, shell commands, persistence instructions, "
                            "credential attacks, "
                            "or actions outside the supplied catalogued scenario. "
                            "Reply in concise Thai."
                        ),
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
        target_ip: str,
        profile: str,
        summary: ScanSummary,
        findings: list[ScanFinding],
        fallback: str,
    ) -> str:
        if not self.settings.llm_enabled or self.client is None:
            return fallback

        sanitized_findings = [
            {
                "severity": finding.severity.value,
                "title": finding.title,
                "port": finding.port,
                "module": finding.module.value,
                "remediation": finding.remediation,
            }
            for finding in findings[:40]
        ]
        try:
            response = await self.client.chat.completions.create(
                model=self.settings.llm_model,
                temperature=0.1,
                max_tokens=360,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are the NTShield Red Team Director for an isolated "
                            "authorized lab. "
                            "Write a concise Thai SOC summary: coverage, highest risks, "
                            "likely false "
                            "positive caveats, and defensive next actions. Never provide "
                            "exploitation "
                            "steps, payloads, credentials, brute force instructions, "
                            "persistence, shell "
                            "commands, or guidance for attacking public systems."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"target={target_ip}\nprofile={profile}\n"
                            f"summary={summary.model_dump_json()}\n"
                            f"findings={sanitized_findings}"
                        ),
                    },
                ],
            )
            return response.choices[0].message.content or fallback
        except Exception:
            return fallback
