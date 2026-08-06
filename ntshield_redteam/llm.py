from __future__ import annotations

from openai import AsyncOpenAI, OpenAIError

from ntshield_redteam.config import Settings
from ntshield_redteam.schemas import ExecutionResult, PlannedAction


class RedDirectorLLM:
    """LLM explains fixed plans; it never emits executable shell commands."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.client = AsyncOpenAI(api_key=settings.llm_api_key, base_url=settings.llm_base_url)

    async def summarize(self, action: PlannedAction, result: ExecutionResult) -> str:
        fallback = (
            f"Scenario {action.action_id} finished with status {result.status}. "
            "Review the expected NTShield telemetry and incident correlation."
        )
        if not self.settings.llm_enabled:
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
                            "You are the NTShield Red Team Director for an isolated authorized lab. "
                            "Summarize results for a SOC operator. Do not provide exploit steps, "
                            "payloads, shell commands, persistence instructions, or actions outside "
                            "the supplied catalogued scenario. Reply in concise Thai."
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
        except OpenAIError:
            return fallback
