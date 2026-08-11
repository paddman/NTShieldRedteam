from __future__ import annotations

import asyncio
from dataclasses import dataclass, field


@dataclass(slots=True)
class DiscoveryResult:
    scanned_count: int = 0
    timed_out_count: int = 0
    open_latencies: dict[int, float] = field(default_factory=dict)
    reached_deadline: bool = False
    kill_switch_triggered: bool = False
    errors: list[str] = field(default_factory=list)


class RequestBudget:
    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.used = 0
        self._lock = asyncio.Lock()

    async def consume(self, amount: int = 1) -> bool:
        async with self._lock:
            if self.used + amount > self.maximum:
                return False
            self.used += amount
            return True
