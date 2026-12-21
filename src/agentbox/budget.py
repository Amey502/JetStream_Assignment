"""Tool call and monotonic wall-clock budget tracking."""

from __future__ import annotations

import time
from typing import Callable

from .config import BudgetConfig


class BudgetExceededError(Exception):
    """Raised when an execution budget limit is exhausted."""

    def __init__(self, limit: str, message: str) -> None:
        super().__init__(message)
        self.limit = limit
        self.message = message


class BudgetTracker:
    """Enforces max_tool_calls and max_seconds for a run."""

    def __init__(
        self,
        config: BudgetConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config
        self._clock = clock
        self._start_time = self._clock()
        self._tool_calls_used = 0
        self._tool_calls_attempted = 0

    @property
    def max_tool_calls(self) -> int:
        return self._config.max_tool_calls

    @property
    def max_seconds(self) -> float:
        return self._config.max_seconds

    @property
    def tool_calls_used(self) -> int:
        return self._tool_calls_used

    def elapsed_seconds(self) -> float:
        return max(0.0, self._clock() - self._start_time)

    def remaining_seconds(self) -> float:
        return max(0.0, self._config.max_seconds - self.elapsed_seconds())

    def check_time_budget(self) -> None:
        elapsed = self.elapsed_seconds()
        if elapsed >= self._config.max_seconds:
            raise BudgetExceededError(
                "max_seconds",
                f"Time budget exhausted ({elapsed:.3f}s >= {self._config.max_seconds:.3f}s).",
            )

    def consume_tool_call(self) -> None:
        """Reserve one call slot; raise BudgetExceededError if exhausted."""
        self.check_time_budget()
        self._tool_calls_attempted += 1
        if self._tool_calls_used >= self._config.max_tool_calls:
            raise BudgetExceededError(
                "max_tool_calls",
                f"Tool call budget exhausted ({self._tool_calls_used}/{self._config.max_tool_calls}).",
            )
        self._tool_calls_used += 1

    def snapshot(self) -> dict[str, int | float]:
        return {
            "tool_calls_used": self._tool_calls_used,
            "tool_calls_attempted": self._tool_calls_attempted,
            "max_tool_calls": self._config.max_tool_calls,
            "elapsed_seconds": round(self.elapsed_seconds(), 4),
            "max_seconds": self._config.max_seconds,
        }
