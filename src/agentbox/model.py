"""Abstract model interface and scripted implementation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Sequence

from .config import ModelTurn


class AgentModel(ABC):
    """Base interface for agent models."""

    @abstractmethod
    def start(self, task: str) -> None:
        """Initialize the model with the task prompt before the first turn."""

    @abstractmethod
    def next_turn(self) -> ModelTurn | None:
        """Return the next model turn, or None when the model is finished."""

    def record_observation(self, tool_name: str, result: str) -> None:
        """Receive the previous tool call result (ignored by ScriptedModel)."""


class ScriptedModel(AgentModel):
    """Deterministic model driven by task.json script turns."""

    def __init__(self, script: Sequence[ModelTurn]) -> None:
        self._script: tuple[ModelTurn, ...] = tuple(script)
        self._index: int = 0
        self._task: str = ""

    def start(self, task: str) -> None:
        self._task = task
        self._index = 0

    def next_turn(self) -> ModelTurn | None:
        if self._index >= len(self._script):
            return None
        turn = self._script[self._index]
        self._index += 1
        return turn

    @property
    def turns_consumed(self) -> int:
        return self._index

    @property
    def total_turns(self) -> int:
        return len(self._script)
