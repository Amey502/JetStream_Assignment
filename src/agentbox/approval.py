"""Approval handlers for tools in tools.require_approval."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import json
import queue
import sys
import threading
from typing import Callable, TextIO

from .config import ToolCall


@dataclass(frozen=True)
class ApprovalResult:
    """Outcome of an approval request."""

    approved: bool
    mode: str  # "interactive", "non_interactive", or "callback"
    reason: str


class ApprovalTimeoutError(TimeoutError):
    """Raised when waiting for human approval exhausts the time budget."""


class ApprovalHandler(ABC):
    """Interface for deciding whether a needs_approval tool call may proceed."""

    @abstractmethod
    def request_approval(
        self,
        tool_call: ToolCall,
        reason: str,
        *,
        timeout: float,
    ) -> ApprovalResult:
        """Return an approval decision, or raise ApprovalTimeoutError if budget expires."""


class NonInteractiveApprovalHandler(ApprovalHandler):
    """Always denies execution when no human approver is available."""

    def request_approval(
        self,
        tool_call: ToolCall,
        reason: str,
        *,
        timeout: float,
    ) -> ApprovalResult:
        return ApprovalResult(
            approved=False,
            mode="non_interactive",
            reason=(
                f"Tool '{tool_call.name}' requires human approval, "
                "which is unavailable in non-interactive mode."
            ),
        )


class CallbackApprovalHandler(ApprovalHandler):
    """Delegates approval to a callable."""

    def __init__(self, callback: Callable[[ToolCall, str], bool]) -> None:
        self._callback = callback

    def request_approval(
        self,
        tool_call: ToolCall,
        reason: str,
        *,
        timeout: float,
    ) -> ApprovalResult:
        if timeout <= 0:
            raise ApprovalTimeoutError("Time budget exhausted before approval.")
        approved = bool(self._callback(tool_call, reason))
        return ApprovalResult(
            approved=approved,
            mode="callback",
            reason=(
                f"Tool '{tool_call.name}' approved by approver callback."
                if approved
                else f"Tool '{tool_call.name}' denied by approver callback."
            ),
        )


class InteractiveApprovalHandler(ApprovalHandler):
    """Prompts a human operator with a wall-clock timeout."""

    def __init__(
        self,
        *,
        input_stream: TextIO | None = None,
        output_stream: TextIO | None = None,
        require_tty: bool = True,
    ) -> None:
        self._input = input_stream if input_stream is not None else sys.stdin
        self._output = output_stream if output_stream is not None else sys.stderr
        self._require_tty = require_tty

    def request_approval(
        self,
        tool_call: ToolCall,
        reason: str,
        *,
        timeout: float,
    ) -> ApprovalResult:
        if timeout <= 0:
            raise ApprovalTimeoutError("Time budget exhausted while awaiting approval.")
        if self._require_tty and not self._input.isatty():
            return ApprovalResult(
                approved=False,
                mode="non_interactive",
                reason=(
                    f"Tool '{tool_call.name}' requires human approval, "
                    "but stdin is not interactive."
                ),
            )

        args_preview = json.dumps(tool_call.args, ensure_ascii=False, default=str)
        prompt = (
            f"\n[AgentBox Approval Required]\n"
            f"  Tool:   {tool_call.name}\n"
            f"  Args:   {args_preview}\n"
            f"  Reason: {reason}\n"
            f"Approve execution? [y/N]: "
        )
        self._output.write(prompt)
        self._output.flush()

        response_queue: queue.Queue[str] = queue.Queue(maxsize=1)

        def _read_line() -> None:
            try:
                line = self._input.readline()
            except Exception:
                line = ""
            response_queue.put(line)

        reader = threading.Thread(target=_read_line, daemon=True)
        reader.start()
        try:
            answer = response_queue.get(timeout=max(0.05, float(timeout)))
        except queue.Empty as exc:
            self._output.write("\n[Approval timed out]\n")
            self._output.flush()
            raise ApprovalTimeoutError(
                f"Time budget exhausted while waiting for approval of '{tool_call.name}'."
            ) from exc

        cleaned = answer.strip().lower()
        if cleaned in ("y", "yes"):
            return ApprovalResult(
                approved=True,
                mode="interactive",
                reason=f"Tool '{tool_call.name}' approved interactively by user.",
            )
        if answer == "":
            return ApprovalResult(
                approved=False,
                mode="interactive",
                reason=f"Tool '{tool_call.name}' denied (no input / EOF).",
            )
        return ApprovalResult(
            approved=False,
            mode="interactive",
            reason=f"Tool '{tool_call.name}' denied interactively by user.",
        )
