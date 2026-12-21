"""Trace interface and atomic JSON trace emitter."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import tempfile
from typing import Any


VALID_STATUSES = frozenset({"completed", "budget_exceeded", "stopped", "error"})
VALID_DECISIONS = frozenset({"allowed", "blocked", "needs_approval"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_json_safe(value: Any) -> Any:
    """Coerce values into strict JSON-serializable data."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(k): make_json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [make_json_safe(item) for item in value]
    return repr(value)


class TraceEmitter(ABC):
    """Interface for recording agent execution events."""

    @abstractmethod
    def emit_llm(self, output: str) -> None: ...

    @abstractmethod
    def emit_tool_call(self, tool: str, args: dict[str, Any]) -> None: ...

    @abstractmethod
    def emit_policy_decision(self, decision: str, reason: str) -> None: ...

    @abstractmethod
    def emit_approval_decision(
        self,
        tool: str,
        approved: bool,
        mode: str,
        reason: str,
    ) -> None: ...

    @abstractmethod
    def emit_tool_result(self, result: str, *, error: bool = False) -> None: ...

    @abstractmethod
    def emit_budget_exceeded(self, limit: str, reason: str) -> None: ...

    @abstractmethod
    def emit_event(self, step_type: str, payload: dict[str, Any]) -> None: ...

    @abstractmethod
    def finalize(
        self,
        status: str,
        *,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...


class JsonTraceEmitter(TraceEmitter):
    """In-memory JSON trace builder that guarantees valid JSON output."""

    def __init__(
        self,
        *,
        run_id: str,
        task: str,
    ) -> None:
        self._run_id = run_id
        self._task = task
        self._started_at = _utc_now_iso()
        self._steps: list[dict[str, Any]] = []
        self._next_step = 1
        self._trace: dict[str, Any] | None = None

    def _append(self, step_type: str, fields: dict[str, Any]) -> None:
        step: dict[str, Any] = {
            "step": self._next_step,
            "type": step_type,
            "timestamp": _utc_now_iso(),
        }
        for key, value in fields.items():
            step[key] = make_json_safe(value)
        self._steps.append(step)
        self._next_step += 1

    def emit_llm(self, output: str) -> None:
        self._append("llm", {"output": str(output)})

    def emit_tool_call(self, tool: str, args: dict[str, Any]) -> None:
        self._append("tool_call", {"tool": str(tool), "args": args})

    def emit_policy_decision(self, decision: str, reason: str) -> None:
        if decision not in VALID_DECISIONS:
            raise ValueError(
                f"Invalid policy decision '{decision}'; expected one of {sorted(VALID_DECISIONS)}."
            )
        self._append("policy_decision", {"decision": decision, "reason": str(reason)})

    def emit_approval_decision(
        self,
        tool: str,
        approved: bool,
        mode: str,
        reason: str,
    ) -> None:
        self._append(
            "approval_decision",
            {
                "tool": str(tool),
                "approved": bool(approved),
                "mode": str(mode),
                "reason": str(reason),
            },
        )

    def emit_tool_result(self, result: str, *, error: bool = False) -> None:
        fields: dict[str, Any] = {"result": str(result)}
        if error:
            fields["is_error"] = True
        self._append("tool_result", fields)

    def emit_budget_exceeded(self, limit: str, reason: str) -> None:
        self._append("budget_exceeded", {"limit": str(limit), "reason": str(reason)})

    def emit_event(self, step_type: str, payload: dict[str, Any]) -> None:
        self._append(str(step_type), dict(payload))

    def finalize(
        self,
        status: str,
        *,
        error: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(
                f"Invalid trace status '{status}'; expected one of {sorted(VALID_STATUSES)}."
            )
        trace: dict[str, Any] = {
            "status": status,
            "run_id": self._run_id,
            "task": self._task,
            "started_at": self._started_at,
            "finished_at": _utc_now_iso(),
            "steps": self._steps,
        }
        if error is not None:
            trace["error"] = make_json_safe(error)
        if metadata:
            trace["metadata"] = make_json_safe(metadata)
        self._trace = make_json_safe(trace)
        return self._trace

    def to_dict(self) -> dict[str, Any]:
        if self._trace is not None:
            return self._trace
        return {
            "status": "stopped",
            "run_id": self._run_id,
            "task": self._task,
            "started_at": self._started_at,
            "steps": list(self._steps),
        }

    def write_json(self, path: str | Path) -> Path:
        """Atomically write the trace as UTF-8 JSON."""
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".agentbox-trace-",
            suffix=".tmp",
            dir=str(out_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
            os.replace(tmp_name, out_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return out_path
