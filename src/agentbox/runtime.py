"""Core AgentBox execution loop."""

from __future__ import annotations

from typing import Any

from .approval import ApprovalHandler, ApprovalTimeoutError, NonInteractiveApprovalHandler
from .budget import BudgetExceededError, BudgetTracker
from .config import PolicyConfig, TaskConfig
from .model import AgentModel
from .policy import PolicyEngine
from .sandbox import Sandbox, SandboxTimeoutError
from .tools import ToolRegistry, default_tool_registry
from .tracing import JsonTraceEmitter, TraceEmitter


class AgentRuntime:
    """Runs one agent inside a started Sandbox with policy and budget enforcement."""

    def __init__(
        self,
        *,
        task: TaskConfig,
        policy: PolicyConfig,
        model: AgentModel,
        sandbox: Sandbox,
        emitter: TraceEmitter,
        registry: ToolRegistry | None = None,
        policy_engine: PolicyEngine | None = None,
        approval_handler: ApprovalHandler | None = None,
        budget: BudgetTracker | None = None,
    ) -> None:
        self.task = task
        self.policy = policy
        self.model = model
        self.sandbox = sandbox
        self.emitter = emitter
        self.registry = registry if registry is not None else default_tool_registry()
        self.policy_engine = (
            policy_engine
            if policy_engine is not None
            else PolicyEngine(policy=policy, known_tools=self.registry.names())
        )
        self.approval_handler = (
            approval_handler if approval_handler is not None else NonInteractiveApprovalHandler()
        )
        self.budget = budget if budget is not None else BudgetTracker(policy.budget)

    def run(self) -> dict[str, Any]:
        """Run the agent until completion, budget exhaustion, interruption, or error."""
        try:
            self.model.start(self.task.task)

            while True:
                self.budget.check_time_budget()

                turn = self.model.next_turn()
                if turn is None:
                    return self.emitter.finalize(
                        "completed",
                        metadata={"budget": self.budget.snapshot()},
                    )

                if turn.text is not None:
                    self.emitter.emit_llm(turn.text)
                    continue

                assert turn.tool_call is not None
                tool_call = turn.tool_call

                try:
                    self.budget.consume_tool_call()
                except BudgetExceededError as exc:
                    self.emitter.emit_tool_call(tool_call.name, tool_call.args)
                    self.emitter.emit_budget_exceeded(exc.limit, exc.message)
                    return self.emitter.finalize(
                        "budget_exceeded",
                        metadata={"budget": self.budget.snapshot()},
                    )

                self.emitter.emit_tool_call(tool_call.name, tool_call.args)

                decision = self.policy_engine.evaluate(tool_call)
                self.emitter.emit_policy_decision(decision.decision, decision.reason)

                if decision.decision == "blocked":
                    blocked_msg = f"Error: blocked by policy — {decision.reason}"
                    self.emitter.emit_tool_result(blocked_msg, error=True)
                    self.model.record_observation(tool_call.name, blocked_msg)
                    continue

                sanitized_argv = decision.sanitized_argv
                if decision.decision == "needs_approval":
                    remaining = self.budget.remaining_seconds()
                    if remaining <= 0:
                        raise BudgetExceededError(
                            "max_seconds",
                            "Time budget exhausted before approval prompt.",
                        )
                    try:
                        approval = self.approval_handler.request_approval(
                            tool_call,
                            decision.reason,
                            timeout=remaining,
                        )
                    except ApprovalTimeoutError as exc:
                        raise BudgetExceededError("max_seconds", str(exc)) from exc

                    self.emitter.emit_approval_decision(
                        tool_call.name,
                        approval.approved,
                        approval.mode,
                        approval.reason,
                    )
                    if not approval.approved:
                        denied_msg = f"Error: {approval.reason}"
                        self.emitter.emit_tool_result(denied_msg, error=True)
                        self.model.record_observation(tool_call.name, denied_msg)
                        continue

                    self.budget.check_time_budget()
                    if tool_call.name == "shell":
                        command = tool_call.args.get("command", "")
                        sanitized_argv = self.policy_engine.prepare_shell_argv(command)
                        if sanitized_argv is None:
                            err_msg = "Error: shell command failed re-validation after approval."
                            self.emitter.emit_tool_result(err_msg, error=True)
                            self.model.record_observation(tool_call.name, err_msg)
                            continue

                remaining = self.budget.remaining_seconds()
                if remaining <= 0:
                    raise BudgetExceededError(
                        "max_seconds",
                        "Time budget exhausted before tool execution.",
                    )

                try:
                    result = self.registry.execute(
                        tool_call.name,
                        tool_call.args,
                        self.sandbox,
                        timeout=remaining,
                        sanitized_argv=sanitized_argv,
                    )
                except SandboxTimeoutError as exc:
                    self.emitter.emit_tool_result(f"Error: {exc}", error=True)
                    self.emitter.emit_budget_exceeded("max_seconds", str(exc))
                    return self.emitter.finalize(
                        "budget_exceeded",
                        metadata={"budget": self.budget.snapshot()},
                    )
                except Exception as exc:
                    err_msg = f"Error: tool '{tool_call.name}' failed: {exc}"
                    self.emitter.emit_tool_result(err_msg, error=True)
                    self.model.record_observation(tool_call.name, err_msg)
                    continue

                self.emitter.emit_tool_result(result, error=result.startswith("Error:"))
                self.model.record_observation(tool_call.name, result)

        except BudgetExceededError as exc:
            self.emitter.emit_budget_exceeded(exc.limit, exc.message)
            return self.emitter.finalize(
                "budget_exceeded",
                metadata={"budget": self.budget.snapshot()},
            )
        except KeyboardInterrupt:
            return self.emitter.finalize(
                "stopped",
                error="Run interrupted by user.",
                metadata={"budget": self.budget.snapshot()},
            )
        except Exception as exc:
            return self.emitter.finalize(
                "error",
                error=str(exc),
                metadata={"budget": self.budget.snapshot()},
            )


def create_default_emitter(run_id: str, task: str) -> JsonTraceEmitter:
    return JsonTraceEmitter(run_id=run_id, task=task)
