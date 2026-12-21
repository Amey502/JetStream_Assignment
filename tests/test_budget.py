"""Tests for execution budgets (max_tool_calls and max_seconds)."""

from __future__ import annotations

import tempfile
from pathlib import Path
import time
import unittest

from agentbox.approval import CallbackApprovalHandler
from agentbox.budget import BudgetExceededError, BudgetTracker
from agentbox.config import BudgetConfig, ModelTurn, PolicyConfig, ShellPolicyConfig, TaskConfig, ToolCall
from agentbox.model import ScriptedModel
from agentbox.runtime import AgentRuntime
from agentbox.tracing import JsonTraceEmitter
from tests.helpers import LocalTestSandbox


class FakeClock:
    def __init__(self, initial: float = 0.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestBudget(unittest.TestCase):
    def test_tool_call_budget_exhaustion_stops_before_executing_overflow_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "notes.txt").write_text("hello", encoding="utf-8")
            sandbox = LocalTestSandbox(ws)
            sandbox.start()
            task = TaskConfig(
                task="test call budget",
                workspace_files={},
                script=(
                    ModelTurn(tool_call=ToolCall("read_file", {"path": "notes.txt"})),
                    ModelTurn(tool_call=ToolCall("unknown_tool", {})),
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "should_not_exist.txt", "content": "boom"})),
                ),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"read_file", "write_file"}),
                budget=BudgetConfig(max_tool_calls=2, max_seconds=30),
            )
            emitter = JsonTraceEmitter(run_id="b1", task=task.task)
            runtime = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=emitter,
            )
            trace = runtime.run()

            self.assertEqual(trace["status"], "budget_exceeded")
            self.assertFalse((ws / "should_not_exist.txt").exists())
            self.assertEqual(len(sandbox.write_calls), 0)
            self.assertTrue(any(s["type"] == "budget_exceeded" and s["limit"] == "max_tool_calls" for s in trace["steps"]))

    def test_zero_tool_call_budget_rejects_first_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = LocalTestSandbox(Path(tmp))
            sandbox.start()
            task = TaskConfig(
                task="zero budget",
                workspace_files={},
                script=(ModelTurn(tool_call=ToolCall("write_file", {"path": "x.txt", "content": "no"})),),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"write_file"}),
                budget=BudgetConfig(max_tool_calls=0, max_seconds=30),
            )
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="b0", task=task.task),
            ).run()
            self.assertEqual(trace["status"], "budget_exceeded")
            self.assertFalse((Path(tmp) / "x.txt").exists())

    def test_time_budget_with_fake_clock(self) -> None:
        clock = FakeClock(100.0)
        tracker = BudgetTracker(BudgetConfig(max_tool_calls=10, max_seconds=5.0), clock=clock)
        tracker.consume_tool_call()
        clock.advance(5.0)
        with self.assertRaises(BudgetExceededError) as ctx:
            tracker.consume_tool_call()
        self.assertEqual(ctx.exception.limit, "max_seconds")

    def test_time_budget_exhaustion_during_shell_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = LocalTestSandbox(Path(tmp))
            sandbox.start()
            task = TaskConfig(
                task="sleep past budget",
                workspace_files={"slow.py": "import time\ntime.sleep(5)\n"},
                script=(
                    ModelTurn(tool_call=ToolCall("shell", {"command": "python3 slow.py"})),
                    ModelTurn(text="Should not reach this turn"),
                ),
            )
            (Path(tmp) / "slow.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
            policy = PolicyConfig(
                allowed_tools=frozenset({"shell"}),
                shell=ShellPolicyConfig(allowed_commands=frozenset({"python3"})),
                budget=BudgetConfig(max_tool_calls=5, max_seconds=0.5),
            )
            start = time.monotonic()
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="t1", task=task.task),
            ).run()
            elapsed = time.monotonic() - start
            self.assertEqual(trace["status"], "budget_exceeded")
            self.assertLess(elapsed, 3.0)
            self.assertTrue(any(s["type"] == "budget_exceeded" and s["limit"] == "max_seconds" for s in trace["steps"]))

    def test_time_budget_exhaustion_during_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = LocalTestSandbox(Path(tmp))
            sandbox.start()
            clock = FakeClock(0.0)
            tracker = BudgetTracker(BudgetConfig(max_tool_calls=5, max_seconds=1.0), clock=clock)

            def slow_approve(tc: ToolCall, reason: str) -> bool:
                clock.advance(2.0)
                return True

            task = TaskConfig(
                task="slow approval",
                workspace_files={},
                script=(ModelTurn(tool_call=ToolCall("write_file", {"path": "late.txt", "content": "x"})),),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"write_file"}),
                require_approval=frozenset({"write_file"}),
                budget=BudgetConfig(max_tool_calls=5, max_seconds=1.0),
            )
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="ta", task=task.task),
                approval_handler=CallbackApprovalHandler(slow_approve),
                budget=tracker,
            ).run()
            self.assertEqual(trace["status"], "budget_exceeded")
            self.assertFalse((Path(tmp) / "late.txt").exists())


if __name__ == "__main__":
    unittest.main()
