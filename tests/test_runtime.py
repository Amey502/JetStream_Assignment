"""Tests for AgentRuntime loop, approval modes, script continuation, and model abstraction."""

from __future__ import annotations

import io
from pathlib import Path
import tempfile
import unittest

from agentbox.approval import (
    CallbackApprovalHandler,
    InteractiveApprovalHandler,
    NonInteractiveApprovalHandler,
)
from agentbox.config import BudgetConfig, ModelTurn, PolicyConfig, ShellPolicyConfig, TaskConfig, ToolCall
from agentbox.model import AgentModel, ScriptedModel
from agentbox.runtime import AgentRuntime
from agentbox.tracing import JsonTraceEmitter
from tests.helpers import LocalTestSandbox


class TestRuntime(unittest.TestCase):
    def test_text_turn_does_not_terminate_and_script_completes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            sandbox = LocalTestSandbox(ws)
            sandbox.start()
            task = TaskConfig(
                task="write and summarize",
                workspace_files={},
                script=(
                    ModelTurn(text="Starting task."),
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "out.txt", "content": "abc"})),
                    ModelTurn(text="Intermediate note."),
                    ModelTurn(tool_call=ToolCall("read_file", {"path": "out.txt"})),
                    ModelTurn(text="Done."),
                ),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"read_file", "write_file"}),
                budget=BudgetConfig(max_tool_calls=10, max_seconds=30),
            )
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="r1", task=task.task),
            ).run()

            self.assertEqual(trace["status"], "completed")
            llm_steps = [s for s in trace["steps"] if s["type"] == "llm"]
            self.assertEqual(len(llm_steps), 3)
            self.assertEqual(llm_steps[-1]["output"], "Done.")
            self.assertTrue((ws / "out.txt").exists())

    def test_script_continues_after_blocked_and_failed_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            sandbox = LocalTestSandbox(ws, fail_next="simulated IO boom")
            sandbox.start()
            task = TaskConfig(
                task="continue on error",
                workspace_files={},
                script=(
                    ModelTurn(tool_call=ToolCall("unknown_tool", {})),
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "will_fail.txt", "content": "x"})),
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "after.txt", "content": "survived"})),
                    ModelTurn(text="Finished despite errors."),
                ),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"write_file"}),
                budget=BudgetConfig(max_tool_calls=10, max_seconds=30),
            )
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="r2", task=task.task),
            ).run()

            self.assertEqual(trace["status"], "completed")
            self.assertEqual((ws / "after.txt").read_text(encoding="utf-8"), "survived")
            results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
            self.assertEqual(len(results), 3)
            self.assertIn("blocked", results[0].lower())
            self.assertIn("simulated IO boom", results[1])
            self.assertIn("Wrote", results[2])

    def test_require_approval_non_interactive_does_not_execute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            sandbox = LocalTestSandbox(ws)
            sandbox.start()
            task = TaskConfig(
                task="approval non-interactive",
                workspace_files={},
                script=(
                    ModelTurn(tool_call=ToolCall("shell", {"command": "python3 --version"})),
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "after.txt", "content": "ok"})),
                ),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"shell", "write_file"}),
                shell=ShellPolicyConfig(allowed_commands=frozenset({"python3"})),
                require_approval=frozenset({"shell"}),
                budget=BudgetConfig(max_tool_calls=10, max_seconds=30),
            )
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="r3", task=task.task),
                approval_handler=NonInteractiveApprovalHandler(),
            ).run()

            self.assertEqual(trace["status"], "completed")
            self.assertEqual(sandbox.exec_calls, [])
            self.assertEqual((ws / "after.txt").read_text(encoding="utf-8"), "ok")
            decisions = [s["decision"] for s in trace["steps"] if s["type"] == "policy_decision"]
            self.assertEqual(decisions, ["needs_approval", "allowed"])
            apr_steps = [s for s in trace["steps"] if s["type"] == "approval_decision"]
            self.assertEqual(len(apr_steps), 1)
            self.assertFalse(apr_steps[0]["approved"])

    def test_require_approval_interactive_allow_and_deny(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            sandbox = LocalTestSandbox(ws)
            sandbox.start()
            task = TaskConfig(
                task="approval interactive",
                workspace_files={},
                script=(
                    ModelTurn(tool_call=ToolCall("shell", {"command": "python3 --version"})),
                ),
            )
            policy = PolicyConfig(
                allowed_tools=frozenset({"shell"}),
                shell=ShellPolicyConfig(allowed_commands=frozenset({"python3"})),
                require_approval=frozenset({"shell"}),
                budget=BudgetConfig(max_tool_calls=10, max_seconds=30),
            )

            out_buf = io.StringIO()
            approved_trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="r4a", task=task.task),
                approval_handler=InteractiveApprovalHandler(
                    input_stream=io.StringIO("y\n"),
                    output_stream=out_buf,
                    require_tty=False,
                ),
            ).run()
            self.assertEqual(approved_trace["status"], "completed")
            self.assertEqual(len(sandbox.exec_calls), 1)
            self.assertIn("Approve execution?", out_buf.getvalue())

            denied_trace = AgentRuntime(
                task=task,
                policy=policy,
                model=ScriptedModel(task.script),
                sandbox=sandbox,
                emitter=JsonTraceEmitter(run_id="r4b", task=task.task),
                approval_handler=InteractiveApprovalHandler(
                    input_stream=io.StringIO("n\n"),
                    output_stream=io.StringIO(),
                    require_tty=False,
                ),
            ).run()
            self.assertEqual(denied_trace["status"], "completed")
            self.assertEqual(len(sandbox.exec_calls), 1)
            apr = [s for s in denied_trace["steps"] if s["type"] == "approval_decision"][0]
            self.assertFalse(apr["approved"])

    def test_observation_hook_supports_future_llm_adapter(self) -> None:
        observed: list[tuple[str, str]] = []

        class RecordingModel(AgentModel):
            def __init__(self) -> None:
                self.turns = [
                    ModelTurn(tool_call=ToolCall("write_file", {"path": "a.txt", "content": "hi"})),
                    ModelTurn(text="All done."),
                ]
                self.idx = 0

            def start(self, task: str) -> None:
                self.task = task

            def next_turn(self) -> ModelTurn | None:
                if self.idx >= len(self.turns):
                    return None
                t = self.turns[self.idx]
                self.idx += 1
                return t

            def record_observation(self, tool_name: str, result: str) -> None:
                observed.append((tool_name, result))

        with tempfile.TemporaryDirectory() as tmp:
            sb = LocalTestSandbox(Path(tmp))
            sb.start()
            task = TaskConfig(task="llm hook", workspace_files={}, script=())
            policy = PolicyConfig(allowed_tools=frozenset({"write_file"}))
            trace = AgentRuntime(
                task=task,
                policy=policy,
                model=RecordingModel(),
                sandbox=sb,
                emitter=JsonTraceEmitter(run_id="r5", task=task.task),
                approval_handler=CallbackApprovalHandler(lambda tc, r: True),
            ).run()
            self.assertEqual(trace["status"], "completed")
            self.assertEqual(len(observed), 1)
            self.assertEqual(observed[0][0], "write_file")
            self.assertIn("Wrote", observed[0][1])


if __name__ == "__main__":
    unittest.main()
