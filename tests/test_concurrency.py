"""Tests for concurrent execution of multiple isolated agents."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
import unittest

from agentbox.config import BudgetConfig, ModelTurn, PolicyConfig, TaskConfig, ToolCall
from agentbox.runner import AgentJob, run_concurrent
from tests.helpers import LocalTestSandbox


class TestConcurrency(unittest.TestCase):
    def test_three_agents_run_concurrently_without_interference_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = Path(outer)
            seen_workspaces: dict[str, Path] = {}
            lock = threading.Lock()

            def make_sandbox(run_id: str, ws_path: Path) -> LocalTestSandbox:
                with lock:
                    seen_workspaces[run_id] = ws_path
                if run_id == "agent-fail":
                    raise RuntimeError("Simulated sandbox startup failure")
                return LocalTestSandbox(ws_path)

            jobs = [
                AgentJob(
                    run_id="agent-1",
                    task=TaskConfig(
                        task="agent 1 task",
                        workspace_files={"id.txt": "ONE"},
                        script=(
                            ModelTurn(tool_call=ToolCall("read_file", {"path": "id.txt"})),
                            ModelTurn(tool_call=ToolCall("write_file", {"path": "out.txt", "content": "RESULT_ONE"})),
                            ModelTurn(tool_call=ToolCall("read_file", {"path": "out.txt"})),
                        ),
                    ),
                    policy=PolicyConfig(
                        allowed_tools=frozenset({"read_file", "write_file"}),
                        budget=BudgetConfig(max_tool_calls=5, max_seconds=30),
                    ),
                    trace_out=outer_path / "trace1.json",
                    sandbox_factory=make_sandbox,
                    workspace_base_dir=outer_path,
                ),
                AgentJob(
                    run_id="agent-2",
                    task=TaskConfig(
                        task="agent 2 task",
                        workspace_files={"id.txt": "TWO"},
                        script=(
                            ModelTurn(tool_call=ToolCall("read_file", {"path": "id.txt"})),
                            ModelTurn(tool_call=ToolCall("write_file", {"path": "out.txt", "content": "RESULT_TWO"})),
                            ModelTurn(tool_call=ToolCall("read_file", {"path": "out.txt"})),
                        ),
                    ),
                    policy=PolicyConfig(
                        allowed_tools=frozenset({"read_file", "write_file"}),
                        budget=BudgetConfig(max_tool_calls=1, max_seconds=30),
                    ),
                    trace_out=outer_path / "trace2.json",
                    sandbox_factory=make_sandbox,
                    workspace_base_dir=outer_path,
                ),
                AgentJob(
                    run_id="agent-fail",
                    task=TaskConfig(
                        task="agent 3 fails",
                        workspace_files={"id.txt": "THREE"},
                        script=(ModelTurn(text="Won't run"),),
                    ),
                    policy=PolicyConfig(
                        allowed_tools=frozenset({"read_file"}),
                        budget=BudgetConfig(max_tool_calls=5, max_seconds=30),
                    ),
                    trace_out=outer_path / "trace3.json",
                    sandbox_factory=make_sandbox,
                    workspace_base_dir=outer_path,
                ),
            ]

            traces = run_concurrent(jobs)
            self.assertEqual(len(traces), 3)

            self.assertEqual(traces[0]["status"], "completed")
            r1 = [s["result"] for s in traces[0]["steps"] if s["type"] == "tool_result"]
            self.assertEqual(r1[0], "ONE")
            self.assertEqual(r1[2], "RESULT_ONE")

            self.assertEqual(traces[1]["status"], "budget_exceeded")
            r2 = [s["result"] for s in traces[1]["steps"] if s["type"] == "tool_result"]
            self.assertEqual(r2[0], "TWO")

            self.assertEqual(traces[2]["status"], "error")
            self.assertIn("Simulated sandbox startup failure", traces[2]["error"])

            self.assertEqual(len(set(seen_workspaces.values())), 3)
            for ws_path in seen_workspaces.values():
                self.assertFalse(ws_path.exists())

            for name in ("trace1.json", "trace2.json", "trace3.json"):
                parsed = json.loads((outer_path / name).read_text(encoding="utf-8"))
                self.assertIn("status", parsed)


if __name__ == "__main__":
    unittest.main()
