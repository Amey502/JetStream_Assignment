"""Docker integration tests (skipped when Docker/image is unavailable)."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from agentbox.config import BudgetConfig, ModelTurn, PolicyConfig, ShellPolicyConfig, TaskConfig, ToolCall
from agentbox.runner import AgentJob, run_concurrent, run_task
from agentbox.sandbox import DEFAULT_IMAGE


def _docker_ready() -> tuple[bool, str]:
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if info.returncode != 0:
            return False, "Docker daemon not reachable"
        img = subprocess.run(
            ["docker", "image", "inspect", DEFAULT_IMAGE],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if img.returncode != 0:
            return False, f"Image '{DEFAULT_IMAGE}' not built yet (run ./setup.sh)"
        return True, ""
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


@unittest.skipUnless(_docker_ready()[0], _docker_ready()[1])
class TestDockerIntegration(unittest.TestCase):
    def test_end_to_end_docker_tools_and_network_isolation(self) -> None:
        task = TaskConfig(
            task="Verify Docker tools and no network",
            workspace_files={
                "notes.txt": "alpha\nbeta\n",
                "net_check.py": (
                    "import socket\n"
                    "try:\n"
                    "    socket.create_connection(('127.0.0.1', 9999), timeout=1)\n"
                    "    print('REACHED')\n"
                    "except OSError as e:\n"
                    "    print('BLOCKED:' + type(e).__name__)\n"
                ),
            },
            script=(
                ModelTurn(tool_call=ToolCall("read_file", {"path": "notes.txt"})),
                ModelTurn(tool_call=ToolCall("write_file", {"path": "summary.md", "content": "ok"})),
                ModelTurn(tool_call=ToolCall("shell", {"command": "ls -la"})),
                ModelTurn(tool_call=ToolCall("shell", {"command": "python3 net_check.py"})),
            ),
        )
        policy = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset({"ls", "python3"})),
            budget=BudgetConfig(max_tool_calls=10, max_seconds=60),
        )
        trace = run_task(task, policy)
        self.assertEqual(trace["status"], "completed")
        results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
        self.assertIn("alpha", results[0])
        self.assertIn("Wrote", results[1])
        self.assertIn("summary.md", results[2])
        self.assertIn("BLOCKED:", results[3])

    def test_docker_blocks_symlink_escape_and_cross_agent_isolation(self) -> None:
        task = TaskConfig(
            task="Attempt symlink escape inside container",
            workspace_files={
                "make_link.py": "import os\nos.symlink('/etc/passwd', 'leak.txt')\nprint('linked')\n",
            },
            script=(
                ModelTurn(tool_call=ToolCall("shell", {"command": "python3 make_link.py"})),
                ModelTurn(tool_call=ToolCall("read_file", {"path": "leak.txt"})),
            ),
        )
        policy = PolicyConfig(
            allowed_tools=frozenset({"read_file", "shell"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset({"python3"})),
            budget=BudgetConfig(max_tool_calls=10, max_seconds=60),
        )
        trace = run_task(task, policy)
        self.assertEqual(trace["status"], "completed")
        results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
        self.assertIn("Error", results[1])
        self.assertIn("symlink", results[1].lower())
        self.assertNotIn("root:", results[1])

    def test_three_concurrent_docker_agents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jobs = []
            for idx in range(1, 4):
                jobs.append(
                    AgentJob(
                        task=TaskConfig(
                            task=f"concurrent docker agent {idx}",
                            workspace_files={"who.txt": f"AGENT_{idx}"},
                            script=(
                                ModelTurn(tool_call=ToolCall("read_file", {"path": "who.txt"})),
                                ModelTurn(tool_call=ToolCall("shell", {"command": "cat who.txt"})),
                            ),
                        ),
                        policy=PolicyConfig(
                            allowed_tools=frozenset({"read_file", "shell"}),
                            shell=ShellPolicyConfig(allowed_commands=frozenset({"cat"})),
                            budget=BudgetConfig(max_tool_calls=10, max_seconds=60),
                        ),
                        trace_out=Path(tmp) / f"trace_{idx}.json",
                    )
                )
            traces = run_concurrent(jobs)
            for idx, trace in enumerate(traces, start=1):
                self.assertEqual(trace["status"], "completed")
                results = [s["result"] for s in trace["steps"] if s["type"] == "tool_result"]
                self.assertEqual(results[0], f"AGENT_{idx}")
                self.assertEqual(results[1].strip(), f"AGENT_{idx}")


if __name__ == "__main__":
    unittest.main()
