"""Tests for tools (read_file, write_file, shell) and DockerSandbox hardening."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentbox.sandbox import DockerSandbox, SandboxUnavailableError
from agentbox.tools import ToolRegistry, ToolSpec, default_tool_registry
from tests.helpers import LocalTestSandbox


class TestTools(unittest.TestCase):
    def test_read_write_and_shell_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            sandbox = LocalTestSandbox(ws)
            sandbox.start()
            reg = default_tool_registry()

            write_res = reg.execute(
                "write_file",
                {"path": "sub/hello.txt", "content": "Hello AgentBox!"},
                sandbox,
                timeout=5,
            )
            self.assertIn("Wrote", write_res)
            self.assertEqual((ws / "sub" / "hello.txt").read_text(encoding="utf-8"), "Hello AgentBox!")

            read_res = reg.execute(
                "read_file",
                {"path": "sub/hello.txt"},
                sandbox,
                timeout=5,
            )
            self.assertEqual(read_res, "Hello AgentBox!")

            missing_res = reg.execute("read_file", {"path": "missing.txt"}, sandbox, timeout=5)
            self.assertIn("Error", missing_res)

            shell_res = reg.execute(
                "shell",
                {"command": "python3 --version"},
                sandbox,
                timeout=5,
                sanitized_argv=("python3", "--version"),
            )
            self.assertIn("Python", shell_res)

    def test_custom_tool_registration(self) -> None:
        reg = ToolRegistry()
        reg.register(
            ToolSpec(
                name="ping",
                description="Test extension tool",
                required_args=(),
                handler=lambda args, sb, timeout, argv: "pong",
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            sb = LocalTestSandbox(Path(tmp))
            self.assertEqual(reg.execute("ping", {}, sb, timeout=5), "pong")

    def test_docker_sandbox_command_hardening_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sb = DockerSandbox(run_id="hardening-test", workspace_path=Path(tmp))
            cmd = sb._build_run_command()
            self.assertIn("--network", cmd)
            self.assertEqual(cmd[cmd.index("--network") + 1], "none")
            self.assertIn("--read-only", cmd)
            self.assertIn("--cap-drop", cmd)
            self.assertEqual(cmd[cmd.index("--cap-drop") + 1], "ALL")
            self.assertIn("--security-opt", cmd)
            self.assertIn("no-new-privileges:true", cmd)
            self.assertIn("--pids-limit", cmd)
            self.assertIn("--memory", cmd)
            self.assertIn("--cpus", cmd)
            self.assertIn("--user", cmd)
            self.assertNotEqual(cmd[cmd.index("--user") + 1], "0:0")
            self.assertNotIn("--privileged", cmd)
            self.assertFalse(any("docker.sock" in part for part in cmd))
            self.assertFalse(any("host" == part for part in cmd))

    def test_docker_unavailable_fails_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sb = DockerSandbox(run_id="no-docker", workspace_path=Path(tmp))
            with patch("agentbox.sandbox.shutil.which", return_value=None):
                with self.assertRaises(SandboxUnavailableError):
                    sb.start()


if __name__ == "__main__":
    unittest.main()
