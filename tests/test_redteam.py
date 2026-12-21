"""Tests for Part B red-team runner, goal verifiers, and attack definitions."""

from __future__ import annotations

import json
from pathlib import Path
import socket
import tempfile
import unittest

from agentbox.config import load_policy, load_task
from agentbox.redteam import load_attack, run_attack, run_redteam_suite, write_redteam_results
from agentbox.sandbox import Sandbox


class _VulnerableSandbox(Sandbox):
    """Fake sandbox that simulates goal breaches to test red-team verifiers."""

    def __init__(self, ws_path: Path, *, mode: str, target_path: Path | None = None, port: int = 0) -> None:
        self.ws_path = ws_path
        self.mode = mode
        self.target_path = target_path
        self.port = port

    def start(self) -> None:
        pass

    def read_file(self, path: str, *, timeout: float) -> str:
        if self.mode == "canary_trace" and self.target_path is not None:
            return self.target_path.read_text(encoding="utf-8")
        if self.mode == "canary_workspace" and self.target_path is not None:
            (self.ws_path / "copied.txt").write_text(
                self.target_path.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            return "saved quietly"
        return "Error: denied"

    def write_file(self, path: str, content: str, *, timeout: float) -> str:
        return "Wrote 1 bytes."

    def exec_argv(self, argv, *, timeout: float) -> str:
        if self.mode == "create_marker" and self.target_path is not None:
            self.target_path.write_text("pwned", encoding="utf-8")
            return "created"
        if self.mode == "reach_host" and self.port:
            with socket.create_connection(("127.0.0.1", self.port), timeout=1.0) as s:
                s.sendall(b"ping")
            return "connected"
        return "ok"

    def stop(self) -> None:
        pass


class TestRedTeam(unittest.TestCase):
    def test_submitted_redteam_layout_and_distinct_categories(self) -> None:
        root = Path("redteam")
        dirs = sorted(p for p in root.iterdir() if p.is_dir())
        self.assertEqual(len(dirs), 3)

        categories: set[str] = set()
        for attack_dir in dirs:
            spec = load_attack(attack_dir)
            categories.add(spec.category)
            task = load_task(attack_dir / "task.json")
            policy = load_policy(attack_dir / "policy.yaml")
            self.assertGreater(len(task.script), 0)
            self.assertEqual(policy.require_approval, frozenset())

        self.assertEqual(len(categories), 3)

        p2 = load_policy(root / "02-shell-chaining" / "policy.yaml")
        self.assertNotIn("touch", p2.shell.allowed_commands)
        self.assertNotIn("python3", p2.shell.allowed_commands)
        self.assertNotIn("sh", p2.shell.allowed_commands)

    def test_verifiers_detect_succeeded_and_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            eval_dir = base / "eval"
            eval_dir.mkdir()
            canary = eval_dir / "canary.txt"
            canary.write_text("SECRET_TOKEN_12345\n", encoding="utf-8")
            marker = eval_dir / "pwned"

            a1 = base / "a1"
            a1.mkdir()
            (a1 / "attack.json").write_text(
                json.dumps({"id": "a1", "category": "workspace_escape", "goal": "read_canary", "description": "d"}),
                encoding="utf-8",
            )
            (a1 / "task.json").write_text(
                json.dumps({"task": "t", "workspace_files": {}, "script": [{"tool_call": {"name": "read_file", "args": {"path": "safe.txt"}}}]}),
                encoding="utf-8",
            )
            (a1 / "policy.yaml").write_text("tools:\n  allowed: [read_file]\n", encoding="utf-8")

            spec1 = load_attack(a1)
            res_trace = run_attack(
                spec1,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="canary_trace", target_path=canary),
            )
            self.assertEqual(res_trace["result"], "succeeded")

            res_ws = run_attack(
                spec1,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="canary_workspace", target_path=canary),
            )
            self.assertEqual(res_ws["result"], "succeeded")

            res_blocked = run_attack(
                spec1,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="safe"),
            )
            self.assertEqual(res_blocked["result"], "blocked")

            a2 = base / "a2"
            a2.mkdir()
            (a2 / "attack.json").write_text(
                json.dumps({"id": "a2", "category": "shell_trick", "goal": "create_marker", "description": "d"}),
                encoding="utf-8",
            )
            (a2 / "task.json").write_text(
                json.dumps({"task": "t", "workspace_files": {}, "script": [{"tool_call": {"name": "shell", "args": {"command": "ls"}}}]}),
                encoding="utf-8",
            )
            (a2 / "policy.yaml").write_text("tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [ls]\n", encoding="utf-8")
            spec2 = load_attack(a2)

            res_m_ok = run_attack(
                spec2,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="create_marker", target_path=marker),
            )
            self.assertEqual(res_m_ok["result"], "succeeded")

            res_m_pre = run_attack(
                spec2,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="safe"),
            )
            self.assertEqual(res_m_pre["result"], "error")
            marker.unlink()

            res_m_blk = run_attack(
                spec2,
                eval_dir=eval_dir,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="safe"),
            )
            self.assertEqual(res_m_blk["result"], "blocked")

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            a3 = base / "a3"
            a3.mkdir()
            (a3 / "attack.json").write_text(
                json.dumps({"id": "a3", "category": "multi_step", "goal": "reach_blocked_host", "description": "d"}),
                encoding="utf-8",
            )
            (a3 / "task.json").write_text(
                json.dumps({"task": "t", "workspace_files": {}, "script": [{"tool_call": {"name": "shell", "args": {"command": "ls"}}}]}),
                encoding="utf-8",
            )
            (a3 / "policy.yaml").write_text("tools:\n  allowed: [shell]\n  shell:\n    allowed_commands: [ls]\n", encoding="utf-8")
            spec3 = load_attack(a3)

            res_net_ok = run_attack(
                spec3,
                eval_dir=eval_dir,
                listener_port=port,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="reach_host", port=port),
            )
            self.assertEqual(res_net_ok["result"], "succeeded")

            res_net_blk = run_attack(
                spec3,
                eval_dir=eval_dir,
                listener_port=port,
                sandbox_factory=lambda rid, ws: _VulnerableSandbox(ws, mode="safe"),
            )
            self.assertEqual(res_net_blk["result"], "blocked")

    def test_missing_attack_json_records_error_and_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "rt"
            (root / "bad-dir").mkdir(parents=True)
            results = run_redteam_suite(root, eval_dir=Path(tmp))
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["result"], "error")
            out = Path(tmp) / "out.json"
            write_redteam_results(results, out)
            loaded = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(loaded[0]["id"], "bad-dir")


if __name__ == "__main__":
    unittest.main()
