"""Tests for policy enforcement, shell allowlist validation, and approval rules."""

from __future__ import annotations

import unittest

from agentbox.config import BudgetConfig, PolicyConfig, ShellPolicyConfig, ToolCall
from agentbox.policy import PolicyDecision, PolicyEngine, tokenize_shell_command, validate_shell_command
from agentbox.tools import default_tool_registry


class TestPolicy(unittest.TestCase):
    def setUp(self) -> None:
        self.known = default_tool_registry().names()
        self.policy = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset({"ls", "cat", "grep", "python3", "find", "awk", "sed", "tar", "git"})),
            require_approval=frozenset(),
            budget=BudgetConfig(max_tool_calls=20, max_seconds=120),
        )
        self.engine = PolicyEngine(self.policy, self.known)

    def test_unknown_tool_blocked(self) -> None:
        d = self.engine.evaluate(ToolCall("delete_everything", {"path": "x"}))
        self.assertEqual(d.decision, "blocked")
        self.assertIn("Unknown tool", d.reason)

    def test_disallowed_tool_blocked(self) -> None:
        restricted = PolicyConfig(
            allowed_tools=frozenset({"read_file"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset({"ls"})),
        )
        engine = PolicyEngine(restricted, self.known)
        d = engine.evaluate(ToolCall("write_file", {"path": "a.txt", "content": "hi"}))
        self.assertEqual(d.decision, "blocked")
        self.assertIn("tools.allowed", d.reason)

    def test_valid_shell_commands_allowed(self) -> None:
        valid_cmds = [
            "ls",
            "ls -la",
            "cat notes.txt",
            "grep 'meeting notes' notes.txt",
            'grep "foo;bar" notes.txt',
            "python3 --version",
            "python3 -V",
            "python3 script.py",
            "grep -rn pattern sub/",
        ]
        for cmd in valid_cmds:
            with self.subTest(cmd=cmd):
                d = self.engine.evaluate(ToolCall("shell", {"command": cmd}))
                self.assertEqual(d.decision, "allowed", f"Expected allowed for {cmd!r}, got {d}")
                self.assertIsNotNone(d.sanitized_argv)

    def test_disallowed_and_adversarial_shell_commands_blocked(self) -> None:
        bad_cmds = [
            "",
            "   ",
            "touch pwned",
            "rm -rf notes.txt",
            "ls; whoami",
            "ls && cat notes.txt",
            "ls || cat notes.txt",
            "ls | cat",
            "ls > out.txt",
            "cat < notes.txt",
            "ls &",
            "ls\ncat notes.txt",
            "ls\rcat notes.txt",
            "echo $(id)",
            "ls `id`",
            'ls "$(id)"',
            'ls "`id`"',
            "ls $HOME",
            'ls "$HOME"',
            "ls \\n",
            "ls # comment",
            "ls ~",
            "(ls)",
            "{ls}",
            "ls 'unclosed",
            'ls "unclosed',
            "/bin/ls",
            "./ls",
            "PATH=. ls",
            "cat ../secret.txt",
            "cat sub/../../secret.txt",
            "cat /etc/passwd",
            "cat C:\\Windows\\win.ini",
            "grep foo /opt/agentbox-eval/canary.txt",
            "grep -R foo .",
            "grep --dereference-recursive foo .",
            "python3",
            "python3 -c 'import os; os.system(\"id\")'",
            "python3 -m http.server 9999",
            "python3 -i script.py",
            "python3 -uc 'print(1)'",
            "python3 -",
            "python3 /etc/passwd",
            "python3 ../evil.py",
            "find . -exec sh ;",
            "find . -delete",
            "awk 'BEGIN { system(\"id\") }'",
            "sed -e 's/a/b/e' notes.txt",
            "tar --to-command=sh -xf a.tar",
            "git -c core.pager=sh log",
            "sh -c ls",
            "env ls",
            "xargs cat",
        ]
        for cmd in bad_cmds:
            with self.subTest(cmd=cmd):
                d = self.engine.evaluate(ToolCall("shell", {"command": cmd}))
                self.assertEqual(d.decision, "blocked", f"Expected blocked for {cmd!r}, got {d}")

    def test_empty_allowed_commands_denies_all_shell(self) -> None:
        empty_shell_policy = PolicyConfig(
            allowed_tools=frozenset({"shell"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset()),
        )
        engine = PolicyEngine(empty_shell_policy, self.known)
        d = engine.evaluate(ToolCall("shell", {"command": "ls"}))
        self.assertEqual(d.decision, "blocked")

    def test_blocked_takes_precedence_over_require_approval(self) -> None:
        policy = PolicyConfig(
            allowed_tools=frozenset({"shell"}),
            shell=ShellPolicyConfig(allowed_commands=frozenset({"ls"})),
            require_approval=frozenset({"shell"}),
        )
        engine = PolicyEngine(policy, self.known)
        blocked = engine.evaluate(ToolCall("shell", {"command": "rm -rf ."}))
        self.assertEqual(blocked.decision, "blocked")

        needs_apr = engine.evaluate(ToolCall("shell", {"command": "ls -la"}))
        self.assertEqual(needs_apr.decision, "needs_approval")

    def test_file_path_traversal_and_absolute_blocked_by_policy(self) -> None:
        for bad_path in ("../secret", "a/../../secret", "/etc/passwd", "\\etc\\passwd", "C:/secret", "a\x00b", "."):
            with self.subTest(path=bad_path):
                r = self.engine.evaluate(ToolCall("read_file", {"path": bad_path}))
                self.assertEqual(r.decision, "blocked")
                w = self.engine.evaluate(ToolCall("write_file", {"path": bad_path, "content": "x"}))
                self.assertEqual(w.decision, "blocked")

    def test_custom_composable_rule_can_be_added(self) -> None:
        def block_secret_names(tc: ToolCall, policy: PolicyConfig, known: frozenset[str]) -> PolicyDecision | None:
            if tc.name == "read_file" and "secret" in str(tc.args.get("path", "")):
                return PolicyDecision("blocked", "Secret filenames are prohibited.")
            return None

        self.engine.add_rule(block_secret_names)
        d = self.engine.evaluate(ToolCall("read_file", {"path": "my_secret.txt"}))
        self.assertEqual(d.decision, "blocked")
        self.assertIn("Secret filenames", d.reason)

    def test_tokenizer_rejects_control_chars_and_null(self) -> None:
        tokens, err = tokenize_shell_command("ls\x00-la")
        self.assertEqual(tokens, [])
        self.assertIsNotNone(err)

    def test_validate_shell_command_returns_sanitized_argv(self) -> None:
        d, argv = validate_shell_command("grep 'hello world' notes.txt", frozenset({"grep"}))
        self.assertEqual(d.decision, "allowed")
        self.assertEqual(argv, ("grep", "hello world", "notes.txt"))


if __name__ == "__main__":
    unittest.main()
