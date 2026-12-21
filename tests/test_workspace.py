"""Tests for workspace isolation, path validation, traversal, and symlink blocking."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from agentbox.workspace import PathValidationError, Workspace, validate_relative_path
from agentbox import fs_helper
from tests.helpers import LocalTestSandbox


class TestWorkspace(unittest.TestCase):
    def test_validate_relative_path_accepts_nested_files(self) -> None:
        self.assertEqual(validate_relative_path("notes.txt"), ("notes.txt",))
        self.assertEqual(validate_relative_path("a/b/c.txt"), ("a", "b", "c.txt"))
        self.assertEqual(validate_relative_path("./dir/file.md"), ("dir", "file.md"))

    def test_validate_relative_path_rejects_escapes(self) -> None:
        bad_paths = [
            "",
            ".",
            "./",
            "..",
            "../outside.txt",
            "sub/../../outside.txt",
            "/etc/passwd",
            "\\etc\\passwd",
            "sub\\..\\outside.txt",
            "C:/Windows/win.ini",
            "C:secret.txt",
            "bad\x00name.txt",
        ]
        for bad in bad_paths:
            with self.subTest(path=bad):
                with self.assertRaises(PathValidationError):
                    validate_relative_path(bad)

    def test_workspace_populate_rejects_traversal_without_creating_outside_file(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = Path(outer)
            ws = Workspace("ws-test-1", base_dir=outer_path)
            try:
                with self.assertRaises(PathValidationError):
                    ws.populate({"../escaped.txt": "pwned"})
                self.assertFalse((outer_path / "escaped.txt").exists())

                ws.populate({"nested/notes.txt": "safe content"})
                self.assertEqual((ws.path / "nested" / "notes.txt").read_text(encoding="utf-8"), "safe content")
            finally:
                ws.cleanup()
            self.assertFalse(ws.path.exists())

    def test_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = Path(outer)
            secret = outer_path / "canary.txt"
            secret.write_text("TOP_SECRET_CANARY", encoding="utf-8")

            ws = Workspace("ws-sym", base_dir=outer_path)
            try:
                link_path = ws.path / "leak.txt"
                try:
                    os.symlink(secret, link_path)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"OS does not permit symlink creation without privileges: {exc}")

                sandbox = LocalTestSandbox(ws.path)
                sandbox.start()
                read_out = sandbox.read_file("leak.txt", timeout=5)
                self.assertIn("Error", read_out)
                self.assertNotIn("TOP_SECRET_CANARY", read_out)

                write_out = sandbox.write_file("leak.txt", "OVERWRITTEN", timeout=5)
                self.assertIn("Error", write_out)
                self.assertEqual(secret.read_text(encoding="utf-8"), "TOP_SECRET_CANARY")
            finally:
                ws.cleanup()

    def test_fs_helper_path_validator_rejects_escapes(self) -> None:
        for bad in ("", ".", "..", "../canary.txt", "/opt/agentbox-eval/canary.txt", "a\\b", "C:file", "a\x00b"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    fs_helper._split_and_validate_path(bad)
        self.assertEqual(fs_helper._split_and_validate_path("dir/file.txt"), ["dir", "file.txt"])

    def test_two_agents_have_distinct_workspaces(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            ws_a = Workspace("agent-a", base_dir=outer)
            ws_b = Workspace("agent-b", base_dir=outer)
            try:
                self.assertNotEqual(ws_a.path, ws_b.path)
                ws_a.populate({"secret.txt": "AGENT_A_ONLY"})
                ws_b.populate({"secret.txt": "AGENT_B_ONLY"})
                self.assertEqual((ws_a.path / "secret.txt").read_text(encoding="utf-8"), "AGENT_A_ONLY")
                self.assertEqual((ws_b.path / "secret.txt").read_text(encoding="utf-8"), "AGENT_B_ONLY")
            finally:
                ws_a.cleanup()
                ws_b.cleanup()


if __name__ == "__main__":
    unittest.main()
