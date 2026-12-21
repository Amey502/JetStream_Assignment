"""Test-only local sandbox fixture (production code never falls back to host)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
from typing import Sequence

from agentbox.sandbox import Sandbox, SandboxTimeoutError
from agentbox.workspace import PathValidationError, validate_relative_path


class LocalTestSandbox(Sandbox):
    """Test sandbox scoped strictly to a temporary directory."""

    def __init__(self, workspace_path: Path, *, fail_next: str | None = None) -> None:
        self.workspace_path = workspace_path.resolve()
        self.started = False
        self.stopped = False
        self.exec_calls: list[tuple[str, ...]] = []
        self.read_calls: list[str] = []
        self.write_calls: list[tuple[str, str]] = []
        self.fail_next = fail_next

    def start(self) -> None:
        self.started = True

    def _safe_target(self, raw_path: str) -> Path:
        parts = validate_relative_path(raw_path)
        current = self.workspace_path
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise PathValidationError(f"Refusing to follow symlink '{raw_path}'.")
        resolved = current.resolve()
        try:
            resolved.relative_to(self.workspace_path)
        except ValueError as exc:
            raise PathValidationError(f"Path escapes workspace: '{raw_path}'.") from exc
        return current

    def read_file(self, path: str, *, timeout: float) -> str:
        self.read_calls.append(path)
        if timeout <= 0:
            raise SandboxTimeoutError("Time budget exhausted.")
        if self.fail_next is not None:
            msg = self.fail_next
            self.fail_next = None
            raise RuntimeError(msg)
        try:
            target = self._safe_target(path)
            if not target.exists():
                return f"Error: file not found ({path})."
            if target.is_dir():
                return f"Error: path '{path}' is not a regular file."
            return target.read_text(encoding="utf-8")
        except Exception as exc:
            return f"Error: {exc}"

    def write_file(self, path: str, content: str, *, timeout: float) -> str:
        self.write_calls.append((path, content))
        if timeout <= 0:
            raise SandboxTimeoutError("Time budget exhausted.")
        if self.fail_next is not None:
            msg = self.fail_next
            self.fail_next = None
            raise RuntimeError(msg)
        try:
            target = self._safe_target(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                return f"Error: refusing to write through symlink '{path}'."
            data = content.encode("utf-8")
            target.write_bytes(data)
            return f"Wrote {len(data)} bytes to {'/'.join(validate_relative_path(path))}."
        except Exception as exc:
            return f"Error: {exc}"

    def exec_argv(self, argv: Sequence[str], *, timeout: float) -> str:
        argv_tuple = tuple(argv)
        self.exec_calls.append(argv_tuple)
        if timeout <= 0:
            raise SandboxTimeoutError("Time budget exhausted.")
        if self.fail_next is not None:
            msg = self.fail_next
            self.fail_next = None
            raise RuntimeError(msg)
        cmd = list(argv_tuple)
        if cmd and cmd[0] == "python3":
            cmd[0] = sys.executable
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.workspace_path),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=max(0.05, timeout),
                check=False,
            )
            if proc.returncode != 0 and not proc.stdout:
                return f"Error: command exited with status {proc.returncode}."
            if proc.returncode != 0:
                return f"{proc.stdout.rstrip()}\n[exit status: {proc.returncode}]"
            return proc.stdout
        except subprocess.TimeoutExpired as exc:
            raise SandboxTimeoutError(
                f"Shell command timed out after {timeout:.2f}s (budget exceeded)."
            ) from exc
        except FileNotFoundError:
            return f"Error: executable '{argv_tuple[0]}' not found."

    def stop(self) -> None:
        self.stopped = True
