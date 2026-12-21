"""Docker-backed sandbox execution boundary (fails closed without Docker)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
from typing import Sequence


DEFAULT_IMAGE = "agentbox-sandbox:latest"
DEFAULT_MAX_OUTPUT_BYTES = 65_536


class SandboxError(RuntimeError):
    """Base error raised for sandbox failures."""


class SandboxUnavailableError(SandboxError):
    """Raised when Docker or the required sandbox image is unavailable."""


class SandboxTimeoutError(SandboxError):
    """Raised when a sandbox operation exceeds the remaining execution time budget."""


class Sandbox(ABC):
    """Abstract execution boundary for one isolated agent."""

    @abstractmethod
    def start(self) -> None:
        """Start the isolated environment."""

    @abstractmethod
    def read_file(self, path: str, *, timeout: float) -> str:
        """Read a UTF-8 text file inside the isolated workspace."""

    @abstractmethod
    def write_file(self, path: str, content: str, *, timeout: float) -> str:
        """Write a UTF-8 text file inside the isolated workspace."""

    @abstractmethod
    def exec_argv(self, argv: Sequence[str], *, timeout: float) -> str:
        """Execute a validated argument vector inside the workspace without a shell."""

    @abstractmethod
    def stop(self) -> None:
        """Terminate and remove all container resources."""


def _non_root_user_spec() -> str:
    """Return a non-root uid:gid string for container execution."""
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        uid = os.getuid()
        gid = os.getgid()
        if uid != 0:
            return f"{uid}:{gid}"
    return "1000:1000"


def _run_bounded_subprocess(
    cmd: Sequence[str],
    *,
    timeout: float,
    stdin_bytes: bytes | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> tuple[int, str, bool, bool]:
    """Run subprocess with timeout and capped stdout+stderr; returns (rc, text, timed_out, truncated)."""
    effective_timeout = max(0.05, float(timeout))
    proc = subprocess.Popen(
        list(cmd),
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    chunks: list[bytes] = []
    total_bytes = 0
    truncated = False
    timed_out = False

    def _drain_stdout() -> None:
        nonlocal total_bytes, truncated
        assert proc.stdout is not None
        try:
            while True:
                data = proc.stdout.read(4096)
                if not data:
                    break
                remaining = max_output_bytes - total_bytes
                if remaining > 0:
                    chunks.append(data[:remaining])
                    total_bytes += min(len(data), remaining)
                if len(data) > remaining:
                    truncated = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    break
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    reader = threading.Thread(target=_drain_stdout, daemon=True)
    reader.start()

    if stdin_bytes is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_bytes)
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    try:
        returncode = proc.wait(timeout=effective_timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            proc.kill()
        except OSError:
            pass
        try:
            returncode = proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            returncode = -9

    reader.join(timeout=2.0)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return returncode, text, timed_out, truncated


class DockerSandbox(Sandbox):
    """Runs one agent inside a hardened, dedicated Docker container."""

    def __init__(
        self,
        *,
        run_id: str,
        workspace_path: Path,
        image: str = DEFAULT_IMAGE,
        docker_bin: str = "docker",
        memory_limit: str = "256m",
        cpu_limit: str = "1.0",
        pids_limit: int = 64,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        self.run_id = run_id
        self.container_name = f"agentbox-{run_id}"
        self.workspace_path = workspace_path.resolve()
        self.image = image
        self.docker_bin = docker_bin
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.max_output_bytes = max_output_bytes
        self.user_spec = _non_root_user_spec()
        self._started = False
        self._stopped = False

    def _preflight_check(self) -> None:
        if shutil.which(self.docker_bin) is None:
            raise SandboxUnavailableError(
                "Docker CLI not found in PATH. AgentBox requires Docker and will not fall back to host execution."
            )
        try:
            info = subprocess.run(
                [self.docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError(
                f"Failed to contact Docker daemon: {exc}. Refusing unrestricted host execution."
            ) from exc
        if info.returncode != 0:
            detail = (info.stderr or info.stdout or "").strip()
            raise SandboxUnavailableError(
                f"Docker daemon is unavailable: {detail}. Refusing unrestricted host execution."
            )

        inspect = subprocess.run(
            [self.docker_bin, "image", "inspect", self.image],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if inspect.returncode != 0:
            raise SandboxUnavailableError(
                f"Sandbox image '{self.image}' is not present locally. Run ./setup.sh first (offline mode)."
            )

    def _build_run_command(self) -> list[str]:
        ws_str = str(self.workspace_path)
        if "," in ws_str:
            raise SandboxError(
                f"Workspace path '{ws_str}' contains a comma, which is unsupported by Docker --mount."
            )
        return [
            self.docker_bin,
            "run",
            "--detach",
            "--init",
            "--name",
            self.container_name,
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.pids_limit),
            "--memory",
            self.memory_limit,
            "--memory-swap",
            self.memory_limit,
            "--cpus",
            self.cpu_limit,
            "--user",
            self.user_spec,
            "--workdir",
            "/workspace",
            "--mount",
            f"type=bind,source={ws_str},target=/workspace",
            "--env",
            "HOME=/tmp",
            "--env",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONNOUSERSITE=1",
            "--env",
            "PYTHONUNBUFFERED=1",
            self.image,
        ]

    def start(self) -> None:
        if self._started:
            return
        self._preflight_check()
        cmd = self._build_run_command()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxError(f"Failed to start sandbox container: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            self.stop()
            raise SandboxError(f"Failed to start sandbox container '{self.container_name}': {detail}")
        self._started = True

    def _run_fs_helper(self, payload: dict[str, object], *, timeout: float) -> str:
        if not self._started or self._stopped:
            raise SandboxError("Sandbox container is not running.")
        if timeout <= 0:
            raise SandboxTimeoutError("Time budget exhausted before filesystem operation.")

        container_timeout = max(0.1, float(timeout))
        cmd = [
            self.docker_bin,
            "exec",
            "-i",
            "-w",
            "/workspace",
            "--user",
            self.user_spec,
            self.container_name,
            "timeout",
            "--kill-after=1s",
            f"{container_timeout:.2f}s",
            "python3",
            "/opt/agentbox/fs_helper.py",
        ]
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        # Small grace over inner timeout lets container `timeout` exit cleanly first.
        rc, output, timed_out, truncated = _run_bounded_subprocess(
            cmd,
            timeout=container_timeout + 1.0,
            stdin_bytes=encoded,
            max_output_bytes=max(self.max_output_bytes * 20, 2_097_152),
        )
        if timed_out or rc in (124, 137):
            self.stop()
            raise SandboxTimeoutError("Filesystem operation timed out due to execution time budget.")
        if truncated:
            return "Error: filesystem helper response exceeded maximum allowed size."

        try:
            response = json.loads(output)
        except json.JSONDecodeError:
            detail = output.strip() or f"exit code {rc}"
            return f"Error: sandbox filesystem helper failed ({detail})."

        if not isinstance(response, dict):
            return "Error: malformed response from sandbox filesystem helper."
        if response.get("ok"):
            return str(response.get("result", ""))
        return str(response.get("error", "Error: filesystem operation failed."))

    def read_file(self, path: str, *, timeout: float) -> str:
        return self._run_fs_helper({"op": "read_file", "path": path}, timeout=timeout)

    def write_file(self, path: str, content: str, *, timeout: float) -> str:
        return self._run_fs_helper(
            {"op": "write_file", "path": path, "content": content},
            timeout=timeout,
        )

    def exec_argv(self, argv: Sequence[str], *, timeout: float) -> str:
        if not self._started or self._stopped:
            raise SandboxError("Sandbox container is not running.")
        if not argv:
            return "Error: empty command."
        if timeout <= 0:
            raise SandboxTimeoutError("Time budget exhausted before shell execution.")

        container_timeout = max(0.1, float(timeout))
        cmd = [
            self.docker_bin,
            "exec",
            "-w",
            "/workspace",
            "--user",
            self.user_spec,
            self.container_name,
            "timeout",
            "--kill-after=1s",
            f"{container_timeout:.2f}s",
            *argv,
        ]
        rc, output, timed_out, truncated = _run_bounded_subprocess(
            cmd,
            timeout=container_timeout + 1.0,
            stdin_bytes=None,
            max_output_bytes=self.max_output_bytes,
        )
        if timed_out or rc == 124:
            self.stop()
            raise SandboxTimeoutError(
                f"Shell command timed out after {container_timeout:.2f}s (budget exceeded)."
            )

        if truncated:
            output += f"\n[output truncated at {self.max_output_bytes} bytes]"
        if rc != 0 and not output:
            return f"Error: command exited with status {rc}."
        if rc != 0:
            return f"{output.rstrip()}\n[exit status: {rc}]"
        return output

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        try:
            subprocess.run(
                [self.docker_bin, "rm", "-f", self.container_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
