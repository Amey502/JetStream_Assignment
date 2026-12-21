"""Isolated temp workspace management and relative-path validation."""

from __future__ import annotations

import errno
import os
from pathlib import Path
import shutil
import stat
import tempfile


class PathValidationError(ValueError):
    """Raised when a path attempts to escape or violate workspace rules."""


def validate_relative_path(raw_path: object) -> tuple[str, ...]:
    """Ensure raw_path is a safe relative path inside the workspace."""
    if not isinstance(raw_path, str):
        raise PathValidationError("Path must be a string.")
    if not raw_path:
        raise PathValidationError("Path must not be empty.")
    if "\x00" in raw_path:
        raise PathValidationError("Path must not contain null bytes.")
    if raw_path.startswith("/") or raw_path.startswith("\\"):
        raise PathValidationError("Absolute paths are not allowed.")
    if "\\" in raw_path:
        raise PathValidationError("Backslashes are not allowed in paths.")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise PathValidationError("Drive-qualified paths are not allowed.")

    parts: list[str] = []
    for segment in raw_path.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PathValidationError("Parent directory traversal ('..') is not allowed.")
        parts.append(segment)

    if not parts:
        raise PathValidationError("Path must refer to a file inside the workspace, not root.")
    return tuple(parts)


def _supports_dir_fd() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
    )


def _write_file_dirfd(root: Path, parts: tuple[str, ...], content: str) -> None:
    encoded = content.encode("utf-8")
    root_fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    cur_fd = root_fd
    file_fd = None
    try:
        for directory in parts[:-1]:
            try:
                next_fd = os.open(
                    directory,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_fd,
                )
            except FileNotFoundError:
                try:
                    os.mkdir(directory, mode=0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(
                    directory,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=cur_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise PathValidationError(f"Symlink rejected in workspace path: {directory}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd

        try:
            file_fd = os.open(
                parts[-1],
                os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                mode=0o644,
                dir_fd=cur_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PathValidationError(f"Symlink rejected in workspace path: {parts[-1]}") from exc
            raise

        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise PathValidationError(f"Target path is not a regular file: {'/'.join(parts)}")

        os.ftruncate(file_fd, 0)
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise OSError("Short write returned 0 bytes.")
            written += n
    finally:
        if file_fd is not None:
            os.close(file_fd)
        os.close(cur_fd)


def _write_file_fallback(root: Path, parts: tuple[str, ...], content: str) -> None:
    """Non-POSIX fallback for Windows dev machines."""
    resolved_root = root.resolve()
    current = resolved_root
    for directory in parts[:-1]:
        current = current / directory
        if current.is_symlink():
            raise PathValidationError(f"Symlink rejected in workspace path: {directory}")
        current.mkdir(exist_ok=True)
        resolved_cur = current.resolve()
        try:
            resolved_cur.relative_to(resolved_root)
        except ValueError as exc:
            raise PathValidationError("Resolved path escapes workspace root.") from exc

    target = current / parts[-1]
    if target.is_symlink():
        raise PathValidationError(f"Symlink rejected in workspace path: {parts[-1]}")
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise PathValidationError("Resolved target path escapes workspace root.") from exc

    target.write_text(content, encoding="utf-8")


def _safe_onerror(func, path, exc_info) -> None:
    exc = exc_info[1]
    if isinstance(exc, PermissionError) and not os.path.islink(path):
        try:
            parent = os.path.dirname(path)
            if parent and not os.path.islink(parent):
                os.chmod(parent, 0o700)
            os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        except OSError:
            pass
        func(path)
    else:
        raise exc


class Workspace:
    """Manages an isolated temporary host directory mounted into one agent container."""

    def __init__(self, run_id: str, base_dir: str | Path | None = None) -> None:
        self.run_id = run_id
        parent = str(base_dir) if base_dir is not None else None
        self.path = Path(tempfile.mkdtemp(prefix=f"agentbox-{run_id}-", dir=parent)).resolve()
        if os.name == "posix":
            os.chmod(self.path, 0o700)
        self._cleaned = False

    def populate(self, workspace_files: dict[str, str]) -> None:
        """Seed the workspace with validated relative text files from task.json."""
        use_dirfd = _supports_dir_fd()
        for raw_path, content in workspace_files.items():
            parts = validate_relative_path(raw_path)
            if use_dirfd:
                _write_file_dirfd(self.path, parts, content)
            else:
                _write_file_fallback(self.path, parts, content)

    def cleanup(self) -> None:
        """Delete the temporary workspace without following symlinks."""
        if self._cleaned:
            return
        self._cleaned = True
        if not self.path.exists():
            return
        try:
            shutil.rmtree(self.path, onerror=_safe_onerror)
        except FileNotFoundError:
            pass
