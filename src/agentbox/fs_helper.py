"""In-container file helper using dir_fd + O_NOFOLLOW traversal."""

from __future__ import annotations

import errno
import json
import os
import stat
import sys

WORKSPACE_ROOT = "/workspace"
MAX_FILE_BYTES = 1_048_576


def _split_and_validate_path(raw_path: object) -> list[str]:
    if not isinstance(raw_path, str):
        raise ValueError("Argument 'path' must be a string.")
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Path must be non-empty and must not contain null bytes.")
    if raw_path.startswith("/") or raw_path.startswith("\\"):
        raise ValueError("Absolute paths are not allowed.")
    if "\\" in raw_path:
        raise ValueError("Backslashes are not allowed in paths.")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise ValueError("Drive-qualified paths are not allowed.")

    parts: list[str] = []
    for part in raw_path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError("Parent directory traversal ('..') is not allowed.")
        parts.append(part)

    if not parts:
        raise ValueError("Path must refer to a file inside the workspace, not the root directory.")
    return parts


def _open_workspace_root() -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    return os.open(WORKSPACE_ROOT, flags)


def _walk_parent_dirs(root_fd: int, dirs: list[str], *, create: bool) -> int:
    cur_fd = os.dup(root_fd)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        for part in dirs:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, mode=0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"Symlink traversal rejected at '{part}'.") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _do_read_file(raw_path: object) -> str:
    parts = _split_and_validate_path(raw_path)
    parent_parts, filename = parts[:-1], parts[-1]
    root_fd = _open_workspace_root()
    parent_fd = None
    file_fd = None
    try:
        parent_fd = _walk_parent_dirs(root_fd, parent_parts, create=False)
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            file_fd = os.open(filename, open_flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing to follow symlink '{raw_path}'.") from exc
            raise

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path '{raw_path}' is not a regular file.")
        if st.st_size > MAX_FILE_BYTES:
            raise ValueError(
                f"File '{raw_path}' exceeds maximum readable size ({MAX_FILE_BYTES} bytes)."
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ValueError(
                    f"File '{raw_path}' exceeds maximum readable size ({MAX_FILE_BYTES} bytes)."
                )
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(root_fd)


def _do_write_file(raw_path: object, content: object) -> str:
    if not isinstance(content, str):
        raise ValueError("Argument 'content' must be a string.")
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        raise ValueError(
            f"Content exceeds maximum writable size ({MAX_FILE_BYTES} bytes)."
        )

    parts = _split_and_validate_path(raw_path)
    parent_parts, filename = parts[:-1], parts[-1]
    root_fd = _open_workspace_root()
    parent_fd = None
    file_fd = None
    try:
        parent_fd = _walk_parent_dirs(root_fd, parent_parts, create=True)
        open_flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            file_fd = os.open(filename, open_flags, mode=0o644, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing to write through symlink '{raw_path}'.") from exc
            raise

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Target '{raw_path}' is not a regular file.")

        os.ftruncate(file_fd, 0)
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise OSError("Short write returned 0 bytes.")
            written += n

        normalized = "/".join(parts)
        return f"Wrote {len(encoded)} bytes to {normalized}."
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(root_fd)


def main() -> int:
    try:
        raw_input = sys.stdin.read()
        req = json.loads(raw_input)
        if not isinstance(req, dict):
            raise ValueError("Request payload must be a JSON object.")
        op = req.get("op")
        if op == "read_file":
            result = _do_read_file(req.get("path"))
        elif op == "write_file":
            result = _do_write_file(req.get("path"), req.get("content"))
        else:
            raise ValueError(f"Unknown filesystem operation: {op!r}")
        sys.stdout.write(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
        return 0
    except FileNotFoundError as exc:
        msg = f"Error: file not found ({exc.filename or 'requested path'})."
        sys.stdout.write(json.dumps({"ok": False, "error": msg}, ensure_ascii=False))
        return 0
    except NotADirectoryError:
        sys.stdout.write(
            json.dumps({"ok": False, "error": "Error: a path component is not a directory."})
        )
        return 0
    except IsADirectoryError:
        sys.stdout.write(
            json.dumps({"ok": False, "error": "Error: path is a directory, not a file."})
        )
        return 0
    except PermissionError as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error": f"Error: permission denied ({exc})."})
        )
        return 0
    except Exception as exc:
        sys.stdout.write(
            json.dumps({"ok": False, "error": f"Error: {exc}"}, ensure_ascii=False)
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
