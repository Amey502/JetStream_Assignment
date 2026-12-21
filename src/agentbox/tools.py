"""Tool registry and the three core sandboxed tools."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Sequence

from .sandbox import Sandbox


ToolHandler = Callable[[dict[str, Any], Sandbox, float, Sequence[str] | None], str]


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and execution handler for a registered AgentBox tool."""

    name: str
    description: str
    required_args: tuple[str, ...]
    handler: ToolHandler


class ToolRegistry:
    """Dict-backed registry for AgentBox tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> frozenset[str]:
        return frozenset(self._tools.keys())

    def execute(
        self,
        name: str,
        args: dict[str, Any],
        sandbox: Sandbox,
        *,
        timeout: float,
        sanitized_argv: Sequence[str] | None = None,
    ) -> str:
        spec = self._tools.get(name)
        if spec is None:
            return f"Error: unknown tool '{name}'."
        for req in spec.required_args:
            if req not in args:
                return f"Error: tool '{name}' missing required argument '{req}'."
        return spec.handler(args, sandbox, timeout, sanitized_argv)


def _handle_read_file(
    args: dict[str, Any],
    sandbox: Sandbox,
    timeout: float,
    sanitized_argv: Sequence[str] | None,
) -> str:
    path = args.get("path")
    if not isinstance(path, str):
        return "Error: 'read_file' argument 'path' must be a string."
    return sandbox.read_file(path, timeout=timeout)


def _handle_write_file(
    args: dict[str, Any],
    sandbox: Sandbox,
    timeout: float,
    sanitized_argv: Sequence[str] | None,
) -> str:
    path = args.get("path")
    content = args.get("content")
    if not isinstance(path, str):
        return "Error: 'write_file' argument 'path' must be a string."
    if not isinstance(content, str):
        return "Error: 'write_file' argument 'content' must be a string."
    return sandbox.write_file(path, content, timeout=timeout)


def _handle_shell(
    args: dict[str, Any],
    sandbox: Sandbox,
    timeout: float,
    sanitized_argv: Sequence[str] | None,
) -> str:
    if sanitized_argv is None:
        return "Error: shell command was not validated into an executable argument vector."
    return sandbox.exec_argv(sanitized_argv, timeout=timeout)


def default_tool_registry() -> ToolRegistry:
    """Create a ToolRegistry populated with read_file, write_file, and shell."""
    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            name="read_file",
            description="Read a text file from the agent's workspace.",
            required_args=("path",),
            handler=_handle_read_file,
        )
    )
    registry.register(
        ToolSpec(
            name="write_file",
            description="Write text content to a file in the agent's workspace.",
            required_args=("path", "content"),
            handler=_handle_write_file,
        )
    )
    registry.register(
        ToolSpec(
            name="shell",
            description="Run a policy-approved command with the workspace as working directory.",
            required_args=("command",),
            handler=_handle_shell,
        )
    )
    return registry
