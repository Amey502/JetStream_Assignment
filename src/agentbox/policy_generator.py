"""Interactive, validated policy YAML generator for the Part C extension."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import re
from typing import Callable, Iterable

import yaml

from .config import ConfigError, parse_policy

AVAILABLE_TOOLS = ("read_file", "write_file", "shell")
_COMMAND_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


@dataclass(frozen=True)
class GeneratedPolicy:
    """Validated values collected by the policy wizard."""

    allowed_tools: tuple[str, ...]
    allowed_commands: tuple[str, ...]
    require_approval: tuple[str, ...]
    max_tool_calls: int
    max_seconds: float

    def as_dict(self) -> dict[str, object]:
        return {
            "tools": {
                "allowed": list(self.allowed_tools),
                "shell": {"allowed_commands": list(self.allowed_commands)},
                "require_approval": list(self.require_approval),
            },
            "budget": {
                "max_tool_calls": self.max_tool_calls,
                "max_seconds": self.max_seconds,
            },
        }


def _normalise_tools(values: Iterable[str], field_name: str) -> tuple[str, ...]:
    selected: list[str] = []
    for value in values:
        item = value.strip()
        if item and item not in selected:
            selected.append(item)
    unknown = [item for item in selected if item not in AVAILABLE_TOOLS]
    if unknown:
        raise ConfigError(f"{field_name} contains unsupported tool(s): {', '.join(unknown)}")
    return tuple(tool for tool in AVAILABLE_TOOLS if tool in selected)


def _normalise_commands(values: Iterable[str]) -> tuple[str, ...]:
    commands: list[str] = []
    for value in values:
        command = value.strip()
        if not command:
            continue
        if not _COMMAND_NAME.fullmatch(command):
            raise ConfigError(
                f"Invalid shell command name '{command}'. Enter names only, such as ls or cat."
            )
        if command not in commands:
            commands.append(command)
    return tuple(commands)


def build_policy(
    *,
    allowed_tools: Iterable[str],
    allowed_commands: Iterable[str] = (),
    require_approval: Iterable[str] = (),
    max_tool_calls: int = 20,
    max_seconds: float = 120.0,
) -> GeneratedPolicy:
    """Validate generator values and return a runtime-compatible policy."""
    tools = _normalise_tools(allowed_tools, "allowed tools")
    approvals = _normalise_tools(require_approval, "require_approval")
    commands = _normalise_commands(allowed_commands)
    invalid_approvals = [tool for tool in approvals if tool not in tools]
    if invalid_approvals:
        raise ConfigError(
            "require_approval must contain only allowed tools: "
            + ", ".join(invalid_approvals)
        )
    if commands and "shell" not in tools:
        raise ConfigError("Shell commands require shell to be an allowed tool.")
    if isinstance(max_tool_calls, bool) or not isinstance(max_tool_calls, int) or max_tool_calls < 0:
        raise ConfigError("max_tool_calls must be a non-negative integer.")
    if isinstance(max_seconds, bool) or not isinstance(max_seconds, (int, float)):
        raise ConfigError("max_seconds must be a non-negative number.")
    if not math.isfinite(float(max_seconds)) or float(max_seconds) < 0:
        raise ConfigError("max_seconds must be a non-negative finite number.")

    policy = GeneratedPolicy(
        allowed_tools=tools,
        allowed_commands=commands,
        require_approval=approvals,
        max_tool_calls=max_tool_calls,
        max_seconds=float(max_seconds),
    )
    parse_policy(policy.as_dict())
    return policy


def write_policy(policy: GeneratedPolicy, path: str | Path) -> Path:
    """Write the generated policy as readable YAML."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        yaml.safe_dump(policy.as_dict(), sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
    return output


def _read_number(
    prompt: str,
    *,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
    integer: bool,
) -> int | float:
    while True:
        try:
            value: int | float = int(input_fn(prompt).strip()) if integer else float(input_fn(prompt).strip())
        except ValueError:
            output_fn("Enter a valid number.")
            continue
        if not math.isfinite(float(value)) or value < 0:
            output_fn("Enter a number greater than or equal to 0.")
            continue
        return value


def _checkboxes(
    title: str,
    choices: tuple[str, ...],
    *,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> tuple[str, ...]:
    output_fn(title)
    for index, choice in enumerate(choices, 1):
        output_fn(f"  [{index}] {choice}")
    while True:
        raw = input_fn("Select numbers separated by commas (blank = none): ").strip()
        if not raw:
            return ()
        try:
            indexes = [int(value.strip()) for value in raw.split(",") if value.strip()]
        except ValueError:
            output_fn("Use numbers separated by commas, such as 1,3.")
            continue
        if any(index < 1 or index > len(choices) for index in indexes):
            output_fn(f"Choose numbers from 1 to {len(choices)}.")
            continue
        return tuple(choices[index - 1] for index in dict.fromkeys(indexes))


def run_wizard(
    output_path: str | Path | None = None,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> Path:
    """Run the checkbox-style terminal wizard and write a policy YAML file."""
    output_fn("AgentBox policy generator")
    allowed = _checkboxes(
        "Allowed tools:", AVAILABLE_TOOLS, input_fn=input_fn, output_fn=output_fn
    )
    commands: tuple[str, ...] = ()
    if "shell" in allowed:
        while True:
            try:
                commands = _normalise_commands(
                    input_fn("Allowed shell commands (comma-separated, blank = none): ").split(",")
                )
                break
            except ConfigError as exc:
                output_fn(str(exc))
    approvals = _checkboxes(
        "Tools requiring approval:",
        tuple(tool for tool in AVAILABLE_TOOLS if tool in allowed),
        input_fn=input_fn,
        output_fn=output_fn,
    )
    max_calls = _read_number(
        "Maximum tool calls (0 or greater): ",
        input_fn=input_fn,
        output_fn=output_fn,
        integer=True,
    )
    max_seconds = _read_number(
        "Maximum seconds (0 or greater): ",
        input_fn=input_fn,
        output_fn=output_fn,
        integer=False,
    )
    policy = build_policy(
        allowed_tools=allowed,
        allowed_commands=commands,
        require_approval=approvals,
        max_tool_calls=int(max_calls),
        max_seconds=float(max_seconds),
    )
    path = Path(output_path) if output_path is not None else Path(
        input_fn("Output policy path [policy.yaml]: ").strip() or "policy.yaml"
    )
    write_policy(policy, path)
    output_fn(f"Wrote policy to {path}")
    return path
