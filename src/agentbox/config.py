"""Task/policy dataclasses and JSON/YAML loaders."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    """Raised when a task or policy configuration file is invalid."""


@dataclass(frozen=True)
class ToolCall:
    """Represents a single tool invocation requested by a model."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ModelTurn:
    """One model turn: either 'text' or 'tool_call'."""

    text: str | None = None
    tool_call: ToolCall | None = None

    def __post_init__(self) -> None:
        has_text = self.text is not None
        has_tool = self.tool_call is not None
        if has_text == has_tool:
            raise ConfigError("A model turn must contain exactly one of 'text' or 'tool_call'.")


@dataclass(frozen=True)
class TaskConfig:
    """Parsed task definition loaded from task.json."""

    task: str
    workspace_files: dict[str, str]
    script: tuple[ModelTurn, ...]


@dataclass(frozen=True)
class ShellPolicyConfig:
    """Shell-specific policy restrictions."""

    allowed_commands: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class BudgetConfig:
    """Execution budget limits."""

    max_tool_calls: int = 20
    max_seconds: float = 120.0


@dataclass(frozen=True)
class PolicyConfig:
    """Parsed runtime policy definition loaded from policy.yaml."""

    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    shell: ShellPolicyConfig = field(default_factory=ShellPolicyConfig)
    require_approval: frozenset[str] = field(default_factory=frozenset)
    budget: BudgetConfig = field(default_factory=BudgetConfig)


def _is_non_bool_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_bool_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _parse_string_list(raw: Any, field_name: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list):
        raise ConfigError(f"'{field_name}' must be a list of strings.")
    result: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"'{field_name}' must contain only non-empty strings.")
        result.add(item)
    return frozenset(result)


def parse_task(data: Any) -> TaskConfig:
    """Validate and parse a task dictionary into a TaskConfig."""
    if not isinstance(data, dict):
        raise ConfigError("Task file must contain a top-level JSON object.")

    task_text = data.get("task")
    if not isinstance(task_text, str):
        raise ConfigError("Task field 'task' must be a string.")

    raw_files = data.get("workspace_files", {})
    if raw_files is None:
        raw_files = {}
    if not isinstance(raw_files, dict):
        raise ConfigError("Task field 'workspace_files' must be an object mapping paths to strings.")
    workspace_files: dict[str, str] = {}
    for rel_path, content in raw_files.items():
        if not isinstance(rel_path, str) or not isinstance(content, str):
            raise ConfigError("All 'workspace_files' keys and values must be strings.")
        workspace_files[rel_path] = content

    raw_script = data.get("script")
    if not isinstance(raw_script, list):
        raise ConfigError("Task field 'script' must be a list of turn objects.")

    turns: list[ModelTurn] = []
    for index, entry in enumerate(raw_script):
        if not isinstance(entry, dict):
            raise ConfigError(f"Script turn {index} must be a JSON object.")
        has_text = "text" in entry
        has_tool = "tool_call" in entry
        if has_text == has_tool:
            raise ConfigError(
                f"Script turn {index} must contain exactly one of 'text' or 'tool_call'."
            )
        if has_text:
            text_val = entry["text"]
            if not isinstance(text_val, str):
                raise ConfigError(f"Script turn {index} 'text' value must be a string.")
            turns.append(ModelTurn(text=text_val))
        else:
            tc_raw = entry["tool_call"]
            if not isinstance(tc_raw, dict):
                raise ConfigError(f"Script turn {index} 'tool_call' must be an object.")
            tc_name = tc_raw.get("name")
            if not isinstance(tc_name, str) or not tc_name:
                raise ConfigError(f"Script turn {index} 'tool_call.name' must be a non-empty string.")
            tc_args = tc_raw.get("args", {})
            if tc_args is None:
                tc_args = {}
            if not isinstance(tc_args, dict):
                raise ConfigError(f"Script turn {index} 'tool_call.args' must be an object.")
            turns.append(ModelTurn(tool_call=ToolCall(name=tc_name, args=dict(tc_args))))

    return TaskConfig(
        task=task_text,
        workspace_files=workspace_files,
        script=tuple(turns),
    )


def load_task(path: str | Path) -> TaskConfig:
    """Load a task JSON file."""
    task_path = Path(path)
    try:
        raw_text = task_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Failed to read task file '{task_path}': {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in task file '{task_path}': {exc}") from exc
    return parse_task(data)


def parse_policy(data: Any) -> PolicyConfig:
    """Validate and parse a policy dictionary into a PolicyConfig."""
    if not isinstance(data, dict):
        raise ConfigError("Policy file must contain a top-level YAML mapping.")

    tools_section = data.get("tools", {})
    if tools_section is None:
        tools_section = {}
    if not isinstance(tools_section, dict):
        raise ConfigError("Policy field 'tools' must be a mapping.")

    allowed_tools = _parse_string_list(tools_section.get("allowed", []), "tools.allowed")
    require_approval = _parse_string_list(
        tools_section.get("require_approval", []), "tools.require_approval"
    )

    shell_section = tools_section.get("shell", {})
    if shell_section is None:
        shell_section = {}
    if not isinstance(shell_section, dict):
        raise ConfigError("Policy field 'tools.shell' must be a mapping.")
    allowed_commands = _parse_string_list(
        shell_section.get("allowed_commands", []), "tools.shell.allowed_commands"
    )

    budget_section = data.get("budget", {})
    if budget_section is None:
        budget_section = {}
    if not isinstance(budget_section, dict):
        raise ConfigError("Policy field 'budget' must be a mapping.")

    raw_max_calls = budget_section.get("max_tool_calls", 20)
    if not _is_non_bool_int(raw_max_calls) or raw_max_calls < 0:
        raise ConfigError("Policy field 'budget.max_tool_calls' must be a non-negative integer.")

    raw_max_seconds = budget_section.get("max_seconds", 120)
    if (
        not _is_non_bool_number(raw_max_seconds)
        or not math.isfinite(float(raw_max_seconds))
        or float(raw_max_seconds) < 0
    ):
        raise ConfigError("Policy field 'budget.max_seconds' must be a non-negative finite number.")

    return PolicyConfig(
        allowed_tools=allowed_tools,
        shell=ShellPolicyConfig(allowed_commands=allowed_commands),
        require_approval=require_approval,
        budget=BudgetConfig(
            max_tool_calls=raw_max_calls,
            max_seconds=float(raw_max_seconds),
        ),
    )


def load_policy(path: str | Path) -> PolicyConfig:
    """Load a policy YAML file via safe_load."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Failed to read policy file '{policy_path}': {exc}") from exc
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in policy file '{policy_path}': {exc}") from exc
    return parse_policy(data)
