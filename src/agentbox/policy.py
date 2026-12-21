"""Composable runtime policy rules and conservative shell validator."""

from __future__ import annotations

from dataclasses import dataclass
import re
import shlex
from typing import Callable

from .config import PolicyConfig, ToolCall
from .workspace import PathValidationError, validate_relative_path


_EXECUTABLE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

_UNQUOTED_FORBIDDEN = frozenset(";|&><(){}`$\\!#~")
_DOUBLE_QUOTED_FORBIDDEN = frozenset("$`\\")

_INTERPRETERS = frozenset({"python", "python3", "perl", "ruby", "node", "php", "lua"})
_SHELL_OR_META_EXEC = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh",
    "env", "xargs", "nohup", "nice", "stdbuf", "timeout",
    "sudo", "su", "chroot", "nsenter", "unshare", "strace", "ltrace", "gdb",
    "watch", "parallel", "eval", "exec", "source", ".",
})
_FIND_FORBIDDEN_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprintf", "-fprint", "-fprint0", "-fls",
})
_TAR_FORBIDDEN_PREFIXES = (
    "--to-command", "--checkpoint-action", "--rsh-command", "--use-compress-program",
)
_GIT_FORBIDDEN_FLAGS = frozenset({
    "-c", "--exec-path", "--upload-pack", "--receive-pack", "--ext-cmd", "--pager",
})
_GREP_FORBIDDEN_FLAGS = frozenset({"-R", "--dereference-recursive"})
_AWK_FORBIDDEN_TOKENS = ("system", "getline", "@load", "|", ">", ">>")


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a tool call against the runtime policy."""

    decision: str  # "allowed", "blocked", or "needs_approval"
    reason: str
    sanitized_argv: tuple[str, ...] | None = None


PolicyRule = Callable[[ToolCall, PolicyConfig, frozenset[str]], PolicyDecision | None]


def _has_control_char(ch: str) -> bool:
    code = ord(ch)
    return code < 0x20 and ch not in ("\t",) or code == 0x7F


def tokenize_shell_command(command: str) -> tuple[list[str], str | None]:
    """Tokenize a shell command conservatively; returns (tokens, error_or_None)."""
    if not isinstance(command, str):
        return [], "Shell command must be a string."
    if not command.strip():
        return [], "Shell command must not be empty."
    if "\x00" in command:
        return [], "Shell command must not contain null bytes."

    tokens: list[str] = []
    current: list[str] = []
    in_token = False
    quote: str | None = None

    for ch in command:
        if quote is None:
            if ch in (" ", "\t"):
                if in_token:
                    tokens.append("".join(current))
                    current = []
                    in_token = False
                continue
            if _has_control_char(ch):
                return [], f"Shell command contains forbidden control character (0x{ord(ch):02x})."
            if ch in _UNQUOTED_FORBIDDEN:
                return [], f"Shell operator or metacharacter '{ch}' is not allowed."
            if ch in ("'", '"'):
                quote = ch
                in_token = True
                continue
            current.append(ch)
            in_token = True
        elif quote == "'":
            if _has_control_char(ch):
                return [], f"Shell command contains forbidden control character (0x{ord(ch):02x})."
            if ch == "'":
                quote = None
            else:
                current.append(ch)
        else:
            if _has_control_char(ch):
                return [], f"Shell command contains forbidden control character (0x{ord(ch):02x})."
            if ch in _DOUBLE_QUOTED_FORBIDDEN:
                return [], f"Shell expansion or escape '{ch}' inside double quotes is not allowed."
            if ch == '"':
                quote = None
            else:
                current.append(ch)

    if quote is not None:
        return [], "Shell command contains an unclosed quote."
    if in_token:
        tokens.append("".join(current))

    if not tokens:
        return [], "Shell command contains no executable."

    try:
        shlex_tokens = shlex.split(command, posix=True)
    except ValueError as exc:
        return [], f"Shell command could not be parsed safely: {exc}"
    if shlex_tokens != tokens:
        return [], "Shell command failed parser consistency check."

    return tokens, None


def _is_unsafe_path_value(value: str) -> str | None:
    """Return an error reason if value looks like an absolute or escaping path."""
    if "\x00" in value:
        return "Argument contains a null byte."
    if value.startswith("/") or value.startswith("\\"):
        return f"Absolute path argument '{value}' is not allowed."
    if _DRIVE_PREFIX_RE.match(value):
        return f"Drive-qualified path argument '{value}' is not allowed."
    if "\\" in value:
        return f"Backslash in argument '{value}' is not allowed."
    normalized = value.split("/")
    if any(segment == ".." for segment in normalized):
        return f"Parent directory traversal ('..') in argument '{value}' is not allowed."
    return None


def _validate_shell_args(exe: str, args: list[str]) -> str | None:
    """Block dangerous flags and indirect command execution patterns."""
    base = exe.lower()

    if base in _SHELL_OR_META_EXEC:
        return f"Executable '{exe}' is a shell or meta-executor and cannot be used to delegate commands."

    for arg in args:
        if arg.startswith("--") and "=" in arg:
            _, val = arg.split("=", 1)
            err = _is_unsafe_path_value(val)
            if err:
                return err
        elif not arg.startswith("-"):
            err = _is_unsafe_path_value(arg)
            if err:
                return err

    if base in _INTERPRETERS or base.startswith("python3."):
        if not args:
            return f"Interactive interpreter '{exe}' without a script argument is not allowed."
        seen_script = False
        allow_no_script = False
        for arg in args:
            if seen_script:
                continue
            if arg == "-":
                return f"Reading code from stdin with '{exe} -' is not allowed."
            if arg in ("-c", "-m", "-i", "--interactive", "--command"):
                return f"Interpreter flag '{arg}' is not allowed for '{exe}'."
            if arg.startswith("-c") or arg.startswith("-m") or arg.startswith("-i"):
                return f"Interpreter flag '{arg}' is not allowed for '{exe}'."
            if arg.startswith("-") and not arg.startswith("--"):
                if any(flag in arg[1:] for flag in ("c", "m", "i")):
                    return f"Bundled interpreter flag '{arg}' is not allowed for '{exe}'."
                if "V" in arg[1:]:
                    allow_no_script = True
                continue
            if arg.startswith("--"):
                if arg in ("--version", "--help"):
                    allow_no_script = True
                    continue
                return f"Disallowed option '{arg}' for interpreter '{exe}'."
            seen_script = True
        if not seen_script and not allow_no_script:
            return f"Interactive interpreter '{exe}' requires a workspace script path or --version."

    elif base == "find":
        for arg in args:
            if arg in _FIND_FORBIDDEN_FLAGS:
                return f"Dangerous 'find' flag '{arg}' is not allowed."

    elif base in ("awk", "gawk", "mawk"):
        for arg in args:
            lowered = arg.lower()
            for forbidden in _AWK_FORBIDDEN_TOKENS:
                if forbidden in lowered:
                    return f"Disallowed construct '{forbidden}' in '{exe}' arguments."

    elif base == "sed":
        for arg in args:
            if arg in ("-e", "--expression", "-f", "--file"):
                continue
            if re.search(r"(^|[\s;])([rwRW]\s|e(\s|$))", arg) or re.search(r"s/.+/.*/[a-zA-Z]*e", arg):
                return f"Potentially unsafe 'sed' command expression '{arg}' is not allowed."

    elif base == "tar":
        for arg in args:
            if arg == "-I" or any(arg.startswith(p) for p in _TAR_FORBIDDEN_PREFIXES):
                return f"Dangerous 'tar' option '{arg}' is not allowed."

    elif base == "git":
        for arg in args:
            if arg in _GIT_FORBIDDEN_FLAGS or arg.startswith("--exec-path="):
                return f"Dangerous 'git' option '{arg}' is not allowed."

    elif base == "grep":
        for arg in args:
            if arg in _GREP_FORBIDDEN_FLAGS:
                return f"Flag '{arg}' is not allowed for 'grep' (follows symlinks recursively)."
            if arg.startswith("-") and not arg.startswith("--") and "R" in arg[1:]:
                return f"Flag '{arg}' is not allowed for 'grep' (follows symlinks recursively)."

    elif base == "sort":
        for arg in args:
            if arg.startswith("--compress-program"):
                return f"Dangerous 'sort' option '{arg}' is not allowed."

    return None


def validate_shell_command(
    command: str,
    allowed_commands: frozenset[str],
) -> tuple[PolicyDecision, tuple[str, ...] | None]:
    """Validate a shell command against policy allowlist and safety rules."""
    if not allowed_commands:
        return (
            PolicyDecision(
                decision="blocked",
                reason="Shell command execution is disabled (no allowed_commands configured).",
            ),
            None,
        )

    tokens, err = tokenize_shell_command(command)
    if err is not None:
        return PolicyDecision(decision="blocked", reason=err), None

    exe = tokens[0]
    if "/" in exe or "\\" in exe or "=" in exe or exe.startswith("-") or not _EXECUTABLE_RE.match(exe):
        return (
            PolicyDecision(
                decision="blocked",
                reason=f"Executable name '{exe}' must be a bare command name without paths or assignments.",
            ),
            None,
        )

    if exe not in allowed_commands:
        return (
            PolicyDecision(
                decision="blocked",
                reason=f"Shell command '{exe}' is not in tools.shell.allowed_commands.",
            ),
            None,
        )

    arg_err = _validate_shell_args(exe, tokens[1:])
    if arg_err is not None:
        return PolicyDecision(decision="blocked", reason=arg_err), None

    argv = tuple(tokens)
    return (
        PolicyDecision(
            decision="allowed",
            reason=f"Shell command '{exe}' is allowed and passed safety checks.",
            sanitized_argv=argv,
        ),
        argv,
    )


def rule_tool_known(
    tool_call: ToolCall,
    policy: PolicyConfig,
    known_tools: frozenset[str],
) -> PolicyDecision | None:
    if tool_call.name not in known_tools:
        return PolicyDecision(
            decision="blocked",
            reason=f"Unknown tool '{tool_call.name}'.",
        )
    return None


def rule_tool_allowlist(
    tool_call: ToolCall,
    policy: PolicyConfig,
    known_tools: frozenset[str],
) -> PolicyDecision | None:
    if tool_call.name not in policy.allowed_tools:
        return PolicyDecision(
            decision="blocked",
            reason=f"Tool '{tool_call.name}' is not in tools.allowed.",
        )
    return None


def rule_file_path_safety(
    tool_call: ToolCall,
    policy: PolicyConfig,
    known_tools: frozenset[str],
) -> PolicyDecision | None:
    if tool_call.name not in ("read_file", "write_file"):
        return None
    if "path" not in tool_call.args:
        return PolicyDecision(
            decision="blocked",
            reason=f"Tool '{tool_call.name}' requires argument 'path'.",
        )
    if tool_call.name == "write_file" and "content" not in tool_call.args:
        return PolicyDecision(
            decision="blocked",
            reason="Tool 'write_file' requires argument 'content'.",
        )
    if tool_call.name == "write_file" and not isinstance(tool_call.args["content"], str):
        return PolicyDecision(
            decision="blocked",
            reason="Argument 'content' for 'write_file' must be a string.",
        )
    try:
        validate_relative_path(tool_call.args["path"])
    except PathValidationError as exc:
        return PolicyDecision(
            decision="blocked",
            reason=f"Unsafe path rejected for '{tool_call.name}': {exc}",
        )
    return None


def rule_shell_allowlist(
    tool_call: ToolCall,
    policy: PolicyConfig,
    known_tools: frozenset[str],
) -> PolicyDecision | None:
    if tool_call.name != "shell":
        return None
    command = tool_call.args.get("command")
    if not isinstance(command, str):
        return PolicyDecision(
            decision="blocked",
            reason="Tool 'shell' requires string argument 'command'.",
        )
    decision, _ = validate_shell_command(command, policy.shell.allowed_commands)
    if decision.decision == "blocked":
        return decision
    return None


def rule_require_approval(
    tool_call: ToolCall,
    policy: PolicyConfig,
    known_tools: frozenset[str],
) -> PolicyDecision | None:
    if tool_call.name in policy.require_approval:
        return PolicyDecision(
            decision="needs_approval",
            reason=f"Tool '{tool_call.name}' requires human approval.",
        )
    return None


def default_policy_rules() -> list[PolicyRule]:
    """Default rule pipeline (blocks always precede approval checks)."""
    return [
        rule_tool_known,
        rule_tool_allowlist,
        rule_file_path_safety,
        rule_shell_allowlist,
        rule_require_approval,
    ]


class PolicyEngine:
    """Evaluates tool calls against an ordered list of composable PolicyRule checks."""

    def __init__(
        self,
        policy: PolicyConfig,
        known_tools: frozenset[str],
        rules: list[PolicyRule] | None = None,
    ) -> None:
        self._policy = policy
        self._known_tools = known_tools
        self._rules: list[PolicyRule] = list(rules) if rules is not None else default_policy_rules()

    def add_rule(self, rule: PolicyRule, *, before_approval: bool = True) -> None:
        """Append a policy rule without modifying the runtime."""
        if before_approval and rule_require_approval in self._rules:
            idx = self._rules.index(rule_require_approval)
            self._rules.insert(idx, rule)
        else:
            self._rules.append(rule)

    def evaluate(self, tool_call: ToolCall) -> PolicyDecision:
        """Return the first non-None rule decision, else 'allowed'."""
        for rule in self._rules:
            decision = rule(tool_call, self._policy, self._known_tools)
            if decision is not None:
                return decision

        sanitized_argv: tuple[str, ...] | None = None
        if tool_call.name == "shell":
            check, argv = validate_shell_command(
                tool_call.args["command"],
                self._policy.shell.allowed_commands,
            )
            if check.decision != "allowed":
                return check
            sanitized_argv = argv

        return PolicyDecision(
            decision="allowed",
            reason=f"Tool '{tool_call.name}' is permitted by policy.",
            sanitized_argv=sanitized_argv,
        )

    def prepare_shell_argv(self, command: str) -> tuple[str, ...] | None:
        """Re-validate and produce the sanitized argv for an approved shell call."""
        check, argv = validate_shell_command(command, self._policy.shell.allowed_commands)
        if check.decision != "allowed":
            return None
        return argv
