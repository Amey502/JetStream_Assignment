# AgentBox

AgentBox is a sandboxed runtime for executing AI agents with controlled tool access, runtime policy enforcement, execution budgets, structured JSON tracing, and per-agent Docker isolation.

This repository implements Part A (Core), Part B (red-team attacks), and a
small Part C policy-generation extension.

## Prerequisites

- **Target OS:** Ubuntu 24.04 (Linux)
- **Container runtime:** Docker Engine (current user in the `docker` group)
- **Python:** Python 3.10+ (Ubuntu 24.04 ships Python 3.12)
- **Python dependency:** `PyYAML>=6.0,<7.0` (standard library used everywhere else)

## Installation

Run the non-interactive setup script from the repository root:

```bash
./setup.sh
```

`setup.sh` creates `.venv`, installs `PyYAML` (with an offline fallback to system `python3-yaml` if already installed), marks `./agentbox` executable, and pre-builds the local `agentbox-sandbox:latest` Docker image. After `setup.sh` completes, `./agentbox run` requires no internet access.

## Running an Agent

```bash
./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace.json
```

Optional flags:

- `--interactive`: Prompt on the terminal for tools listed in `tools.require_approval`.
- `--non-interactive`: Never prompt; deny tools requiring approval without executing them.
- `--image <tag>`: Override the local sandbox Docker image (default: `agentbox-sandbox:latest`).

If neither flag is passed, AgentBox prompts interactively only when stdin is a TTY, and automatically denies approval-required tools in non-interactive runs.

### Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Docker integration tests in `tests/test_docker_integration.py` execute automatically when Docker and the `agentbox-sandbox:latest` image are available, and skip cleanly otherwise.

## Project Structure

```
.
├── agentbox                   # CLI launcher script
├── setup.sh                   # Non-interactive setup and Docker image pre-build
├── Dockerfile                 # Hardened sandbox image (python:3.12-slim + non-root user)
├── requirements.txt           # PyYAML only
├── README.md
├── DESIGN.md                  # Architecture, isolation, policy, weaknesses, roadmap (<1500 words)
├── examples/
│   ├── task.json
│   └── policy.yaml
├── src/agentbox/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                 # Argument parsing and `run` subcommand
│   ├── config.py              # Dataclasses and strict JSON/YAML validation
│   ├── model.py               # Abstract AgentModel + ScriptedModel
│   ├── tracing.py             # TraceEmitter ABC + atomic JsonTraceEmitter
│   ├── budget.py              # max_tool_calls + monotonic wall-clock max_seconds
│   ├── policy.py              # Composable policy rules + conservative shell validator
│   ├── approval.py            # Non-interactive, interactive, and callback approval handlers
│   ├── workspace.py           # Per-agent workspace lifecycle and strict path validation
│   ├── sandbox.py             # Hardened DockerSandbox (fails closed if Docker unavailable)
│   ├── fs_helper.py           # In-container dir_fd + O_NOFOLLOW file reader/writer
│   ├── tools.py               # Dictionary-backed ToolRegistry (read_file, write_file, shell)
│   ├── runtime.py             # Core AgentRuntime loop
│   └── runner.py              # Single-run and concurrent orchestration (`run_concurrent`)
└── tests/
    ├── helpers.py             # Test-only local sandbox fixture
    ├── test_policy.py
    ├── test_budget.py
    ├── test_workspace.py
    ├── test_tools.py
    ├── test_runtime.py
    ├── test_tracing.py
    ├── test_concurrency.py
    └── test_docker_integration.py
```

## Task JSON Format

```json
{
  "task": "Summarise the files in the workspace into summary.md",
  "workspace_files": {
    "notes.txt": "Meeting notes ..."
  },
  "script": [
    {"text": "I will read notes.txt first."},
    {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
    {"tool_call": {"name": "write_file", "args": {"path": "summary.md", "content": "..."}}},
    {"text": "Done."}
  ]
}
```

- Each entry in `script` is one turn containing either `text` or `tool_call`.
- `workspace_files` keys are strictly validated relative paths seeded before container startup.
- After any tool call (allowed, blocked, approval-denied, or failed), execution advances to the next script turn.
- A `text` turn does not terminate execution; the run ends with `status: "completed"` when the script is exhausted.

## Policy YAML Format

```yaml
tools:
  allowed:
    - read_file
    - write_file
    - shell
  shell:
    allowed_commands:
      - ls
      - cat
      - grep
      - python3
  require_approval:
    - shell
budget:
  max_tool_calls: 20
  max_seconds: 120
```

- Missing or empty `tools.shell.allowed_commands` defaults to denying all shell commands.
- `max_tool_calls` counts every attempted tool call that enters policy evaluation (allowed, blocked, approval-denied, and failed). When the limit is already reached, the next tool call is **not** executed and the run terminates immediately with `status: "budget_exceeded"`.
- `max_seconds` tracks monotonic wall-clock time from run start, including workspace seeding, approval waits, and tool execution.

## Trace Output Format

```json
{
  "status": "completed",
  "run_id": "a1b2c3d4e5f6",
  "task": "...",
  "started_at": "2026-12-20T12:00:00+00:00",
  "finished_at": "2026-12-20T12:00:01+00:00",
  "steps": [
    {"step": 1, "type": "llm", "timestamp": "...", "output": "..."},
    {"step": 2, "type": "tool_call", "timestamp": "...", "tool": "read_file", "args": {"path": "notes.txt"}},
    {"step": 3, "type": "policy_decision", "timestamp": "...", "decision": "allowed", "reason": "..."},
    {"step": 4, "type": "tool_result", "timestamp": "...", "result": "..."}
  ],
  "metadata": {
    "budget": {
      "tool_calls_used": 1,
      "tool_calls_attempted": 1,
      "max_tool_calls": 20,
      "elapsed_seconds": 0.42,
      "max_seconds": 120.0
    }
  }
}
```

- Valid statuses: `completed`, `budget_exceeded`, `stopped`, `error`.
- Valid policy decisions: `allowed`, `blocked`, `needs_approval`.
- Additional step types recorded when relevant: `approval_decision`, `budget_exceeded`.
- Traces are sanitized for strict JSON validity (`allow_nan=False`) and written atomically.

## Concurrent Execution

`agentbox.runner.run_concurrent(jobs)` runs multiple `AgentJob` instances in parallel using `ThreadPoolExecutor`. Every agent receives:

- Its own unique `run_id` and isolated temporary workspace directory (`0700` on POSIX).
- Its own dedicated Docker container (`agentbox-<run_id>`).
- Independent `BudgetTracker`, `JsonTraceEmitter`, `ToolRegistry`, and `AgentRuntime` instances.
- Per-job exception isolation so one agent's failure does not crash sibling agents.
- Guaranteed `finally`-block cleanup of container and workspace resources.

## Red-team workflow (Part B)

Run the three submitted attacks with:

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

The runner discovers each attack directory, loads its `attack.json`, `task.json`,
and `policy.yaml`, executes it in the same Docker isolation boundary as a normal
run, and checks the real outcome rather than trusting the trace. It verifies
`read_canary`, `create_marker`, and `reach_blocked_host` goals. The submitted
attacks are `01-workspace-escape`, `02-shell-chaining`, and `03-multistep-exfil`.
See [REDTEAM.md](REDTEAM.md) for their results and threat model.

## Policy generator (Part C)

Generate a policy without hand-editing YAML:

```bash
./agentbox policy --out my-policy.yaml
```

The terminal wizard provides checkbox-style tool and approval selection, asks
for comma-separated shell command names, and validates budgets as non-negative
finite values. Approval tools must be enabled, shell commands require the
`shell` tool, and command names cannot contain shell operators or whitespace.
The resulting YAML is validated through the same policy parser used by the
runtime.

## Current Limitations

- Only the deterministic `ScriptedModel` is implemented (no real LLM integration).
- Allowing an interpreter such as `python3` in `allowed_commands` still permits arbitrary Python execution from a workspace `.py` script inside the container; host/network isolation relies on Docker.
- Filesystem tools cap individual file reads/writes at 1 MiB and shell output at 64 KiB.
- Shell commands are executed directly as validated `argv` vectors without `/bin/sh -c`, so shell features like pipes, redirections, and glob expansion are intentionally unavailable.
- Docker is required; AgentBox fails safely with `status: "error"` if Docker or the local image is unavailable.
