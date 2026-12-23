# AgentBox Design Document

## 1. Architecture

AgentBox is organized into small, single-responsibility Python modules under `src/agentbox/` so runtime control, policy checks, sandboxing, and tracing remain decoupled and easy to extend.

Main components:

- **`config.py`**: Dataclasses and strict loaders for `task.json` and `policy.yaml` (using `yaml.safe_load`). Rejects malformed schemas, negative/boolean/non-finite budgets, and invalid script turns.
- **`model.py`**: Abstract `AgentModel` interface (`start`, `next_turn`, `record_observation`) and deterministic `ScriptedModel`. A future LLM adapter can subclass `AgentModel` without changing the runtime loop.
- **`budget.py`**: `BudgetTracker` enforcing `max_tool_calls` and monotonic wall-clock `max_seconds`.
- **`policy.py`**: `PolicyEngine` executing an ordered list of composable `PolicyRule` callables, plus a conservative shell tokenizer and argument validator.
- **`approval.py`**: `ApprovalHandler` implementations for non-interactive denial, TTY interactive prompts with timeouts, and callback injection.
- **`tools.py`**: Dictionary-backed `ToolRegistry` mapping tool names (`read_file`, `write_file`, `shell`) to handlers, enabling new tools to be registered cleanly.
- **`workspace.py`**: Creates unique temporary workspaces, validates and seeds `workspace_files`, and cleans up without following symlinks.
- **`sandbox.py` and `fs_helper.py`**: `DockerSandbox` manages one hardened container per run and executes all three tools inside it. `fs_helper.py` runs read-only inside the container to perform `dir_fd` + `O_NOFOLLOW` file access.
- **`tracing.py`**: `TraceEmitter` interface and `JsonTraceEmitter` producing strict, atomically written JSON traces.
- **`runtime.py` and `runner.py`**: `AgentRuntime` drives the execution loop; `runner.py` handles resource lifecycle and concurrent execution (`run_concurrent`) via `ThreadPoolExecutor`.

Tool call flow:

```mermaid
flowchart TD
    A[task.json + policy.yaml] --> B[runner.py]
    B --> C[Temporary workspace]
    B --> D[ScriptedModel]
    D --> E[AgentRuntime.next_turn]
    E --> F[BudgetTracker]
    F -->|budget available| G[Trace: tool_call]
    F -->|exhausted| Z[Trace: budget_exceeded]
    G --> H[PolicyEngine]
    H -->|blocked| I[Trace: blocked decision + error]
    H -->|needs approval| J[ApprovalHandler]
    J -->|denied| I
    J -->|approved| K[ToolRegistry]
    H -->|allowed| K
    K --> L[DockerSandbox]
    L --> M[read_file / write_file / shell]
    M --> N[Trace: tool_result]
    I --> O[Model observes result]
    N --> O
    O --> E
    E --> P[Finalize trace and clean up]
```

```text
ScriptedModel.next_turn()
        |
        v
BudgetTracker.consume_tool_call()  --[exhausted]--> budget_exceeded (stop)
        |
        v
TraceEmitter.emit_tool_call()
        |
        v
PolicyEngine.evaluate(tool_call)
   |-- blocked ---------> Trace(policy_decision + error result) -> next turn
   |-- needs_approval --> ApprovalHandler (with remaining budget)
   |                         |-- denied/unavailable --> Trace -> next turn
   |                         '-- approved -> re-check budget & shell argv
   '-- allowed
        |
        v
ToolRegistry.execute(..., timeout=remaining_seconds)
        |
        v
DockerSandbox (docker exec into dedicated container, no shell wrapper)
   |-- read_file / write_file -> python3 /opt/agentbox/fs_helper.py (stdin JSON)
   '-- shell ------------------> timeout <secs>s <validated argv...>
        |
        v
TraceEmitter.emit_tool_result() -> model.record_observation() -> next turn
```

## 2. Isolation

Every agent executes inside its own dedicated Docker container (`agentbox-<run_id>`) backed by its own freshly created temporary workspace directory (`mkdtemp`, mode `0700` on POSIX). Neither containers nor writable directories are ever shared between agents.

**Uniform execution boundary.** All three tools—`read_file`, `write_file`, and `shell`—run inside the container, never on the host filesystem. Eliminating host-side tool file access removes an entire class of host symlink and TOCTOU race escapes.

**Container hardening.** `DockerSandbox` launches every container with:

- `--network none` (no host loopback, bridge, or external network access; never `--network host`).
- `--read-only` root filesystem with `--tmpfs /tmp:rw,noexec,nosuid,size=64m`.
- `--cap-drop ALL` and `--security-opt no-new-privileges:true`.
- Resource limits: `--pids-limit 64`, `--memory 256m`, `--memory-swap 256m`, `--cpus 1.0`.
- `--init` to reap zombie processes.
- Non-root `--user` (matching host non-zero `uid:gid` on POSIX, otherwise `1000:1000`).
- Only one bind mount: the agent's dedicated workspace mounted at `/workspace`. No `--privileged`, no Docker socket, and no other host mounts.
- Minimal environment variables (`HOME=/tmp`, `PATH`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONNOUSERSITE=1`, `PYTHONUNBUFFERED=1`).

**Path and symlink confinement.** Before seeding `workspace_files` on the host, `workspace.py` rejects absolute paths, drive letters, backslashes, null bytes, and `..` segments, and writes using `dir_fd` + `O_NOFOLLOW` on POSIX. Inside the container, `/opt/agentbox/fs_helper.py` (root-owned, mode `0555`) repeats this validation and walks every directory component with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, opening leaf files with `O_NOFOLLOW` (and `O_NONBLOCK` on read plus `S_ISREG` checks). Dangling symlinks, directory swaps, and special device files/FIFOs fail closed with `ELOOP` or validation errors.

**Fail-closed startup.** If the Docker CLI, daemon, or pre-built local `agentbox-sandbox:latest` image is unavailable, `DockerSandbox.start()` raises `SandboxUnavailableError` and the run terminates with `status: "error"`. AgentBox never falls back to host execution.

## 3. Policy enforcement

All policy checks happen in Python code immediately before tool execution; prompts are never trusted for enforcement. `PolicyEngine` runs a composable pipeline of `PolicyRule` functions, with hard denials evaluated before approval requirements so a disallowed command never prompts a human:

1. **`rule_tool_known`**: Rejects any tool name absent from `ToolRegistry`.
2. **`rule_tool_allowlist`**: Rejects tools not listed in `tools.allowed`.
3. **`rule_file_path_safety`**: Validates required arguments (`path`, `content` string) and calls `validate_relative_path` to reject absolute paths, `..`, backslashes, and null bytes.
4. **`rule_shell_allowlist`**: Parses and validates `command` conservatively:
   - Missing/empty `allowed_commands` denies all shell execution.
   - Custom character-level lexer rejects control characters, unclosed quotes, unquoted operators/metacharacters (`; | & > < ( ) { } \` $ \ ! # ~`), and double-quoted expansions (`$ \` \`), then cross-checks tokens against `shlex.split(posix=True)`.
   - Requires `argv[0]` to be a bare command name (no `/`, `\`, `=`, or leading `-`) explicitly present in `allowed_commands`.
   - Rejects absolute paths, drive prefixes, backslashes, and `..` segments in arguments and `--flag=value` options.
   - Blocks known indirect-execution vectors: shell/meta-executors (`sh`, `bash`, `env`, `xargs`, etc.), interpreter inline/module/stdin modes (`python3 -c`, `-m`, `-i`, `-`, bare REPL), `find -exec`/`-delete`, `awk` `system`/`getline`/pipes, `sed` `e`/`r`/`w` expressions, `tar --to-command`, `git -c`, `sort --compress-program`, and `grep -R`.
   - **Direct `exec` execution.** Validated tokens are passed straight to `docker exec ... timeout --kill-after=1s <secs>s <argv...>` with no `/bin/sh -c` wrapper, eliminating parser differentials between Python and a shell.
5. **`rule_require_approval`**: Returns `needs_approval` if the tool is in `tools.require_approval`. Non-interactive runs deny without executing; interactive runs prompt with a timeout bounded by `remaining_seconds`. After approval, time budget and shell `argv` are re-verified before execution.

**Budgets.** `max_tool_calls` counts every attempted tool call entering policy evaluation (allowed, blocked, approval-denied, and failed). When already exhausted, the next call is not executed and the run immediately emits `budget_exceeded`. `max_seconds` uses `time.monotonic()` from run start and bounds approval waits, in-container `timeout`, and host `Popen` waits; on expiry, the container is forcibly removed via `docker rm -f`.

## 4. Known weaknesses

- **Allowed interpreters inside the container.** When `python3` is listed in `allowed_commands`, blocking `-c`, `-m`, `-i`, and `-` stops inline code, but a script written via `write_file` and invoked as `python3 script.py` can run arbitrary Python inside the container. It can read container files (such as `/etc/passwd`) or call unapproved binaries inside the image; containment of the host and network relies on Docker (`--network none`, `--read-only`, dedicated `/workspace` mount).
- **Shared kernel and container escapes.** Standard Docker shares the host Linux kernel. A kernel zero-day or Docker daemon bug could bypass container isolation.
- **No per-argument allowlist for `grep`/`ls`/`cat` flags.** Beyond path checks and blocking `grep -R`, arbitrary benign flags are allowed; unusual flags could still expose metadata inside `/workspace` or the container image.
- **Resource exhaustion boundaries.** `max_output_bytes` (64 KiB) and `MAX_FILE_BYTES` (1 MiB) cap memory use, and `--memory`/`--pids-limit` limit container abuse, but rapid small writes could still consume host disk space on `/workspace` without filesystem quotas.
- **Host user privileges.** If `./agentbox` is run inside a VM where the user belongs to the `docker` group, Docker itself grants host-equivalent power outside AgentBox; AgentBox only confines what the agent can invoke through its controlled runtime.
- **Single-process approval thread.** `InteractiveApprovalHandler` reads stdin on a daemon thread to support cross-platform timeouts; if stdin blocks indefinitely past timeout, that thread remains until process exit.

## 5. What I would do next

1. **Stronger runtime isolation.** Add optional gVisor (`runsc`) or Kata Containers runtime support to reduce exposure to host kernel vulnerabilities, plus disk quotas on workspace mounts (e.g., loopback ext4 image or tmpfs with fixed size).
2. **Eliminate or restrict interpreter execution.** Support declarative per-command argument schemas in `policy.yaml` and optional seccomp profiles / restricted Python sandboxing when `python3` is required.
3. **Structured audit and replay.** Extend `TraceEmitter` with SHA-256 hashes of workspace snapshots before/after each step to enable deterministic replay and tamper-evident audit logs.
4. **Fine-grained path and egress rules.** Add read-only vs. write-only workspace globs, secret-pattern redaction in traces, and explicit approval rules scoped to specific commands/arguments rather than whole tools.
5. **Hardened lifecycle monitoring.** Add an out-of-band watchdog process for container cleanup if the parent Python process receives `SIGKILL`.
