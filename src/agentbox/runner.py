"""Single and concurrent AgentBox run orchestration."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence
import uuid

from .approval import ApprovalHandler, NonInteractiveApprovalHandler
from .budget import BudgetTracker
from .config import PolicyConfig, TaskConfig
from .model import AgentModel, ScriptedModel
from .policy import PolicyEngine
from .runtime import AgentRuntime
from .sandbox import DEFAULT_IMAGE, DockerSandbox, Sandbox
from .tools import ToolRegistry, default_tool_registry
from .tracing import JsonTraceEmitter
from .workspace import Workspace


SandboxFactory = Callable[[str, Path], Sandbox]
ModelFactory = Callable[[TaskConfig], AgentModel]


@dataclass(frozen=True)
class AgentJob:
    """Spec for a single agent run."""

    task: TaskConfig
    policy: PolicyConfig
    trace_out: Path | None = None
    approval_handler: ApprovalHandler | None = None
    image: str = DEFAULT_IMAGE
    run_id: str | None = None
    sandbox_factory: SandboxFactory | None = None
    model_factory: ModelFactory | None = None
    workspace_base_dir: Path | None = None


def run_task(
    task: TaskConfig,
    policy: PolicyConfig,
    *,
    trace_out: str | Path | None = None,
    approval_handler: ApprovalHandler | None = None,
    image: str = DEFAULT_IMAGE,
    run_id: str | None = None,
    sandbox_factory: SandboxFactory | None = None,
    model_factory: ModelFactory | None = None,
    workspace_base_dir: str | Path | None = None,
    pre_cleanup_hook: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Run one task in an isolated workspace/container and clean up."""
    effective_run_id = run_id or uuid.uuid4().hex[:12]
    emitter = JsonTraceEmitter(run_id=effective_run_id, task=task.task)
    budget = BudgetTracker(policy.budget)
    workspace: Workspace | None = None
    sandbox: Sandbox | None = None
    trace: dict[str, Any] | None = None

    try:
        workspace = Workspace(run_id=effective_run_id, base_dir=workspace_base_dir)
        workspace.populate(task.workspace_files)

        if sandbox_factory is not None:
            sandbox = sandbox_factory(effective_run_id, workspace.path)
        else:
            sandbox = DockerSandbox(
                run_id=effective_run_id,
                workspace_path=workspace.path,
                image=image,
            )

        sandbox.start()

        model = model_factory(task) if model_factory is not None else ScriptedModel(task.script)
        registry: ToolRegistry = default_tool_registry()
        policy_engine = PolicyEngine(policy=policy, known_tools=registry.names())

        runtime = AgentRuntime(
            task=task,
            policy=policy,
            model=model,
            sandbox=sandbox,
            emitter=emitter,
            registry=registry,
            policy_engine=policy_engine,
            approval_handler=approval_handler or NonInteractiveApprovalHandler(),
            budget=budget,
        )
        trace = runtime.run()
    except Exception as exc:
        trace = emitter.finalize(
            "error",
            error=str(exc),
            metadata={"budget": budget.snapshot()},
        )
    finally:
        if sandbox is not None:
            try:
                sandbox.stop()
            except Exception:
                pass
        if pre_cleanup_hook is not None and workspace is not None:
            try:
                pre_cleanup_hook(workspace.path)
            except Exception:
                pass
        if workspace is not None:
            try:
                workspace.cleanup()
            except Exception:
                pass
        if trace_out is not None:
            if trace is None:
                trace = emitter.finalize(
                    "error",
                    error="Run terminated unexpectedly before producing a trace.",
                    metadata={"budget": budget.snapshot()},
                )
            emitter.write_json(trace_out)

    assert trace is not None
    return trace


def _run_job_isolated(job: AgentJob) -> dict[str, Any]:
    """Run a job safely so failures cannot crash sibling jobs."""
    try:
        return run_task(
            job.task,
            job.policy,
            trace_out=job.trace_out,
            approval_handler=job.approval_handler,
            image=job.image,
            run_id=job.run_id,
            sandbox_factory=job.sandbox_factory,
            model_factory=job.model_factory,
            workspace_base_dir=job.workspace_base_dir,
        )
    except Exception as exc:
        run_id = job.run_id or uuid.uuid4().hex[:12]
        emitter = JsonTraceEmitter(run_id=run_id, task=job.task.task)
        trace = emitter.finalize("error", error=f"Concurrent job failed: {exc}")
        if job.trace_out is not None:
            try:
                emitter.write_json(job.trace_out)
            except Exception:
                pass
        return trace


def run_concurrent(
    jobs: Sequence[AgentJob],
    *,
    max_workers: int | None = None,
) -> list[dict[str, Any]]:
    """Run multiple AgentJobs concurrently with per-agent isolation."""
    if not jobs:
        return []
    worker_count = max_workers if max_workers is not None else len(jobs)
    worker_count = max(1, worker_count)
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = [executor.submit(_run_job_isolated, job) for job in jobs]
        return [future.result() for future in futures]
