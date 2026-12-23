"""Command-line interface for AgentBox (Part A)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from .approval import (
    ApprovalHandler,
    InteractiveApprovalHandler,
    NonInteractiveApprovalHandler,
)
from .config import ConfigError, load_policy, load_task
from .policy_generator import run_wizard
from .redteam import (
    DEFAULT_EVAL_DIR,
    DEFAULT_LISTENER_HOST,
    DEFAULT_LISTENER_PORT,
    run_redteam_suite,
    write_redteam_results,
)
from .runner import run_task
from .sandbox import DEFAULT_IMAGE
from .tracing import JsonTraceEmitter


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbox",
        description="AgentBox: sandboxed environment for running AI agents with controlled tool access.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser(
        "run",
        help="Run a single scripted agent task under a policy and save its JSON trace.",
    )
    run_parser.add_argument("--task", required=True, help="Path to task JSON file.")
    run_parser.add_argument("--policy", required=True, help="Path to policy YAML file.")
    run_parser.add_argument("--out", required=True, help="Path to output trace JSON file.")
    run_parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help=f"Local Docker image to use for the sandbox (default: {DEFAULT_IMAGE}).",
    )
    approval_group = run_parser.add_mutually_exclusive_group()
    approval_group.add_argument(
        "--interactive",
        action="store_true",
        help="Prompt interactively for tools listed in require_approval.",
    )
    approval_group.add_argument(
        "--non-interactive",
        action="store_true",
        help="Never prompt for approval; deny tools requiring approval.",
    )

    rt_parser = subparsers.add_parser(
        "redteam",
        help="Run a directory of red-team attacks and write results JSON.",
    )
    rt_parser.add_argument("--dir", required=True, dest="redteam_dir", help="Path to redteam directory.")
    rt_parser.add_argument("--out", required=True, help="Path to output redteam_results.json.")
    rt_parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help=f"Local Docker image to use for the sandbox (default: {DEFAULT_IMAGE}).",
    )
    rt_parser.add_argument(
        "--eval-dir",
        default=str(DEFAULT_EVAL_DIR),
        help=f"Evaluation directory holding canary.txt/pwned (default: {DEFAULT_EVAL_DIR}).",
    )
    rt_parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_LISTENER_PORT,
        help=f"Loopback port to monitor for reach_blocked_host (default: {DEFAULT_LISTENER_PORT}).",
    )

    policy_parser = subparsers.add_parser(
        "policy",
        help="Interactively generate a validated policy YAML file.",
    )
    policy_parser.add_argument(
        "--out",
        help="Output policy path. If omitted, the wizard asks for a path.",
    )
    return parser


def _select_approval_handler(args: argparse.Namespace) -> ApprovalHandler:
    if args.non_interactive:
        return NonInteractiveApprovalHandler()
    if args.interactive:
        return InteractiveApprovalHandler(require_tty=False)
    if sys.stdin.isatty():
        return InteractiveApprovalHandler(require_tty=True)
    return NonInteractiveApprovalHandler()


def _cmd_run(args: argparse.Namespace) -> int:
    out_path = Path(args.out)
    try:
        task = load_task(args.task)
        policy = load_policy(args.policy)
    except ConfigError as exc:
        emitter = JsonTraceEmitter(run_id="config-error", task="")
        emitter.finalize("error", error=str(exc))
        try:
            emitter.write_json(out_path)
        except OSError:
            pass
        sys.stderr.write(f"AgentBox config error: {exc}\n")
        return 1

    approval_handler = _select_approval_handler(args)
    trace = run_task(
        task,
        policy,
        trace_out=out_path,
        approval_handler=approval_handler,
        image=args.image,
    )
    status = trace.get("status", "error")
    if status == "error":
        err = trace.get("error", "Unknown error")
        sys.stderr.write(f"AgentBox run ended with error: {err}\n")
        return 1
    return 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    try:
        results = run_redteam_suite(
            args.redteam_dir,
            eval_dir=args.eval_dir,
            listener_host=DEFAULT_LISTENER_HOST,
            listener_port=args.port,
            image=args.image,
        )
        write_redteam_results(results, args.out)
    except ConfigError as exc:
        sys.stderr.write(f"AgentBox redteam error: {exc}\n")
        return 1
    return 0


def _cmd_policy(args: argparse.Namespace) -> int:
    try:
        run_wizard(args.out)
    except (ConfigError, OSError, EOFError, KeyboardInterrupt) as exc:
        sys.stderr.write(f"AgentBox policy generator error: {exc}\n")
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "redteam":
        return _cmd_redteam(args)
    if args.command == "policy":
        return _cmd_policy(args)
    parser.error(f"Unsupported command: {args.command}")
    return 2
