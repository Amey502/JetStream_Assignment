"""Allow invocation via `python3 -m agentbox`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
