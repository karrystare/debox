"""`debox` command-line entry point.

Every command is executed through the Dispatcher (project rule): the CLI parses
arguments into an operation name plus params, dispatches, renders, and always shuts
the dispatcher down, including on Ctrl-C and SIGTERM.

Output: by default the operation's report is printed to stdout as JSON and a one-line
status goes to stderr. With ``--json`` the structured ExecutionResult is printed to
stdout instead. The exit code comes from the result (see debox.contracts.ExitCode).
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

from debox import __version__
from debox.contracts import ErrorCategory, ExecutionResult, ExitCode, Issue, Status
from debox.datasets import cli as dataset_cli
from debox.handlers import build_dispatcher
from debox.items import cli as items_cli
from debox.lake import cli as lake_cli
from debox.mapping import cli as mapping_cli
from debox.modules.api import cli as api_cli
from debox.modules.database import cli as db_cli
from debox.modules.files import cli as file_cli
from debox.modules.transfer import cli as transfer_cli
from debox.queries import cli as query_cli
from debox.registry import cli as registry_cli
from debox.runs import cli as runs_cli
from debox.runtime import Dispatcher, DispatchResult
from debox.state import cli as state_cli
from debox.storage import cli as storage_cli
from debox.toolkit import cli as toolkit_cli
from debox.vault import cli as vault_cli
from debox.workbench import cli as workbench_cli

# A subcommand turns parsed args into (operation name, params).
CommandBuilder = Callable[[argparse.Namespace], tuple[str, dict[str, Any]]]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="debox", description="Portable data engineering toolbox.")
    parser.add_argument("--version", action="version", version=f"debox {__version__}")
    parser.add_argument(
        "--json", action="store_true", help="print the structured execution result on stdout"
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="more diagnostics")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    ops = sub.add_parser("operations", help="list supported operations")
    ops.set_defaults(build=lambda args: ("system.operations", {}))

    db_cli.register(sub)
    state_cli.register(sub)
    vault_cli.register(sub)
    registry_cli.register(sub)
    storage_cli.register(sub)
    items_cli.register(sub)
    lake_cli.register(sub)
    lake_cli.register_notebook(sub)
    toolkit_cli.register(sub)
    runs_cli.register(sub)
    query_cli.register(sub)
    mapping_cli.register(sub)
    transfer_cli.register(sub)
    file_cli.register(sub)
    api_cli.register(sub)
    dataset_cli.register(sub)
    workbench_cli.register(sub)

    return parser


def render(outcome: DispatchResult, *, as_json: bool) -> None:
    result = outcome.result
    if as_json:
        print(result.to_json())
    elif outcome.report:
        print(json.dumps(dict(outcome.report), indent=2, default=str))
    for warning in result.warnings:
        print(f"warning: {warning.code}: {warning.message}", file=sys.stderr)
    for error in result.errors:
        print(f"error: {error.code}: {error.message}", file=sys.stderr)
    print(f"{result.tool}: {result.status.value} ({result.duration_ms} ms)", file=sys.stderr)


def _cancelled(operation: str, started_at: datetime, t0: float) -> ExecutionResult:
    # No new Status value (that would change the contract): cancelled is failed + CANCELLED.
    return ExecutionResult(
        tool=operation,
        tool_version=__version__,
        run_id=uuid.uuid4().hex,
        status=Status.FAILED,
        started_at=started_at,
        duration_ms=int((time.monotonic() - t0) * 1000),
        errors=(Issue("CANCELLED", "interrupted by the user", ErrorCategory.EXECUTION),),
    )


def _raise_on_sigterm(signum: int, frame: object) -> None:
    raise SystemExit(128 + signum)


def main(
    argv: Sequence[str] | None = None,
    *,
    dispatcher_factory: Callable[[], Dispatcher] = build_dispatcher,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING - 10 * min(args.verbose, 2),
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    build: CommandBuilder | None = getattr(args, "build", None)
    if build is None:
        parser.print_help(sys.stderr)
        return int(ExitCode.INVALID_INPUT)

    operation, params = build(args)
    started_at, t0 = datetime.now(UTC), time.monotonic()
    previous = signal.signal(signal.SIGTERM, _raise_on_sigterm)
    try:
        with dispatcher_factory() as dispatcher:
            outcome = dispatcher.dispatch(operation, params)
    except KeyboardInterrupt:
        if args.json:
            print(_cancelled(operation, started_at, t0).to_json())
        print("interrupted", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)
    render(outcome, as_json=args.json)
    return int(outcome.result.exit_code)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
