"""The Dispatcher: the single entry point that runs handlers and tracks what is active.

- Handlers are registered by operation name with a factory and created lazily.
- Each handler is initialized once, on first dispatch, and reused until shutdown.
- Every dispatch gets a run ID and is tracked as an active run while it executes.
- Failures become a failed ExecutionResult with a category, never a raw traceback.
- With a ``run_store`` attached, every run is recorded when it starts and when it ends
  (or is interrupted), and handlers' ``context.progress(...)`` reports are recorded,
  at most one per ``PROGRESS_INTERVAL``. A failing store never fails the run.
- ``shutdown()`` stops handlers in reverse start order. Use the dispatcher as a
  context manager so shutdown also happens on errors, KeyboardInterrupt and SystemExit.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, Protocol

from debox.contracts import ErrorCategory, ExecutionResult, Issue, Status, Target
from debox.runtime.handler import (
    Handler,
    HandlerContext,
    HandlerError,
    HandlerState,
    Outcome,
    Request,
)

log = logging.getLogger("debox.dispatcher")

HandlerFactory = Callable[[], Handler]
PROGRESS_INTERVAL = timedelta(seconds=10)


class RunStore(Protocol):
    """Persistent run history (``debox.runs.store.RunStore``)."""

    def started(
        self, request: Request, *, safety_tier: str | None, attempt_of: str | None
    ) -> None: ...

    def progress(self, run_id: str, counters: Mapping[str, int | float]) -> None: ...

    def finished(self, result: ExecutionResult) -> None: ...

    def cancelled(self, run_id: str, reason: str) -> None: ...


@dataclass(frozen=True)
class DispatchResult:
    result: ExecutionResult
    report: Mapping[str, Any]
    value: Any = field(default=None, compare=False, repr=False)  # in-process only


@dataclass(frozen=True)
class HandlerInfo:
    name: str
    state: HandlerState


@dataclass(frozen=True)
class ActiveRun:
    run_id: str
    operation: str
    started_at: datetime


class DispatcherClosedError(RuntimeError):
    """dispatch() was called after shutdown()."""


class Dispatcher:
    def __init__(
        self,
        settings: Mapping[str, Any] | None = None,
        *,
        logger: logging.Logger | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        new_run_id: Callable[[], str] = lambda: uuid.uuid4().hex,
        run_store: RunStore | None = None,
    ) -> None:
        self._settings = MappingProxyType(dict(settings or {}))
        self._logger = logger or logging.getLogger("debox")
        self._clock = clock
        self._new_run_id = new_run_id
        self._lock = threading.RLock()
        self._factories: dict[str, HandlerFactory] = {}
        self._tiers: dict[str, str | None] = {}
        self._handlers: dict[str, Handler] = {}  # insertion order == start order
        self._runs: dict[str, ActiveRun] = {}
        self._run_store = run_store
        self._current: dict[str, str] = {}  # operation -> run_id (a handler runs one at a time)
        self._last_progress: dict[str, datetime] = {}
        self._closed = False

    # -- registry ---------------------------------------------------------------------

    def register(
        self, name: str, factory: HandlerFactory, *, safety_tier: str | None = None
    ) -> None:
        with self._lock:
            if name in self._factories:
                raise ValueError(f"operation already registered: {name}")
            self._factories[name] = factory
            self._tiers[name] = safety_tier

    def register_handler(self, handler_cls: type[Handler]) -> None:
        self.register(handler_cls.name, handler_cls, safety_tier=handler_cls.safety_tier)

    def safety_tier(self, operation: str) -> str | None:
        """The declared safety tier of a registered operation, without starting it."""
        with self._lock:
            return self._tiers.get(operation)

    def operations(self) -> list[str]:
        with self._lock:
            return sorted(self._factories)

    # -- monitoring -------------------------------------------------------------------

    def handlers(self) -> list[HandlerInfo]:
        with self._lock:
            return [HandlerInfo(name, h.state) for name, h in self._handlers.items()]

    def active_runs(self) -> list[ActiveRun]:
        with self._lock:
            return list(self._runs.values())

    @property
    def closed(self) -> bool:
        return self._closed

    # -- dispatch ---------------------------------------------------------------------

    def dispatch(
        self,
        operation: str,
        params: Mapping[str, Any] | None = None,
        *,
        target: Target | None = None,
        attempt_of: str | None = None,
        value: Any = None,
    ) -> DispatchResult:
        """Run ``operation``. ``attempt_of`` links a retry to the run it repeats; ``value``
        is in-process input (e.g. an Arrow table) that is never recorded."""
        run_id = self._new_run_id()
        started_at = self._clock()
        t0 = time.monotonic()
        request = Request(operation, run_id, MappingProxyType(dict(params or {})), target, value)

        def finish(outcome: Outcome, version: str) -> DispatchResult:
            result = ExecutionResult(
                tool=operation,
                tool_version=version,
                run_id=run_id,
                status=outcome.status,
                started_at=started_at,
                duration_ms=int((time.monotonic() - t0) * 1000),
                target=outcome.target or target,
                metrics=dict(outcome.metrics),
                warnings=outcome.warnings,
                errors=outcome.errors,
                artifacts=outcome.artifacts,
                safety_tier=self.safety_tier(operation),
            )
            return DispatchResult(result, MappingProxyType(dict(outcome.report)), outcome.value)

        with self._lock:
            if self._closed:
                raise DispatcherClosedError("dispatcher has been shut down")
            self._runs[run_id] = ActiveRun(run_id, operation, started_at)
        self._record(
            "started", request, safety_tier=self.safety_tier(operation), attempt_of=attempt_of
        )
        try:
            try:
                handler = self._acquire(operation)
            except HandlerError as exc:
                out = finish(_failed(exc.to_issue()), _version_of(self._factories.get(operation)))
                self._record("finished", out.result)
                return out
            with self._lock:
                self._current[operation] = run_id
            try:
                outcome = handler.handle(request)
            except HandlerError as exc:
                outcome = _failed(exc.to_issue())
            except Exception as exc:  # unexpected bug in a handler
                self._logger.debug("unhandled error in %s", operation, exc_info=True)
                outcome = _failed(_unexpected(exc, "handle"))
            out = finish(outcome, handler.version)
            self._record("finished", out.result)
            return out
        except BaseException as exc:  # Ctrl-C, SIGTERM: the run did not finish
            self._record("cancelled", run_id, type(exc).__name__)
            raise
        finally:
            with self._lock:
                self._runs.pop(run_id, None)
                if self._current.get(operation) == run_id:
                    del self._current[operation]
                self._last_progress.pop(run_id, None)

    def _record(self, event: str, *args: Any, **kwargs: Any) -> None:
        if self._run_store is None:
            return
        try:
            getattr(self._run_store, event)(*args, **kwargs)
        except Exception as exc:  # history must never break the run itself
            self._logger.warning("run history: %s failed (%s)", event, type(exc).__name__)
            self._logger.debug("run history failure", exc_info=True)

    def _progress(self, operation: str, counters: Mapping[str, int | float]) -> None:
        now = self._clock()
        with self._lock:
            run_id = self._current.get(operation)
            if run_id is None:
                return
            last = self._last_progress.get(run_id)
            if last is not None and now - last < PROGRESS_INTERVAL:
                return
            self._last_progress[run_id] = now
        self._record("progress", run_id, dict(counters))

    def _acquire(self, operation: str) -> Handler:
        """Return an initialized handler, creating and initializing it on first use."""
        with self._lock:
            handler = self._handlers.get(operation)
            if handler is not None and handler.state is HandlerState.READY:
                return handler
            if handler is not None:
                # BUSY (re-entrant/concurrent use) or a terminal state.
                raise HandlerError(
                    ErrorCategory.EXECUTION,
                    "HANDLER_UNAVAILABLE",
                    f"handler {operation} is {handler.state.value}",
                )
            factory = self._factories.get(operation)
            if factory is None:
                raise HandlerError(
                    ErrorCategory.UNSUPPORTED,
                    "UNKNOWN_OPERATION",
                    f"unknown operation {operation!r}",
                )
            handler = factory()
            self._handlers[operation] = handler
            context = HandlerContext(
                settings=self._settings,
                logger=self._logger.getChild(operation),
                progress=lambda **counters: self._progress(operation, counters),
            )
            try:
                handler.init(context)
            except HandlerError:
                # Drop it so a later dispatch can retry (e.g. after a driver is installed).
                del self._handlers[operation]
                raise
            except Exception as exc:
                del self._handlers[operation]
                self._logger.debug("init failed for %s", operation, exc_info=True)
                issue = _unexpected(exc, "init")
                raise HandlerError(ErrorCategory.EXECUTION, issue.code, issue.message) from exc
            except BaseException:
                del self._handlers[operation]
                raise
            log.debug("started handler %s", operation)
            return handler

    # -- shutdown ---------------------------------------------------------------------

    def shutdown(self) -> list[Issue]:
        """Stop every started handler, newest first. Returns problems; never raises Exception."""
        with self._lock:
            self._closed = True
            handlers = list(reversed(self._handlers.items()))
        problems: list[Issue] = []
        for name, handler in handlers:
            try:
                handler.shutdown()
            except Exception as exc:
                self._logger.debug("shutdown failed for %s", name, exc_info=True)
                problems.append(
                    Issue(
                        "SHUTDOWN_FAILED",
                        f"{name}: {type(exc).__name__} during shutdown",
                        ErrorCategory.EXECUTION,
                    )
                )
        return problems

    def __enter__(self) -> Dispatcher:
        return self

    def __exit__(self, *exc_info: object) -> None:
        for issue in self.shutdown():
            self._logger.warning("%s", issue.message)


def _failed(issue: Issue) -> Outcome:
    return Outcome(status=Status.FAILED, errors=(issue,))


def _unexpected(exc: Exception, phase: str) -> Issue:
    # Only the exception type: messages from drivers can carry DSNs or bind values.
    return Issue(
        "UNHANDLED_EXCEPTION",
        f"{type(exc).__name__} during {phase}",
        ErrorCategory.EXECUTION,
    )


def _version_of(factory: HandlerFactory | None) -> str:
    version = getattr(factory, "version", None)
    if isinstance(version, str):
        return version
    from debox import __version__

    return __version__
