"""Handler base class and lifecycle.

State machine::

    CREATED --init()--> INITIALIZING --ok--> READY <--> BUSY (during handle())
                                     \\--error--> FAILED
    any non-terminal --shutdown()--> STOPPING --> STOPPED   (FAILED if on_shutdown raises)

Subclasses implement ``on_handle`` and optionally ``on_init`` / ``on_shutdown``.
They never call the hooks themselves; ``init``, ``handle`` and ``shutdown`` enforce
the transitions. ``shutdown`` is idempotent and safe to call from any state.
"""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, ClassVar

from debox import __version__
from debox.contracts import Artifact, ErrorCategory, Issue, Status, Target


class HandlerState(StrEnum):
    CREATED = "created"
    INITIALIZING = "initializing"
    READY = "ready"
    BUSY = "busy"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"


TERMINAL_STATES = frozenset({HandlerState.STOPPED, HandlerState.FAILED})


class HandlerError(Exception):
    """An expected failure with a category that maps to an exit code.

    ``message`` must be safe to persist: no credentials, connection strings or bind data.
    """

    def __init__(self, category: ErrorCategory, code: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.code = code
        self.message = message

    def to_issue(self) -> Issue:
        return Issue(self.code, self.message, self.category)


class HandlerStateError(RuntimeError):
    """A lifecycle method was called in a state that does not allow it."""


def _no_progress(**counters: int | float) -> None:
    return None


@dataclass(frozen=True)
class HandlerContext:
    """What a handler receives at init: resolved settings, a logger and a progress hook.

    ``progress(**counters)`` reports how far the current request has got, for example
    ``progress(rows=10_000, bytes=1_234_567)``. The dispatcher records it (throttled) in
    the run history; it is a no-op when no run store is attached.
    """

    settings: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("debox"))
    progress: Callable[..., None] = _no_progress


@dataclass(frozen=True)
class Request:
    operation: str
    run_id: str
    params: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    target: Target | None = None
    # In-process data (e.g. an Arrow table): never persisted, logged or serialized.
    value: Any = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class Outcome:
    """What ``on_handle`` returns. The dispatcher wraps it into an ExecutionResult.

    ``report`` is the operation-specific payload (not part of the result contract).
    """

    status: Status = Status.SUCCESS
    target: Target | None = None
    metrics: Mapping[str, int | float] = field(default_factory=dict)
    warnings: tuple[Issue, ...] = ()
    errors: tuple[Issue, ...] = ()
    artifacts: tuple[Artifact, ...] = ()
    report: Mapping[str, Any] = field(default_factory=dict)
    # In-process data (e.g. an Arrow table): never persisted, logged or serialized.
    value: Any = field(default=None, compare=False, repr=False)


class Handler(ABC):
    """Base class for every operation.

    ``name`` is the stable operation name (``<area>.<operation>``, e.g.
    ``db.connection_test``); the dispatcher registers handlers under it.
    """

    name: ClassVar[str]
    version: ClassVar[str] = __version__
    # Execution safety tier S0-S5 (debox.contracts.SAFETY_TIERS); copied into each result.
    safety_tier: ClassVar[str | None] = None

    def __init__(self) -> None:
        self._state = HandlerState.CREATED
        self._lock = threading.RLock()
        self._context: HandlerContext | None = None
        self.last_error: BaseException | None = None

    # -- observable state -------------------------------------------------------------

    @property
    def state(self) -> HandlerState:
        return self._state

    @property
    def context(self) -> HandlerContext:
        if self._context is None:
            raise HandlerStateError(f"{self.name}: context is only available after init()")
        return self._context

    def _transition(self, allowed: frozenset[HandlerState], new: HandlerState, action: str) -> None:
        if self._state not in allowed:
            raise HandlerStateError(f"{self.name}: cannot {action} while {self._state.value}")
        self._state = new

    # -- lifecycle --------------------------------------------------------------------

    def init(self, context: HandlerContext) -> None:
        """Prepare resources and validate settings. Raise HandlerError to refuse."""
        with self._lock:
            self._transition(frozenset({HandlerState.CREATED}), HandlerState.INITIALIZING, "init")
            self._context = context
            try:
                self.on_init(context)
            except BaseException as exc:
                self._state = HandlerState.FAILED
                self.last_error = exc
                # Release anything on_init acquired before failing.
                self._run_shutdown_hook()
                raise
            self._state = HandlerState.READY

    def handle(self, request: Request) -> Outcome:
        with self._lock:
            self._transition(frozenset({HandlerState.READY}), HandlerState.BUSY, "handle")
        try:
            return self.on_handle(request)
        finally:
            with self._lock:
                if self._state is HandlerState.BUSY:
                    self._state = HandlerState.READY

    def shutdown(self) -> None:
        """Release resources. Idempotent; safe from any state, including after errors."""
        with self._lock:
            if self._state in TERMINAL_STATES:
                return
            if self._state is HandlerState.CREATED:
                self._state = HandlerState.STOPPED
                return
            self._state = HandlerState.STOPPING
            failed = not self._run_shutdown_hook()
            self._state = HandlerState.FAILED if failed else HandlerState.STOPPED
            if failed and self.last_error is not None:
                raise self.last_error

    def _run_shutdown_hook(self) -> bool:
        try:
            self.on_shutdown()
        except Exception as exc:
            self.last_error = exc
            return False
        return True

    # -- hooks for subclasses ---------------------------------------------------------

    def on_init(self, context: HandlerContext) -> None:  # noqa: B027 - optional hook
        """Optional: check settings and drivers, open long-lived resources."""

    @abstractmethod
    def on_handle(self, request: Request) -> Outcome:
        """Do the work for one request."""

    def on_shutdown(self) -> None:  # noqa: B027 - optional hook
        """Optional: close connections and other resources. Must tolerate partial init."""
