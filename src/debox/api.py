"""Library entry points for notebooks and scripts.

Every operation runs through a handler and the Dispatcher, also when called from
Python, so lifecycle (init, shutdown, state tracking) is automatic. Do not
instantiate handlers directly outside unit tests.

    import debox
    out = debox.run("system.operations")          # one-shot: init, run, shutdown

    with debox.session(settings) as d:            # reuse handlers across calls
        d.dispatch("db.connection_test", {"platform": "oracle", "profile": "dev"})

Database adapters are injected: pass ``adapters=AdapterRegistry([...])`` to use your
own (or a fake in tests) instead of the built-in ones.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from debox.contracts import Target
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.runtime import Dispatcher, DispatchResult


def session(
    settings: Mapping[str, Any] | None = None, *, adapters: AdapterRegistry | None = None
) -> Dispatcher:
    """A dispatcher with every built-in operation registered. Use it in a ``with`` block."""
    return build_dispatcher(settings, adapters=adapters)


def run(
    operation: str,
    params: Mapping[str, Any] | None = None,
    *,
    target: Target | None = None,
    settings: Mapping[str, Any] | None = None,
    adapters: AdapterRegistry | None = None,
    value: Any = None,
) -> DispatchResult:
    """Run one operation with a fresh dispatcher and shut it down afterwards. ``value`` is
    in-process input (e.g. an Arrow table); the result's ``value`` is in-process output."""
    with build_dispatcher(settings, adapters=adapters) as dispatcher:
        return dispatcher.dispatch(operation, params, target=target, value=value)
