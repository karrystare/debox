"""In-process ``value``: data in and out of a handler that is never persisted."""

from __future__ import annotations

import sqlite3

import pytest

import debox
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.runtime import Handler, Outcome

SENTINEL = "SECRET-ROW-7f3a"


class Echo(Handler):
    """Returns what it was given, plus a sentinel object of its own."""

    name = "t.value"
    safety_tier = "S0"

    def on_handle(self, request):
        return Outcome(value=(request.value, SENTINEL), metrics={"rows": 2})


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "Công Việc home"
    home.mkdir()
    return home


@pytest.fixture
def dispatcher(home):
    with build_dispatcher({"home": str(home)}, adapters=AdapterRegistry([])) as d:
        d.register(Echo.name, Echo, safety_tier="S0")
        yield d


def test_value_round_trip(dispatcher):
    given = object()
    out = dispatcher.dispatch("t.value", {}, value=given)
    assert out.value[0] is given and out.value[1] == SENTINEL
    assert out.result.metrics == {"rows": 2}


def test_value_defaults_to_none(dispatcher):
    assert dispatcher.dispatch("t.value").value == (None, SENTINEL)
    assert debox.run("system.operations").value is None


def test_value_never_persisted(dispatcher, home):
    out = dispatcher.dispatch("t.value", {}, value=SENTINEL + "-in")
    assert SENTINEL not in out.result.to_json() and SENTINEL not in repr(out)
    con = sqlite3.connect(home / "state" / "registry.sqlite")
    try:
        for table in ("runs", "run_events"):
            for row in con.execute(f"SELECT * FROM {table}"):
                assert SENTINEL not in " ".join(str(v) for v in row)
    finally:
        con.close()
