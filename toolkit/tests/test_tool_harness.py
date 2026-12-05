"""The shared fakes in tool_harness.py."""

from __future__ import annotations

import types

from tool_harness import FakeConnection, Recorder


def test_fake_connection_closes():
    conn = FakeConnection()
    conn.close()
    assert conn.closed


def test_recorder_is_a_namespace_not_a_module():
    assert isinstance(Recorder(), types.SimpleNamespace)
