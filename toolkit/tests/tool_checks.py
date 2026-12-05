"""Small helpers shared by the tool tests in tools/<name>/tests/."""

from __future__ import annotations

import json
import types

from tool_harness import Recorder, isolate, run_json

SECRET = "s3cret#pw x"
NS = types.SimpleNamespace


def items(data, section):
    return {i["name"]: i["value"] for i in data[section]}


def steps(data):
    return {s["name"]: s["detail"] for s in data["steps"]}


def run(module, env, driver, monkeypatch, tmp_path, *argv):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver, *argv)
    assert SECRET not in json.dumps(data)
    return got, data


def run_no_sleep(module, env, driver, monkeypatch, tmp_path, *argv):
    """As run, with the tool's time.sleep made instant (polling tools)."""
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    return run(module, env, driver, monkeypatch, tmp_path, *argv)


def expect(got, data, code, exit_code):
    assert (data["error"]["code"], got) == (code, exit_code), data


def rule_case(module, env, driver, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver)
    assert (data["error"]["code"], got) == (code, exit_code), data
    assert SECRET not in str(data)


def error_rule_case(module, env, driver_factory, text, code, exit_code, monkeypatch, tmp_path):
    """A driver built to fail with ``text`` must give ``code`` and ``exit_code``."""
    rule_case(module, env, driver_factory(RuntimeError(text)), code, exit_code, monkeypatch,
              tmp_path)  # fmt: skip


class Auth(types.SimpleNamespace):
    def __init__(self):
        super().__init__(
            BasicAuthentication=lambda u, p: ("basic", u),
            JWTAuthentication=lambda t: ("jwt",),
            CertificateAuthentication=lambda c, k: ("cert", c, k),
        )


def engine_driver(**kw):
    """A Trino or Presto driver: DB-API calls recorded, auth classes as tuples."""
    return types.SimpleNamespace(dbapi=Recorder(**kw), auth=Auth())
