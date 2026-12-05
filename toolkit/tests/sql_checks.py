"""Checks every DB-API tool shares. A tool's test file imports them and defines its spec.

In tools/<name>/tests/test_<name>.py::

    SPEC = {"env": {...}, "module": "driver", "rules": [(text, code, exit)], "probe": (...)}
    tool, rule = tool_fixtures("<name>", SPEC)
    from sql_checks import test_rules, ...  # pytest collects them in that file
"""

from __future__ import annotations

import sys

import pytest

from tool_checks import SECRET
from tool_harness import Recorder, isolate, load_script, run_json


def tool_fixtures(name: str, spec: dict):
    """The ``tool`` and ``rule`` fixtures the shared checks run on."""
    module = load_script(name)

    @pytest.fixture
    def tool(monkeypatch, tmp_path):
        isolate(monkeypatch, module, tmp_path)
        return name, module, spec

    @pytest.fixture(params=spec["rules"], ids=[r[1] for r in spec["rules"]])
    def rule(request):
        return request.param

    return tool, rule


def test_ok_with_all_probes(tool):
    _, module, spec = tool
    code, data = run_json(module, spec["env"], Recorder(), "--all")
    assert code == 0 and data["error"] is None
    assert data["info"] or data["permissions"]
    assert SECRET not in str(data)


def test_missing_and_placeholder_settings_exit_2(tool):
    _, module, spec = tool
    first_key = next(iter(spec["env"]))
    code, data = run_json(module, {**spec["env"], first_key: ""}, Recorder())
    assert (code, data["error"]["code"]) == (2, "MISSING_SETTING")
    code, data = run_json(module, {**spec["env"], first_key: "<value>"}, Recorder())
    assert (code, data["error"]["code"]) == (2, "PLACEHOLDER_SETTING")


def test_secret_scrubbed_from_driver_errors(tool):
    _, module, spec = tool
    code, data = run_json(module, spec["env"], Recorder(error=RuntimeError(f"boom {SECRET}")))
    assert code == 1 and SECRET not in str(data)


def test_denied_probe_is_not_visible(tool):
    _, module, spec = tool
    fragment, text = spec["probe"]
    answers = {fragment: RuntimeError(text)}
    code, data = run_json(module, spec["env"], Recorder(answers=answers), "--all")
    assert code == 0
    assert "not visible" in [i["status"] for i in data["info"] + data["permissions"]]


def test_missing_driver_exit_4(tool, monkeypatch):
    _, module, spec = tool
    monkeypatch.setitem(sys.modules, spec["module"].split(".")[0], None)
    code, data = run_json(module, spec["env"])
    assert (code, data["error"]["code"]) == (4, "DRIVER_MISSING")


def test_rules(tool, rule):
    _, module, spec = tool
    text, code, exit_code = rule
    got_exit, data = run_json(module, spec["env"], Recorder(error=RuntimeError(text)))
    assert (data["error"]["code"], got_exit) == (code, exit_code)
    assert data["error"]["hint"]


def driver_kwargs(module, env, *argv):
    """The arguments the tool passed to the driver's connect."""
    driver = Recorder()
    code, data = run_json(module, env, driver, *argv)
    assert code == 0, data["error"]
    return driver.calls[0]
