"""Presto tool tests."""

from __future__ import annotations

import pytest

from tool_checks import SECRET, engine_driver
from tool_harness import isolate, load_script, run_json

presto = load_script("presto")


@pytest.mark.parametrize(("module", "prefix"), [(presto, "PRESTO")])
def test_engine_ok_and_password_needs_https(module, prefix, monkeypatch, tmp_path):
    isolate(monkeypatch, module, tmp_path)
    env = {f"{prefix}_HOST": "h", f"{prefix}_USER": "u", f"{prefix}_CATALOG": "hive"}
    driver = engine_driver()
    code, data = run_json(module, env, driver, "--all")
    assert code == 0 and driver.dbapi.calls[0][1]["catalog"] == "hive"
    env |= {f"{prefix}_AUTH": "password", f"{prefix}_PASSWORD": SECRET}
    assert run_json(module, env, engine_driver())[1]["error"]["code"] == "NEEDS_HTTPS"
    env[f"{prefix}_HTTPS"] = "1"
    driver = engine_driver()
    code, data = run_json(module, env, driver)
    kwargs = driver.dbapi.calls[0][1]
    assert code == 0 and kwargs["auth"] == ("basic", "u") and kwargs["port"] == 443


def test_presto_has_no_jwt(monkeypatch, tmp_path):
    isolate(monkeypatch, presto, tmp_path)
    env = {"PRESTO_HOST": "h", "PRESTO_USER": "u", "PRESTO_AUTH": "jwt"}
    assert run_json(presto, env, engine_driver())[1]["error"]["code"] == "BAD_SETTING"
