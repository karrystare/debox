"""hana tool tests: the shared DB-API checks and its own settings."""

from __future__ import annotations

from sql_checks import (  # noqa: F401 (pytest collects the shared checks here)
    driver_kwargs,
    test_denied_probe_is_not_visible,
    test_missing_and_placeholder_settings_exit_2,
    test_missing_driver_exit_4,
    test_ok_with_all_probes,
    test_rules,
    test_secret_scrubbed_from_driver_errors,
    tool_fixtures,
)
from tool_checks import SECRET
from tool_harness import Recorder, isolate, load_script, run_json

SPEC = {
    "env": {"HANA_HOST": "h", "HANA_PORT": "30015", "HANA_USER": "u", "HANA_PASSWORD": SECRET},
    "module": "hdbcli.dbapi",
    "rules": [
        ("(10, 'authentication failed')", "AUTH_FAILED", 3),
        ("(414, 'user is locked; try again later')", "ACCOUNT_LOCKED", 3),
        (
            "(-10709, 'Connection failed (RTE:[89006] System call connect failed)')",
            "CANNOT_CONNECT",
            1,
        ),
        ("only secure connections are allowed", "NEEDS_TLS", 2),
    ],
    "probe": ("granted_roles", "(258, 'insufficient privilege: Not authorized')"),
}
MODULE = load_script("hana")
tool, rule = tool_fixtures("hana", SPEC)


def test_hana_tls_settings(monkeypatch, tmp_path):
    hana = MODULE
    isolate(monkeypatch, hana, tmp_path)
    env = {**SPEC["env"], "HANA_ENCRYPT": "1", "HANA_VALIDATE_CERT": "0"}
    driver = Recorder()
    code, data = run_json(hana, env, driver)
    kwargs = driver.calls[0][1]
    assert (kwargs["encrypt"], kwargs["sslValidateCertificate"]) == ("true", "false")
    assert data["warnings"]
