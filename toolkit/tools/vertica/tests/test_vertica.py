"""vertica tool tests: the shared DB-API checks and its own settings."""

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
from tool_harness import isolate, load_script

SPEC = {
    "env": {
        "VERTICA_HOST": "h",
        "VERTICA_DATABASE": "d",
        "VERTICA_USER": "u",
        "VERTICA_PASSWORD": SECRET,
    },
    "module": "vertica_python",
    "rules": [
        (
            "Severity: FATAL, Message: Invalid username or password, Sqlstate: 28000",
            "AUTH_FAILED",
            3,
        ),
        ('Database "x" does not exist', "NO_DATABASE", 2),
        (
            "Failed to establish a connection to the primary server or any backup address.",
            "CANNOT_CONNECT",
            1,
        ),
    ],
    "probe": ("v_catalog.grants", "Permission denied for relation grants"),
}
MODULE = load_script("vertica")
tool, rule = tool_fixtures("vertica", SPEC)


def test_vertica_backup_nodes(monkeypatch, tmp_path):
    vt = MODULE
    isolate(monkeypatch, vt, tmp_path)
    _, kwargs = driver_kwargs(vt, {**SPEC["env"], "VERTICA_HOST": "n1,n2:5434"})
    assert (kwargs["host"], kwargs["port"]) == ("n1", 5433)
    assert kwargs["backup_server_node"] == [("n2", 5434)]
