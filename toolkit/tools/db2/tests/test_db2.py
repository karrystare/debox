"""db2 tool tests: the shared DB-API checks and its own settings."""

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
    "env": {"DB2_HOST": "h", "DB2_DATABASE": "d", "DB2_USER": "u", "DB2_PASSWORD": SECRET},
    "module": "ibm_db_dbi",
    "rules": [
        (
            'SQL30082N Security processing failed with reason "24" ("USERNAME AND/OR '
            'PASSWORD INVALID").',
            "AUTH_FAILED",
            3,
        ),
        (
            'SQL30082N Security processing failed with reason "1" ("PASSWORD EXPIRED").',
            "PASSWORD_EXPIRED",
            3,
        ),
        (
            'SQL30082N Security processing failed with reason "19" ("USERID DISABLED or '
            'RESTRICTED").',
            "ACCOUNT_DISABLED",
            3,
        ),
        (
            'SQL1013N The database alias name or database name "X" could not be found.',
            "NO_DATABASE",
            2,
        ),
        ('SQL30081N A communication error has been detected. ... "110"', "TIMEOUT", 1),
        ("SQL30081N A communication error has been detected.", "COMM_ERROR", 1),
        ('SQL1060N User "U" does not have the CONNECT privilege.', "NO_CONNECT", 3),
    ],
    "probe": ("syscat.roleauth", 'SQL0551N "U" does not have the required authorization'),
}
MODULE = load_script("db2")
tool, rule = tool_fixtures("db2", SPEC)


def test_db2_dsn(monkeypatch, tmp_path):
    db2 = MODULE
    isolate(monkeypatch, db2, tmp_path)
    args, _ = driver_kwargs(db2, {**SPEC["env"], "DB2_SSL": "1"})
    assert args[0].startswith("DATABASE=d;HOSTNAME=h;PORT=50000;PROTOCOL=TCPIP;")
    assert "SECURITY=SSL" in args[0] and SECRET not in args[0]
    code, data = run_json(db2, {**SPEC["env"], "DB2_DATABASE": "d;x=1"}, Recorder())
    assert code == 2
