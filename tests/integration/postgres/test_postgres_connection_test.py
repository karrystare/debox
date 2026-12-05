from debox.modules.database.types.postgres.connection_test import (
    FAILED,
    PASSED,
    SKIPPED,
    run_connection_test,
)


def test_scoped_account_passes_every_stage(account):
    report = run_connection_test(account("reader"))

    assert report.ok, [s.as_dict() for s in report.stages]
    statuses = {s.name: s.status for s in report.stages}
    assert statuses == {
        "configuration": PASSED,
        "dns": PASSED,
        "tcp": PASSED,
        "tls": SKIPPED,
        "driver": PASSED,
        "login": PASSED,
        "session": PASSED,
        "round_trip": PASSED,
        "timezone": PASSED,
        "unicode": PASSED,
    }
    session = report.stage("session").details
    assert session["session_user"] == "debox_reader"
    assert session["database"] == "debox"
    assert report.stage("unicode").details["text_round_trip"] is True


def test_wrong_password_fails_at_login_without_leaking_it(account):
    report = run_connection_test(account("reader", password="not-the-password-xyz"))

    failure = report.failure
    assert failure.name == "login"
    assert failure.error.code == "28P01"
    assert failure.error.category == "authentication"
    assert "not-the-password-xyz" not in str([s.as_dict() for s in report.stages])
    assert report.stage("session").status == SKIPPED


def test_unknown_database_is_a_configuration_error(account):
    report = run_connection_test(account("reader", database="no_such_db"))

    assert report.failure.name == "login"
    assert report.failure.error.code == "3D000"
    assert report.failure.error.category == "invalid_input"
    assert report.stage("tcp").status == PASSED


def test_closed_port_fails_at_tcp(account):
    report = run_connection_test(account("reader", port=1, connect_timeout=3))

    assert report.failure.name == "tcp"
    assert report.failure.error.category == "network"
    assert report.stage("login").status == SKIPPED
    assert [s.status for s in report.stages].count(FAILED) == 1
