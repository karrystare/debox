import pytest

from debox.modules.database.types.postgres import errors


class FakeError(Exception):
    def __init__(self, message, sqlstate=None):
        super().__init__(message)
        self.sqlstate = sqlstate


@pytest.mark.parametrize(
    ("sqlstate", "category"),
    [
        ("28P01", errors.AUTHENTICATION),
        ("28000", errors.AUTHENTICATION),
        ("42501", errors.PERMISSION),
        ("42P01", errors.PERMISSION),
        ("3F000", errors.PERMISSION),
        ("08006", errors.NETWORK),
        ("08001", errors.NETWORK),
        ("3D000", errors.CONFIGURATION),
        ("42601", errors.CONFIGURATION),
        ("57014", errors.EXECUTION),
        ("22012", errors.EXECUTION),
    ],
)
def test_sqlstates_are_classified(sqlstate, category):
    d = errors.diagnose(FakeError("boom", sqlstate))
    assert (d.code, d.category) == (sqlstate, category)


@pytest.mark.parametrize(
    ("message", "code", "category"),
    [
        (
            'connection failed: connection to server at "127.0.0.1", port 5433 failed: '
            'FATAL:  password authentication failed for user "debox_reader"',
            "28P01",
            errors.AUTHENTICATION,
        ),
        ('connection failed: FATAL:  role "nobody" does not exist', "28000", errors.AUTHENTICATION),
        (
            'connection failed: FATAL:  database "nodb" does not exist',
            "3D000",
            errors.CONFIGURATION,
        ),
        (
            'connection failed: FATAL:  permission denied for database "debox"',
            "42501",
            errors.PERMISSION,
        ),
        (
            "connection failed: could not receive data from server: Connection refused",
            "08001",
            errors.NETWORK,
        ),
        ("connection timeout expired", "08001", errors.NETWORK),
        ("failed to resolve host 'nope.invalid': [Errno 8]", "08001", errors.NETWORK),
        ("server closed the connection unexpectedly", "08006", errors.NETWORK),
    ],
)
def test_connection_failures_without_sqlstate(message, code, category):
    d = errors.diagnose(FakeError(message))
    assert (d.code, d.category) == (code, category)


def test_password_is_scrubbed_and_only_the_first_line_is_kept():
    d = errors.diagnose(
        FakeError("could not connect with hunter2\nsecond line hunter2"), password="hunter2"
    )
    assert d.message == "could not connect with ***"


def test_plain_exceptions():
    assert errors.diagnose(ConnectionRefusedError("refused")).category == errors.NETWORK
    d = errors.diagnose(ValueError("odd"))
    assert (d.code, d.category) == (None, errors.EXECUTION)
