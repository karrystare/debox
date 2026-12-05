"""Type policy and plan building for the PostgreSQL reader, with a fake connection."""

import pytest

from debox.modules.database.types.postgres.extract import (
    CONVERT_KEY,
    LIMIT_BIND,
    OID_KEY,
    PostgresBatchReader,
    map_type,
)

pa = pytest.importorskip("pyarrow")


@pytest.mark.parametrize(
    ("typname", "precision", "scale", "expected"),
    [
        ("int2", None, None, pa.int16()),
        ("int4", None, None, pa.int32()),
        ("int8", None, None, pa.int64()),
        ("numeric", 18, 2, pa.decimal128(18, 2)),
        ("numeric", 10, 0, pa.decimal128(10, 0)),
        ("numeric", 50, 4, pa.decimal256(50, 4)),
        ("float8", None, None, pa.float64()),
        ("bool", None, None, pa.bool_()),
        ("date", None, None, pa.date32()),
        ("timestamp", 3, None, pa.timestamp("us")),
        ("timestamptz", None, None, pa.timestamp("us", tz="UTC")),
        ("bytea", None, None, pa.large_binary()),
        ("text", None, None, pa.large_string()),
        ("jsonb", None, None, pa.large_string()),
        ("uuid", None, None, pa.large_string()),
        ("_int4", None, None, pa.large_string()),
        ("some_enum", None, None, pa.large_string()),
    ],
)
def test_type_map(typname, precision, scale, expected):
    assert map_type(pa, typname, precision, scale) == (expected, None)


def test_unconstrained_numeric_follows_the_number_policy():
    assert map_type(pa, "numeric", None, None) == (pa.decimal128(38, 10), "UNCONSTRAINED_NUMBER")
    assert map_type(pa, "numeric", None, None, number_scale=4)[0] == pa.decimal128(38, 4)
    assert map_type(pa, "numeric", None, None, number_as="double") == (
        pa.float64(),
        "NUMBER_AS_DOUBLE",
    )


class Column:
    def __init__(self, name, type_code, precision=None, scale=None):
        self.name, self.type_code, self.precision, self.scale = name, type_code, precision, scale


TYPES = {
    23: ("int4", "integer"),
    1700: ("numeric", "numeric"),
    1184: ("timestamptz", "timestamp with time zone"),
    3802: ("jsonb", "jsonb"),
}
DESCRIPTION = [
    Column("id", 23),
    Column("amount", 1700, 18, 2),
    Column("total", 1700),
    Column("at", 1184),
    Column("doc", 3802),
]


class FakeResult:
    def __init__(self, description=None, rows=()):
        self.description = description
        self._rows = list(rows)

    def fetchall(self):
        return self._rows


class FakeConnection:
    def __init__(self):
        self.executed = []

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        if "debox_describe" in sql:
            return FakeResult(DESCRIPTION)
        if "FROM pg_type" in sql:
            return FakeResult(rows=[(oid, *TYPES[oid]) for oid in params[0]])
        if "FROM pg_attribute" in sql:
            return FakeResult(
                rows=[
                    ("id", "integer", False),
                    ("amount", "numeric(18,2)", True),
                    ("total", "numeric", True),
                    ("at", "timestamp with time zone", False),
                    ("doc", "jsonb", True),
                ]
            )
        return FakeResult()


def test_table_plan_pushes_the_limit_and_records_types():
    conn = FakeConnection()
    plan = PostgresBatchReader().plan_table(
        conn,
        "Debox_Owner.Accounts",
        columns=None,
        exclude=["DOC"],
        where="amount > %(min)s",
        binds={"min": "10"},
        limit=11,
        options={"call_timeout": 2},
    )
    assert plan.sql == (
        'SELECT "id", "amount", "total", "at" FROM "debox_owner"."accounts" '
        "WHERE (amount > %(min)s) LIMIT %(debox_limit)s"
    )
    assert plan.binds == {"min": "10", LIMIT_BIND: 11}
    assert plan.limit_pushed_down
    assert plan.schema == pa.schema(
        [
            ("id", pa.int32()),
            ("amount", pa.decimal128(18, 2)),
            ("total", pa.decimal128(38, 10)),
            ("at", pa.timestamp("us", tz="UTC")),
        ]
    )
    assert [(c.name, c.native_type, c.nullable) for c in plan.columns] == [
        ("id", "integer", False),
        ("amount", "numeric(18,2)", True),
        ("total", "numeric", True),
        ("at", "timestamp with time zone", False),
    ]
    assert [w.code for w in plan.warnings] == ["UNCONSTRAINED_NUMBER"]
    assert ("SELECT set_config('statement_timeout', %s, false)", ["2000"]) in conn.executed


def test_query_plan_reads_other_types_as_text_and_converts_doubles():
    plan = PostgresBatchReader().plan_query(
        FakeConnection(), "SELECT 1", binds={}, options={"number_as": "double"}
    )
    assert not plan.limit_pushed_down
    fields = {f.name: f for f in plan.fetch_schema}
    assert fields["doc"].type == pa.large_string()
    assert fields["doc"].metadata[OID_KEY] == b"3802"
    assert fields["total"].metadata.get(CONVERT_KEY) == b"float"
    assert CONVERT_KEY not in fields["amount"].metadata
    assert plan.schema.field("total").type == pa.float64()
    assert [c.native_type for c in plan.columns][:2] == ["integer", "numeric(18,2)"]


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"table": "a.b.c"}, "Not a valid object name"),
        ({"binds": {LIMIT_BIND: 1}}, "reserved"),
        ({"columns": ["nope"]}, "No column named"),
        ({"options": {"number_as": "float"}}, "number_as"),
        ({"options": {"call_timeout": -1}}, "call_timeout"),
    ],
)
def test_bad_requests_are_refused(kwargs, message):
    args = {
        "table": "t",
        "columns": None,
        "exclude": [],
        "where": None,
        "binds": {},
        "limit": 1,
        "options": {},
        **kwargs,
    }
    table = args.pop("table")
    with pytest.raises(ValueError, match=message):
        PostgresBatchReader().plan_table(FakeConnection(), table, **args)
