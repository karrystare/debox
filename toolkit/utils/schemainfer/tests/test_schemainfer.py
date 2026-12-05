from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

si = load_util("schemainfer")

CSV = (
    "id,customer name,amount,rate,active,joined,seen_at,note,order\n"
    "1,An,1234.50,1.5e3,true,2024-01-05,2024-01-05 10:00:00,,x\n"
    "2,Nguyễn Văn Bình,20.00,2.25,false,2024-02-10,2024-02-10 11:30:00,,y\n"
    "3,Chi,0.75,,true,2024-03-15,2024-03-15 12:45:00,,z\n"
)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(si, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "2024 customers.csv"
    path.write_text(CSV, encoding="utf-8")
    return path


def columns(data):
    return {c["name"]: c for c in data["result"]["columns"]}


def test_types_lengths_and_nulls(sample, capsys):
    code, data, err = run_util(si, [str(sample)], {}, capsys)
    assert code == 0, err
    cols = columns(data)
    assert cols["id"]["kind"] in ("int16", "int32", "int64") and not cols["id"]["nullable"]
    assert (cols["amount"]["kind"], cols["amount"]["precision"], cols["amount"]["scale"]) == (
        "decimal",
        6,
        2,
    )
    assert (
        cols["rate"]["kind"] == "float" and cols["rate"]["nullable"]
    )  # 1.5e3 is not a plain decimal
    assert cols["active"]["kind"] == "boolean"
    assert cols["joined"]["kind"] == "date" and cols["seen_at"]["kind"] == "timestamp"
    assert cols["customer name"]["length"] == 15
    assert cols["note"]["kind"] == "text" and cols["note"]["length"] == 0
    assert any("note" in w for w in data["warnings"])
    assert data["result"]["table"] == "t_2024_customers"


def test_postgres_ddl(sample, capsys):
    code, data, _ = run_util(si, [str(sample), "--table", "stg_customers"], {}, capsys)
    ddl = data["result"]["ddl"]["postgres"]
    assert ddl.startswith("CREATE TABLE stg_customers (")
    assert '"customer name"  varchar(20) NOT NULL' in ddl
    assert "amount           numeric(6,2) NOT NULL" in ddl
    assert '"order"' in ddl and "note             varchar(255)," in ddl


@pytest.mark.parametrize(
    ("dialect", "expected"),
    [
        ("oracle", ['"customer name"  VARCHAR2(20 CHAR) NOT NULL', "NUMBER(6,2)", "NUMBER(1)"]),
        (
            "mssql",
            ["[customer name]  NVARCHAR(20) NOT NULL", "DECIMAL(6,2)", "DATETIME2", "[order]"],
        ),
        ("mysql", ["`customer name`  VARCHAR(20) NOT NULL", "DATETIME(6)", "`order`"]),
        ("spark", ["`customer name`  STRING", "DECIMAL(6,2)", "USING DELTA"]),
    ],
)
def test_other_dialects(sample, dialect, expected, capsys):
    code, data, _ = run_util(si, [str(sample), "--dialect", dialect], {}, capsys)
    assert code == 0
    ddl = data["result"]["ddl"][dialect]
    for part in expected:
        assert part in ddl
    if dialect == "spark":
        assert "NOT NULL" not in ddl


def test_all_dialects_and_long_text(tmp_path, capsys):
    path = tmp_path / "long.csv"
    path.write_text("body\n" + "x" * 5000 + "\n", encoding="utf-8")
    code, data, _ = run_util(si, [str(path), "--dialect", "all"], {}, capsys)
    assert code == 0
    ddl = data["result"]["ddl"]
    assert set(ddl) == set(si.DIALECTS)
    assert (
        "CLOB" in ddl["oracle"]
        and "NVARCHAR(MAX)" in ddl["mssql"]
        and "varchar(5000)" in ddl["postgres"]
    )


def test_parquet_decimal_is_kept(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    path = tmp_path / "d.parquet"
    duckdb.connect().execute(
        "COPY (SELECT CAST(12.345 AS DECIMAL(10,3)) AS price) "
        f"TO '{path.as_posix()}' (FORMAT parquet)"
    )
    code, data, _ = run_util(si, [str(path), "--dialect", "oracle"], {}, capsys)
    assert code == 0 and "NUMBER(10,3)" in data["result"]["ddl"]["oracle"]


def test_sample_rows(sample, capsys):
    code, data, _ = run_util(si, [str(sample), "--sample", "1"], {}, capsys)
    assert code == 0 and data["result"]["rows_sampled"] == 1
