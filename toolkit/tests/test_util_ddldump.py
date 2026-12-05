from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

dd = load_util("ddldump")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(dd, "DEFAULT_ENV", tmp_path / "none")


def sqlite_db(tmp_path):
    path = tmp_path / "app.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, total REAL)")
    con.execute("CREATE INDEX orders_total ON orders (total)")
    con.execute("CREATE VIEW big AS SELECT id FROM orders WHERE total > 100")
    con.execute("CREATE TRIGGER orders_ai AFTER INSERT ON orders BEGIN SELECT 1; END")
    con.close()
    return {"DDLDUMP_URL": f"sqlite:///{path.as_posix()}"}


def test_sqlite_layout_and_all_file_order(tmp_path, capsys):
    out = tmp_path / "ddl"
    code, data, _ = run_util(dd, ["--out", str(out)], sqlite_db(tmp_path), capsys)
    assert code == 0, data
    result = data["result"]
    assert result["counts"] == {"sequence": 0, "table": 1, "index": 1, "view": 1,
                                "routine": 0, "trigger": 1, "grant": 0}  # fmt: skip
    assert "main/table/orders.sql" in result["files"]
    table = (out / "main" / "table" / "orders.sql").read_text(encoding="utf-8")
    assert table.startswith("CREATE TABLE orders") and table.endswith(";\n")
    everything = (out / "main" / "_all.sql").read_text(encoding="utf-8")
    positions = [everything.index(word) for word in
                 ("CREATE TABLE", "CREATE INDEX", "CREATE VIEW", "CREATE TRIGGER")]  # fmt: skip
    assert positions == sorted(positions)
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".ddl-")]


def test_types_filter(tmp_path, capsys):
    out = tmp_path / "ddl"
    code, data, _ = run_util(dd, ["--out", str(out), "--types", "view"], sqlite_db(tmp_path),
                             capsys)  # fmt: skip
    assert code == 0, data
    assert data["result"]["counts"] == {"view": 1}
    assert not (out / "main" / "table").exists()


def test_unknown_type_refused(tmp_path, capsys):
    code, data, _ = run_util(dd, ["--out", str(tmp_path / "o"), "--types", "table,blob"],
                             sqlite_db(tmp_path), capsys)  # fmt: skip
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"


def test_existing_output_needs_force(tmp_path, capsys):
    environ = sqlite_db(tmp_path)
    out = tmp_path / "ddl"
    out.mkdir()
    (out / "old.sql").write_text("x", encoding="utf-8")
    code, data, _ = run_util(dd, ["--out", str(out)], environ, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    assert (out / "old.sql").exists()
    code, data, _ = run_util(dd, ["--out", str(out), "--force"], environ, capsys)
    assert code == 0, data
    assert not (out / "old.sql").exists() and (out / "main" / "_all.sql").exists()


def test_missing_out(tmp_path, capsys):
    code, data, _ = run_util(dd, [], sqlite_db(tmp_path), capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"


def test_empty_schema(tmp_path, capsys):
    path = tmp_path / "empty.db"
    sqlite3.connect(path).close()
    code, data, _ = run_util(dd, ["--out", str(tmp_path / "o")],
                             {"DDLDUMP_URL": f"sqlite:///{path.as_posix()}"}, capsys)  # fmt: skip
    assert code == 2 and data["error"]["code"] == "NO_OBJECTS"


@pytest.mark.parametrize(
    ("name", "expected"),
    [("../a b/c", "a_b_c.sql"), ("..", "_unnamed.sql"), ("PKG$X#1", "PKG$X#1.sql")],
)
def test_file_name_is_safe(name, expected):
    assert dd.file_name(name) == expected


def test_same_file_name_kept_apart(tmp_path):
    items = [{"kind": "table", "name": "a b", "ddl": "1;"},
             {"kind": "table", "name": "a/b", "ddl": "2;"}]  # fmt: skip
    files = dd.write_dump(tmp_path / "o", "s", items)
    assert files == ["s/table/a_b.sql", "s/table/a_b~.sql"]


class Clob:
    def __init__(self, text):
        self.text = text

    def read(self):
        return self.text


class FakeCursor:
    def __init__(self, con):
        self.con, self.rows = con, []

    def execute(self, sql, params=None):
        self.con.log.append((sql, list(params or [])))
        answer = self.con.answer(sql, list(params or []))
        if isinstance(answer, Exception):
            raise answer
        self.rows, self.last = answer, sql

    def fetchall(self):
        if self.last.startswith("BEGIN"):  # like oracledb: a PL/SQL block returns no rows
            raise RuntimeError("DPY-1003: the executed statement does not return rows")
        return self.rows

    def close(self):
        pass


class FakeCon:
    def __init__(self, answer):
        self.answer, self.log, self.rolled_back = answer, [], 0

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.rolled_back += 1

    def close(self):
        pass


def run_fake(monkeypatch, capsys, tmp_path, url, answer, argv=()):
    con = FakeCon(answer)
    monkeypatch.setattr(dd, "connect", lambda target, timeout: con)
    out = tmp_path / "ddl"
    code, data, _ = run_util(
        dd,
        ["--out", str(out), *argv],
        {"DDLDUMP_URL": url, "DDLDUMP_PASSWORD": "pw-" + "x1"},
        capsys,
    )
    return con, out, code, data


def oracle_answer(sql, params):
    if sql.startswith("BEGIN"):
        return []
    if "FROM all_objects" in sql:
        return [("TABLE", "ORDERS"), ("PACKAGE", "BILLING"), ("VIEW", "SECRET_V")]
    if "GET_DEPENDENT_DDL" in sql:
        if params[0] == "ORDERS":
            return [(Clob('GRANT SELECT ON "SALES"."ORDERS" TO "REPORTING";'),)]
        return RuntimeError("ORA-31608: specified object of type OBJECT_GRANT not found")
    if "GET_DDL" in sql:
        if params[1] == "SECRET_V":
            return RuntimeError("ORA-31603: object not found")
        return [(Clob(f'CREATE {params[0]} "SALES"."{params[1]}" ...;'),)]
    raise AssertionError(sql)


def test_oracle_metadata_with_clobs_and_failures(monkeypatch, capsys, tmp_path):
    con, out, code, data = run_fake(monkeypatch, capsys, tmp_path,
                                    "oracle://u@h:1521/svc", oracle_answer,
                                    ["--schema", "sales"])  # fmt: skip
    assert code == 1 and data["error"]["code"] == "SOME_FAILED"
    result = data["result"]
    assert result["schema"] == "SALES"
    assert result["failed"] == [{"kind": "view", "name": "SECRET_V",
                                 "error": "ORA-31603: object not found"}]  # fmt: skip
    assert result["counts"]["table"] == 1 and result["counts"]["routine"] == 1
    assert result["counts"]["grant"] == 1
    package = (out / "SALES" / "routine" / "BILLING.sql").read_text(encoding="utf-8")
    assert package == 'CREATE PACKAGE "SALES"."BILLING" ...;\n'
    assert ("SELECT DBMS_METADATA.GET_DDL(:1, :2, :3) FROM dual",
            ["TABLE", "ORDERS", "SALES"]) in con.log  # fmt: skip
    assert "pw-x1" not in str(data)


def test_mysql_show_create(monkeypatch, capsys, tmp_path):
    def answer(sql, params):
        if "information_schema.tables" in sql:
            return [("orders", "BASE TABLE"), ("v", "VIEW")]
        if "information_schema.routines" in sql:
            return [("calc", "FUNCTION")]
        if "information_schema.triggers" in sql:
            return []
        if sql.startswith("SHOW CREATE TABLE"):
            return [("orders", "CREATE TABLE `orders` (id int)")]
        if sql.startswith("SHOW CREATE VIEW"):
            return [("v", "CREATE VIEW `v` AS select 1", "utf8mb4", "x")]
        if sql.startswith("SHOW CREATE FUNCTION"):
            return [("calc", "", "CREATE FUNCTION `calc`() RETURNS int RETURN 1")]
        raise AssertionError(sql)

    con, out, code, data = run_fake(monkeypatch, capsys, tmp_path, "mysql://u@h/shop", answer,
                                    ["--schema", "shop"])  # fmt: skip
    assert code == 0, data
    assert ("SHOW CREATE TABLE `shop`.`orders`", []) in con.log
    assert (out / "shop" / "view" / "v.sql").read_text(encoding="utf-8").startswith("CREATE VIEW")
    assert (out / "shop" / "routine" / "calc.sql").read_text(encoding="utf-8").endswith("1;\n")


def test_pg_table_rebuild():
    columns = [("orders", "id", "bigint", True, None, "a"),
               ("orders", "note", "text", False, "'x'::text", "")]  # fmt: skip
    constraints = [("orders", "orders_pkey", "PRIMARY KEY (id)")]
    ddl = dd.pg_table("public", "orders", columns, constraints)
    assert ddl.startswith('CREATE TABLE "public"."orders" (')
    assert '"id" bigint GENERATED ALWAYS AS IDENTITY NOT NULL' in ddl
    assert "\"note\" text DEFAULT 'x'::text" in ddl
    assert 'CONSTRAINT "orders_pkey" PRIMARY KEY (id)' in ddl
