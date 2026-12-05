"""Lakes change only through Datasets: every storage write path into a lake is refused,
lake.drop removes a table (restorable), and lake.check reports what isn't a table."""

from __future__ import annotations

import pytest

pa = pytest.importorskip("pyarrow")
pytest.importorskip("deltalake")

from test_lake import ok, orders  # noqa: E402

import debox  # noqa: E402
from debox.contracts import Status  # noqa: E402
from debox.runtime import HandlerError  # noqa: E402
from debox.storage.scope import Scope  # noqa: E402


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def call(op, value=None, **params):
        return debox.run(op, params, settings={"home": str(home)}, value=value)

    ok(call("storage.create", scope="work/sales", kind="lake"))
    ok(call("lake.write", table="sales.orders", value=orders(2)))
    ok(call("storage.create", scope="inbox"))
    (home / "files" / "inbox" / "a.csv").write_text("x\n", encoding="utf-8")
    return call


def code(out):
    assert out.result.status is Status.FAILED, out.report
    return out.result.errors[0].code


def test_storage_writes_into_a_lake_refused(run, home):
    lake = home / "files" / "work" / "sales"
    assert code(run("storage.mkdir", scope="work/sales", path="x")) == "LAKE_READ_ONLY"
    assert code(run("storage.move", scope="inbox", path="a.csv", to_scope="work/sales",
                    to_path="a.csv")) == "LAKE_READ_ONLY"  # fmt: skip
    assert code(run("storage.move", scope="work/sales", path="orders", to_scope="inbox",
                    to_path="orders")) == "LAKE_READ_ONLY"  # fmt: skip
    assert code(run("storage.delete", scope="work/sales", path="orders")) == "LAKE_READ_ONLY"
    with pytest.raises(HandlerError) as caught:
        Scope(home, "work/sales").path("fetched.csv")  # what fetch, api and load use
    assert caught.value.code == "LAKE_READ_ONLY"
    assert sorted(p.name for p in lake.iterdir()) == ["lake.toml", "orders"]


def test_sqlite_path_into_a_lake_refused(home, run):
    from debox.connectors import scope_file

    with pytest.raises(HandlerError) as caught:
        scope_file({"home": str(home)}, "scope:work/sales/x.sqlite")
    assert caught.value.code == "LAKE_READ_ONLY"


def test_unpack_into_a_lake_refused(run, home):
    import zipfile

    with zipfile.ZipFile(home / "files" / "inbox" / "a.zip", "w") as z:
        z.writestr("b.csv", "1\n")
    out = run("file.unpack", scope="inbox", path="a.zip", into="work/sales")
    assert code(out) == "LAKE_READ_ONLY"
    assert not (home / "files" / "work" / "sales" / "b.csv").exists()


def test_whole_lake_delete_and_rename_still_work(run, home):
    ok(run("storage.rename", scope="work/sales", new_name="work/sales2"))
    ok(run("storage.delete", scope="work/sales2"))


def test_drop_then_restore(run, home):
    out = ok(run("lake.drop", table="sales.orders"))
    assert not (home / "files" / "work" / "sales" / "orders").exists()
    assert ok(run("lake.tables")).report["tables"] == []
    ok(run("storage.restore", trash_id=out.report["trash_id"]))
    assert ok(run("lake.read", table="sales.orders")).value.num_rows == 2


def test_drop_seen_by_the_session(home, run):
    from debox import Datasets

    with Datasets(settings={"home": str(home)}) as ds:
        assert ds.sql("SELECT count(*) AS n FROM sales.orders").to_pylist() == [{"n": 2}]
        ds.drop("sales.orders")
        with pytest.raises(debox.OperationError, match="SQL_ERROR"):
            ds.sql("SELECT * FROM sales.orders")


def test_check_reports_what_is_not_a_table(run, home):
    lake = home / "files" / "work" / "sales"
    (lake / "notes.txt").write_text("x", encoding="utf-8")
    (lake / "empty").mkdir()
    (lake / "broken" / "_delta_log").mkdir(parents=True)
    (lake / "Bad Name" / "_delta_log").mkdir(parents=True)
    (lake / "lake.toml").write_text('alias = "other"\n', encoding="utf-8")
    out = ok(run("lake.check"))
    codes = sorted(w.code for w in out.result.warnings)
    assert codes == ["BAD_TABLE", "BAD_TABLE_NAME", "LAKE_TOML_DRIFT", "STRAY_ENTRY", "STRAY_ENTRY"]
    assert out.report["lakes"] == [
        {"lake": "sales", "scope": "work/sales", "tables": 1, "issues": 5}
    ]


def test_check_clean_lake(run):
    out = ok(run("lake.check", lake="sales"))
    assert out.result.warnings == () and out.report["lakes"][0]["issues"] == 0


def test_cli_drop_and_check(run, home, monkeypatch, capsys):
    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    assert main(["lake", "check"]) == 0
    assert main(["lake", "drop", "sales.orders"]) == 0
    assert "trash" in capsys.readouterr().out
