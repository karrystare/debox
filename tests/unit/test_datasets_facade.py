"""``debox.Datasets`` and ``notebook.open``."""

from __future__ import annotations

import json

import pytest

pa = pytest.importorskip("pyarrow")
pytest.importorskip("deltalake")

from test_lake import ok, orders  # noqa: E402

import debox  # noqa: E402
from debox import Datasets, OperationError  # noqa: E402
from debox.lake.notebook import strip_if_classified  # noqa: E402
from debox.storage.scope import Scope  # noqa: E402


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def ds(home):
    ok(
        debox.run(
            "storage.create",
            {"scope": "work/sales", "kind": "lake", "purpose": "<script>x</script>"},
            settings={"home": str(home)},
        )
    )
    with Datasets(settings={"home": str(home)}) as ds:
        yield ds


def test_datasets_round_trip(ds):
    written = ds.write("sales.orders", orders(2))
    assert written["version"] == 0 and written["rows"] == 2
    assert ds.read("sales.orders").select(["id", "amt", "ts", "note"]).equals(orders(2))
    t = ds.sql("SELECT id, amt FROM sales.orders ORDER BY id")
    assert t.schema.field("amt").type == pa.decimal128(18, 2) and t.num_rows == 2
    ds.write("sales.orders_clean", t, mode="overwrite")
    assert ds.read("sales.orders_clean").num_rows == 2  # seen in the same session at once
    assert [c["version"] for c in ds.history("sales.orders")] == [0]
    assert ds.describe("sales.orders")["columns"][0]["name"] == "id"
    assert sorted(ds.refresh()) == ["sales.orders", "sales.orders_clean"]


def test_datasets_display_escapes(ds):
    ds.write("sales.orders", orders(1))
    html = ds.tables()._repr_html_()
    assert "sales.orders" in html and "<script>" not in html and "&lt;script&gt;" in html


def test_failure_raises_operation_error(ds):
    with pytest.raises(OperationError, match="LAKE_NOT_FOUND"):
        ds.read("nope.t")


def test_notebook_config_no_start(home):
    out = ok(debox.run("notebook.open", {"start": False}, settings={"home": str(home)}))
    config = json.loads((home / "state/notebook/jupyter_server_config.json").read_text("utf-8"))
    assert config["ServerApp"]["root_dir"] == str(home / "files" / "workspace")
    assert out.report["root"] == str(home / "files" / "workspace")
    assert Scope(home, "workspace").record()["system"] is True


def _notebook():
    return {
        "type": "notebook",
        "content": {"cells": [{"cell_type": "code", "execution_count": 3, "outputs": [{"x": 1}]}]},
    }


def test_strip_hook_threshold(home, monkeypatch):
    from debox.storage.scope import system_scope

    monkeypatch.setenv("DEBOX_HOME", str(home))
    system_scope(home, "workspace")  # built in as internal
    model = _notebook()
    strip_if_classified(model)
    assert model["content"]["cells"][0] == {
        "cell_type": "code",
        "execution_count": None,
        "outputs": [],
    }
    Scope(home, "workspace").set_classification("public")
    model = _notebook()
    strip_if_classified(model)
    assert model["content"]["cells"][0]["outputs"] == [{"x": 1}]
    assert model["content"]["cells"][0]["execution_count"] is None


def test_wait_ctrl_c_stops_the_server_group(home, monkeypatch):
    """--wait: the server gets its own process group, so Ctrl-C reaches debox only, which
    then stops the whole tree (SIGTERM first: kernels shut down cleanly)."""
    import importlib.util

    from debox.lake import notebook
    from debox.storage import project

    seen, killed = {}, []

    class Server:
        pid = 4242

        def wait(self):
            raise KeyboardInterrupt

    def popen(argv, **kwargs):
        seen.update(kwargs)
        return Server()

    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda n, *a: object() if n == "jupyterlab" else real_find_spec(n, *a),
    )
    monkeypatch.setattr(notebook.subprocess, "Popen", popen)
    monkeypatch.setattr(project, "kill_tree", killed.append)
    with pytest.raises(KeyboardInterrupt):
        debox.run("notebook.open", {"wait": True}, settings={"home": str(home)})
    assert len(killed) == 1 and isinstance(killed[0], Server)
    assert seen.get("start_new_session") or seen.get("creationflags")
