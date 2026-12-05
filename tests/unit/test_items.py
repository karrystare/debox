"""``items.*``: recents from run history, marks, one search and one view over registries;
and evolution: renaming scopes and queries, archive and supersede, without broken links."""

from __future__ import annotations

import pytest
from test_database_handlers import FakeAdapter  # tests/unit is on sys.path

import debox
from debox.contracts import Status
from debox.items import core
from debox.modules.database import AdapterRegistry
from debox.storage import project as projects
from debox.storage.scope import Scope

SQL = "SELECT * FROM orders WHERE day = :day"


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation,
            params,
            settings={"home": str(home)},
            adapters=AdapterRegistry([FakeAdapter()]),
        )

    return run


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report


@pytest.fixture
def stocked(run):
    ok(run("vault.add", name="dev", platform="fake", params={"user": "u"}))
    ok(run("query.save", name="orders", engine="oracle", sql=SQL, description="orders by day"))
    ok(run("storage.create", scope="finance/q3", purpose="quarterly close"))
    ok(run("ws.create", workspace="recon", description="ledger reconciliation"))
    ok(run("storage.ls", scope="finance/q3"))
    ok(run("query.show", name="orders"))
    ok(run("vault.show", name="dev"))
    return run


def test_refs_from_params():
    assert core.refs("storage.run", {"scope": "p", "secrets": ["dev", "prod"]}) == [
        ("profile", "dev"),
        ("profile", "prod"),
        ("scope", "p"),
    ]
    assert core.refs("query.run", {"name": "orders", "profile": "sha256:ab"}) == [
        ("query", "orders")
    ]
    assert core.refs("ws.attach", {"workspace": "w", "dataset": "rates@3"}) == [
        ("dataset", "rates"),
        ("workspace", "w"),
    ]
    assert core.refs("storage.copy_in", {"scope": "p", "source": "rates@2"}) == [
        ("scope", "p"),
        ("dataset", "rates"),
    ]
    assert core.refs("items.get", {"kind": "scope", "name": "x"}) == []


def test_recent_newest_first_with_counts(stocked):
    items = ok(stocked("items.recent"))["items"]
    names = [(i["kind"], i["name"]) for i in items]
    assert names == [
        ("profile", "dev"),
        ("query", "orders"),
        ("scope", "finance/q3"),
        ("workspace", "recon"),
    ]
    scope = next(i for i in items if i["kind"] == "scope")
    assert scope["uses"] == 2 and scope["last_operation"] == "storage.ls"
    only = ok(stocked("items.recent", kind="query"))["items"]
    assert [i["name"] for i in only] == ["orders"]
    ok(stocked("items.get", kind="scope", name="finance/q3"))  # items.* don't count
    assert ok(stocked("items.recent", limit=1))["items"][0]["name"] == "dev"


def test_recent_within_a_scope(stocked):
    # a failed run is still a use: it names the scope and the dataset together
    stocked("file.ingest", scope="finance/q3", path="missing.csv", dataset="q3.rates")
    ok(stocked("storage.create", scope="other"))
    within = ok(stocked("items.recent", scope="finance/q3"))["items"]
    assert [(i["kind"], i["name"]) for i in within] == [("dataset", "q3.rates")]


def test_set_get_and_list_marks(stocked):
    mark = ok(stocked("items.set", kind="query", name="orders", pin=True, category=" Finance  "))
    assert mark == {
        "kind": "query",
        "name": "orders",
        "pinned": True,
        "category": "finance",
        "note": None,
        "archived_at": None,
        "superseded_by": None,
    }
    ok(stocked("items.set", kind="query", name="orders", note="Used for the Q3 close."))
    got = ok(stocked("items.get", kind="query", name="orders"))
    assert got["pinned"] and got["category"] == "finance" and got["note"].startswith("Used")
    assert got["summary"] == "orders by day" and got["engine"] == "oracle"
    assert got["uses"] == 2 and got["last_used"]
    ok(stocked("items.set", kind="scope", name="finance/q3", category="finance"))
    listed = ok(stocked("items.list", category="finance"))
    assert [(i["kind"], i["name"]) for i in listed["items"]] == [
        ("query", "orders"),
        ("scope", "finance/q3"),
    ]
    assert listed["categories"] == ["finance"]
    assert [i["name"] for i in ok(stocked("items.list", pinned=True))["items"]] == ["orders"]
    ok(stocked("items.set", kind="query", name="orders", category=""))
    assert ok(stocked("items.get", kind="query", name="orders"))["category"] is None


def test_set_unknown_item_refused(stocked):
    out = stocked("items.set", kind="dataset", name="nope", pin=True)
    assert out.result.errors[0].code == "ITEM_NOT_FOUND"
    assert stocked("items.set", kind="query", name="orders").result.errors[0].code == (
        "MISSING_PARAMS"
    )
    assert stocked("items.get", kind="thing", name="x").result.errors[0].code == "INVALID_PARAMS"


def test_find_across_registries_and_notes(stocked):
    ok(stocked("items.set", kind="workspace", name="recon", note="bank statements vs ledger"))
    hits = ok(stocked("items.find", text="ledger"))["items"]
    assert [(h["kind"], h["name"]) for h in hits] == [("workspace", "recon")]
    hits = ok(stocked("items.find", text="quarterly"))["items"]
    assert [(h["kind"], h["name"]) for h in hits] == [("scope", "finance/q3")]
    hits = ok(stocked("items.find", text="dev"))["items"]
    assert ("profile", "dev") in [(h["kind"], h["name"]) for h in hits]
    ok(stocked("items.set", kind="query", name="orders", pin=True))
    first = ok(stocked("items.find", text="orders"))["items"][0]
    assert first["name"] == "orders" and first["pinned"]


def test_used_with(stocked):
    stocked("db.extract", platform="fake", profile="dev", dataset="customers", table="T")
    got = ok(stocked("items.get", kind="profile", name="dev"))
    assert got["platform"] == "fake"
    assert {"kind": "dataset", "name": "customers", "runs": 1} in got["used_with"]


def test_empty_home_is_fine(run, home):
    assert ok(run("items.recent"))["items"] == []
    assert ok(run("items.list"))["items"] == []


def test_recent_follows_profile_renames(stocked):
    ok(stocked("vault.rename", name="dev", new_name="dev-oracle"))
    profiles = ok(stocked("items.recent", kind="profile"))["items"]
    # vault.show and vault.rename, both naming "dev" (vault.add ran before history existed)
    assert [(p["name"], p["uses"]) for p in profiles] == [("dev-oracle", 2)]


# -- evolution ---------------------------------------------------------------------------


def test_rename_scope_moves_everything(stocked, home):
    ok(stocked("storage.create", scope="finance/q3/raw"))
    (home / "files/finance/q3/raw/a.csv").write_text("x", encoding="utf-8")
    ok(stocked("items.set", kind="scope", name="finance/q3", pin=True, note="close"))
    ok(stocked("items.set", kind="scope", name="finance/q3/raw", category="inputs"))
    out = ok(stocked("storage.rename", scope="finance/q3", new_name="archive/2026/q3"))
    assert out["renamed"] == {"from": "finance/q3", "to": "archive/2026/q3"}
    assert (home / "files/archive/2026/q3/raw/a.csv").read_text(encoding="utf-8") == "x"
    assert not (home / "files/finance/q3").exists()
    new = Scope(home, "archive/2026/q3").record()
    assert new["purpose"] == "quarterly close"
    assert Scope(home, "archive/2026/q3/raw").record()
    assert not Scope(home, "finance/q3").record_path.exists()
    got = ok(stocked("items.get", kind="scope", name="archive/2026/q3"))
    assert got["pinned"] and got["note"] == "close" and got["renamed_from"] == ["finance/q3"]
    assert got["uses"] >= 2  # storage.ls ran under the old name
    child = ok(stocked("items.get", kind="scope", name="archive/2026/q3/raw"))
    assert child["category"] == "inputs"
    names = [i["name"] for i in ok(stocked("items.recent", kind="scope"))["items"]]
    assert "finance/q3" not in names and "archive/2026/q3" in names


def test_rename_scope_refusals(stocked):
    ok(stocked("storage.create", scope="other"))
    code = lambda out: out.result.errors[0].code  # noqa: E731
    assert code(stocked("storage.rename", scope="finance/q3", new_name="other")) == "FILE_EXISTS"
    assert (
        code(stocked("storage.rename", scope="finance", new_name="finance/q3/x"))
        == "INVALID_PARAMS"
    )
    assert code(stocked("storage.rename", scope="nope", new_name="x")) == "SCOPE_NOT_FOUND"
    ok(stocked("storage.create", scope="proj", kind="project"))
    assert code(stocked("storage.rename", scope="other", new_name="proj/other")) == (
        "INSIDE_PROJECT"
    )


def test_rename_project_moves_state_and_refuses_busy(stocked, home):
    ok(stocked("storage.create", scope="proj", kind="project"))
    state = projects.state_dir(Scope(home, "proj"))
    state.mkdir(parents=True, exist_ok=True)
    (state / "runs.jsonl").write_text("{}\n", encoding="utf-8")
    with projects.run_lock(Scope(home, "proj")):
        out = stocked("storage.rename", scope="proj", new_name="proj2")
        assert out.result.errors[0].code == "PROJECT_BUSY"
    ok(stocked("storage.rename", scope="proj", new_name="work/proj2"))
    moved = projects.state_dir(Scope(home, "work/proj2"))
    assert (moved / "runs.jsonl").exists() and not state.exists()
    assert Scope(home, "work/proj2").kind == "project"


def test_rename_query_keeps_revisions_and_marks(stocked):
    ok(stocked("items.set", kind="query", name="orders", pin=True))
    out = ok(stocked("query.rename", name="orders", new_name="orders.daily"))
    assert out["renamed_from"] == "orders"
    shown = ok(stocked("query.show", name="orders.daily"))
    assert shown["description"] == "orders by day" and "day" in shown["sql"]
    assert stocked("query.show", name="orders").result.errors[0].code == "QUERY_NOT_FOUND"
    assert [q["name"] for q in ok(stocked("query.list", text="orders"))["queries"]] == [
        "orders.daily"
    ]
    got = ok(stocked("items.get", kind="query", name="orders.daily"))
    assert got["pinned"] and got["uses"] >= 1 and got["renamed_from"] == ["orders"]
    ok(stocked("query.save", name="orders", engine="oracle", sql="SELECT 1 FROM dual"))
    clash = stocked("query.rename", name="orders", new_name="orders.daily")
    assert clash.result.errors[0].code == "QUERY_EXISTS"


def test_archive_hides_and_undo_restores(stocked, home):
    ok(stocked("items.archive", kind="scope", name="finance/q3"))
    assert Scope(home, "finance/q3").record()["status"] == "archived"
    names = [i["name"] for i in ok(stocked("items.recent"))["items"]]
    assert "finance/q3" not in names
    assert "finance/q3" in [i["name"] for i in ok(stocked("items.recent", all=True))["items"]]
    assert ok(stocked("items.find", text="quarterly"))["items"] == []
    assert ok(stocked("items.find", text="quarterly", all=True))["items"]
    ok(stocked("storage.ls", scope="finance/q3"))  # still works by name
    ok(stocked("items.archive", kind="profile", name="dev"))
    assert ok(stocked("vault.show", name="dev"))["archived_at"]
    ok(stocked("items.archive", kind="profile", name="dev", undo=True))
    assert ok(stocked("vault.show", name="dev"))["archived_at"] is None
    ok(stocked("items.archive", kind="scope", name="finance/q3", undo=True))
    assert Scope(home, "finance/q3").record()["status"] == "open"
    assert ok(stocked("items.find", text="quarterly"))["items"]


def test_supersede(stocked):
    ok(stocked("query.save", name="orders2", engine="oracle", sql="SELECT 2 FROM dual"))
    out = ok(stocked("items.supersede", kind="query", name="orders", new="orders2"))
    assert out["superseded_by"] == "orders2" and out["archived_at"]
    assert ok(stocked("items.get", kind="query", name="orders2"))["supersedes"] == ["orders"]
    ok(stocked("query.rename", name="orders2", new_name="orders.v2"))
    assert ok(stocked("items.get", kind="query", name="orders"))["superseded_by"] == "orders.v2"
    bad = stocked("items.supersede", kind="query", name="orders", new="nope")
    assert bad.result.errors[0].code == "ITEM_NOT_FOUND"
    same = stocked("items.supersede", kind="query", name="orders", new="orders")
    assert same.result.errors[0].code == "INVALID_PARAMS"


@pytest.mark.parametrize("chain", [["a", "b", "c"]])
def test_rename_chain_resolves_to_newest(stocked, chain):
    ok(stocked("storage.create", scope=chain[0]))
    ok(stocked("storage.ls", scope=chain[0]))
    for old, new in zip(chain, chain[1:], strict=False):
        ok(stocked("storage.rename", scope=old, new_name=new))
    names = [i["name"] for i in ok(stocked("items.recent", kind="scope"))["items"]]
    assert chain[-1] in names and chain[0] not in names and chain[1] not in names


def test_old_name_reused_keeps_its_own_runs(stocked):
    ok(stocked("storage.rename", scope="finance/q3", new_name="finance/q3-old"))
    ok(stocked("storage.create", scope="finance/q3"))
    ok(stocked("storage.ls", scope="finance/q3"))
    scopes = {i["name"]: i["uses"] for i in ok(stocked("items.recent", kind="scope"))["items"]}
    assert scopes["finance/q3"] == 2  # create and ls after the rename
    assert scopes["finance/q3-old"] == 3  # create, ls and the rename itself


# -- review findings ------------------------------------------------------------------------


def test_rename_over_a_stale_mark(stocked):
    ok(stocked("storage.create", scope="x"))
    ok(stocked("items.set", kind="scope", name="x", pin=True))
    ok(stocked("storage.delete", scope="x"))
    ok(stocked("storage.rename", scope="finance/q3", new_name="x"))
    got = ok(stocked("items.get", kind="scope", name="x"))
    assert got["renamed_from"] == ["finance/q3"] and not got["pinned"]  # the stale pin is gone
    ok(stocked("query.save", name="gone", engine="oracle", sql="SELECT 1 FROM dual"))
    ok(stocked("items.set", kind="query", name="gone", pin=True))
    ok(stocked("query.rename", name="orders", new_name="gone2"))
    ok(stocked("items.set", kind="query", name="gone2", note="n"))
    ok(stocked("query.rename", name="gone", new_name="orders"))


def test_failed_move_leaves_nothing_half_done(stocked, home, monkeypatch):
    import os

    ok(stocked("storage.create", scope="finance/q3/raw"))

    def locked(src, dst):
        raise PermissionError("in use")

    monkeypatch.setattr(os, "rename", locked)
    out = stocked("storage.rename", scope="finance/q3", new_name="new/q3")
    assert out.result.errors[0].code == "SCOPE_MOVE_FAILED"
    monkeypatch.undo()
    assert Scope(home, "finance/q3/raw").record_path.exists()
    assert not Scope(home, "new").record_path.exists() and not (home / "files/new/q3").exists()


def test_profile_marks_follow_vault_renames_and_aliases(stocked):
    ok(stocked("items.set", kind="profile", name="dev", pin=True))
    ok(stocked("vault.rename", name="dev", new_name="dev2"))
    assert ok(stocked("items.get", kind="profile", name="dev2"))["pinned"]
    ok(stocked("items.archive", kind="profile", name="dev"))  # the old name is an alias
    assert ok(stocked("items.recent", kind="profile"))["items"] == []


def test_native_archive_hides_too(stocked):
    ok(stocked("storage.mark", scope="finance/q3", status="archived"))
    ok(stocked("vault.archive", name="dev"))
    names = {(i["kind"], i["name"]) for i in ok(stocked("items.recent"))["items"]}
    assert ("scope", "finance/q3") not in names and ("profile", "dev") not in names
    found = {(i["kind"], i["name"]) for i in ok(stocked("items.find", text="dev"))["items"]}
    assert ("profile", "dev") not in found


def test_undo_archive_restores_previous_status(stocked, home):
    ok(stocked("storage.mark", scope="finance/q3", status="done"))
    ok(stocked("items.archive", kind="scope", name="finance/q3"))
    ok(stocked("items.archive", kind="scope", name="finance/q3", undo=True))
    assert Scope(home, "finance/q3").record()["status"] == "done"


def test_workspace_names_stay_inside_home(stocked, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "workspace.toml").write_text('description = "outside"\n', encoding="utf-8")
    out = stocked("items.get", kind="workspace", name=str(outside))
    assert out.result.errors[0].code == "ITEM_NOT_FOUND"


# -- notebook facade -----------------------------------------------------------------------


def test_items_facade_and_display(stocked, home):
    from debox import Items, OperationError, Workspace

    with Items(settings={"home": str(home)}) as items:
        mark = items.set("query", "orders", pin=True, note="<script>alert(1)</script>")
        assert mark["pinned"]
        recent = items.recent(kind="query")
        assert [r["name"] for r in recent] == ["orders"]
        table = recent._repr_html_()
        assert "<table>" in table and "&#9733;" in table
        assert "<script>" not in table and "&lt;script&gt;" in table
        card = items.get("query", "orders")._repr_html_()
        assert "<b>orders</b>" in card and "<script>" not in card
        assert [r["name"] for r in items.find("orders")] == ["orders"]
        assert [r["name"] for r in items.list(pinned=True)] == ["orders"]
        items.archive("query", "orders")
        assert items.recent(kind="query") == [] and items.recent(kind="query", all=True)
        assert items.list()._repr_html_().startswith("<table>")
        with pytest.raises(OperationError, match="ITEM_NOT_FOUND"):
            items.get("query", "nope")
    assert Items(settings={"home": str(home)}).find("zzz-none")._repr_html_() == (
        "<p><em>No items.</em></p>"
    )
    with Workspace("recon", settings={"home": str(home)}) as ws:
        assert ws.items.get("workspace", "recon")["summary"] == "ledger reconciliation"
