"""``items.*``: recents from run history, marks, one search and one view over registries."""

from __future__ import annotations

import pytest
from test_database_handlers import FakeAdapter  # tests/unit is on sys.path

import debox
from debox.contracts import Status
from debox.items import core
from debox.modules.database import AdapterRegistry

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
