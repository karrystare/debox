"""Lake scopes (kind ``lake``, aliases) and the protected built-in scopes."""

from __future__ import annotations

import pytest

import debox
from debox.contracts import Status
from debox.runtime import HandlerError
from debox.storage import scope as scopes
from debox.storage.scope import Scope


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    return lambda op, **params: debox.run(op, params, settings={"home": str(home)})


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report


def code(out):
    return out.result.errors[0].code


def test_mark_lake_sets_default_alias(run, home):
    ok(run("storage.create", scope="work/2026.q3"))
    report = ok(run("storage.mark", scope="work/2026.q3", kind="lake"))
    assert report["kind"] == "lake" and report["alias"] == "2026_q3"
    created = ok(run("storage.create", scope="sales", kind="lake"))
    assert created["alias"] == "sales"
    assert [s.name for s in scopes.lakes(home)] == ["sales", "work/2026.q3"]
    ok(run("storage.mark", scope="sales", alias="sales-eu"))
    assert Scope(home, "sales").alias == "sales-eu"
    ok(run("storage.mark", scope="sales", kind="folder"))
    assert Scope(home, "sales").alias is None


def test_lake_nesting_refused(run):
    ok(run("storage.create", scope="proj", kind="project"))
    ok(run("storage.create", scope="lake", kind="lake"))
    assert code(run("storage.create", scope="proj/l", kind="lake")) == "INSIDE_PROJECT"
    assert code(run("storage.create", scope="lake/p", kind="project")) == "INSIDE_PROJECT"
    assert code(run("storage.create", scope="lake/sub")) == "INSIDE_PROJECT"
    ok(run("storage.create", scope="top/child"))
    assert code(run("storage.mark", scope="top", kind="lake")) == "PROJECT_NESTING"


def test_alias_clash_refused_and_restore_rechecks(run, home):
    ok(run("storage.create", scope="a/sales", kind="lake"))
    ok(run("storage.create", scope="b/sales"))
    assert code(run("storage.mark", scope="b/sales", kind="lake")) == "ALIAS_TAKEN"
    trash_id = ok(run("storage.delete", scope="a/sales"))["trash_id"]
    ok(run("storage.mark", scope="b/sales", kind="lake"))
    assert code(run("storage.restore", trash_id=trash_id)) == "ALIAS_TAKEN"
    assert not Scope(home, "a/sales").record_path.exists()  # nothing moved back
    ok(run("storage.mark", scope="b/sales", alias="sales_b"))
    ok(run("storage.restore", trash_id=trash_id))
    assert Scope(home, "a/sales").alias == "sales"


def test_bad_alias_refused(run):
    ok(run("storage.create", scope="sales", kind="lake"))
    assert code(run("storage.mark", scope="sales", alias="a.b")) == "INVALID_PARAMS"
    ok(run("storage.create", scope="plain"))
    assert code(run("storage.mark", scope="plain", alias="x")) == "INVALID_PARAMS"


def test_system_scope_created_lazily_and_protected(run, home):
    scope = scopes.system_scope(home, "duckdb")
    assert scope.root.is_dir() and scope.record()["system"] is True
    assert scopes.system_scope(home, "duckdb").name == "duckdb"  # second call: same scope
    assert code(run("storage.delete", scope="duckdb")) == "SYSTEM_SCOPE"
    assert code(run("storage.rename", scope="duckdb", new_name="x")) == "SYSTEM_SCOPE"
    assert code(run("storage.mark", scope="duckdb", kind="lake")) == "SYSTEM_SCOPE"
    (scope.root / "old.txt").write_text("x", encoding="utf-8")
    ok(run("storage.delete", scope="duckdb", path="old.txt"))
    assert not (scope.root / "old.txt").exists()
    ok(run("storage.mark", scope="duckdb", status="done"))  # contents and status are the user's


def test_user_scope_with_system_name_not_taken(run, home):
    ok(run("storage.create", scope="workspace", purpose="mine"))
    with pytest.raises(HandlerError) as caught:
        scopes.system_scope(home, "workspace")
    assert caught.value.code == "SYSTEM_SCOPE_TAKEN"
    record = Scope(home, "workspace").record()
    assert record["purpose"] == "mine" and "system" not in record
