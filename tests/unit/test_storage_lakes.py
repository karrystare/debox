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


def test_create_lake_sets_alias_and_lake_toml(run, home):
    import tomllib

    report = ok(run("storage.create", scope="work/2026.q3", kind="lake"))
    assert report["kind"] == "lake" and report["alias"] == "2026_q3"
    created = ok(
        run("storage.create", scope="sales", kind="lake", alias="s", classification="confidential")
    )
    assert created["alias"] == "s"
    assert [s.name for s in scopes.lakes(home)] == ["sales", "work/2026.q3"]
    toml = home / "files" / "sales" / "lake.toml"
    assert tomllib.loads(toml.read_text("utf-8")) == {
        "alias": "s",
        "classification": "confidential",
    }
    ok(run("storage.mark", scope="sales", alias="sales-eu"))
    assert tomllib.loads(toml.read_text("utf-8"))["alias"] == "sales-eu"
    assert Scope(home, "sales").alias == "sales-eu"


def test_kind_is_fixed(run):
    ok(run("storage.create", scope="f"))
    ok(run("storage.create", scope="l", kind="lake"))
    ok(run("storage.create", scope="p", kind="project"))
    for scope in ("f", "l", "p"):
        for kind in ("folder", "lake", "project"):
            assert code(run("storage.mark", scope=scope, kind=kind)) == "KIND_FIXED"
    assert ok(run("storage.show", scope="l"))["kind"] == "lake"


def test_kind_params_belong_to_their_kind(run, home):
    assert code(run("storage.create", scope="a", alias="x")) == "INVALID_PARAMS"
    assert code(run("storage.create", scope="a", kind="lake", python="3.12")) == "INVALID_PARAMS"
    assert code(run("storage.create", scope="a", kind="project", alias="x")) == "INVALID_PARAMS"
    assert not Scope(home, "a").record_path.exists()


def test_lake_nesting_refused(run):
    ok(run("storage.create", scope="proj", kind="project"))
    ok(run("storage.create", scope="lake", kind="lake"))
    assert code(run("storage.create", scope="proj/l", kind="lake")) == "INSIDE_PROJECT"
    assert code(run("storage.create", scope="lake/p", kind="project")) == "INSIDE_PROJECT"
    assert code(run("storage.create", scope="lake/sub")) == "INSIDE_PROJECT"


def test_alias_clash_refused_and_restore_rechecks(run, home):
    ok(run("storage.create", scope="a/sales", kind="lake"))
    assert code(run("storage.create", scope="b/sales", kind="lake")) == "ALIAS_TAKEN"
    assert not Scope(home, "b/sales").record_path.exists()  # no half-made lake left
    trash_id = ok(run("storage.delete", scope="a/sales"))["trash_id"]
    ok(run("storage.create", scope="b/sales", kind="lake"))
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
    assert code(run("storage.mark", scope="duckdb", kind="lake")) == "KIND_FIXED"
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


def test_lake_over_a_folder_with_files_refused(run, home):
    ok(run("storage.create", scope="inbox"))
    ok(run("storage.mkdir", scope="inbox", path="x"))
    (home / "files" / "inbox" / "x" / "user.csv").write_text("1\n")
    assert code(run("storage.create", scope="inbox/x", kind="lake")) == "LAKE_FOLDER_NOT_EMPTY"
    ok(run("storage.mkdir", scope="inbox", path="y"))  # an empty folder may become a lake
    ok(run("storage.create", scope="inbox/y", kind="lake"))


def test_failed_lake_create_leaves_no_lake_toml(run, home):
    ok(run("storage.create", scope="a/sales", kind="lake"))
    assert code(run("storage.create", scope="b/x", kind="lake", alias="sales")) == "ALIAS_TAKEN"
    assert not (home / "files" / "b" / "x" / "lake.toml").exists()


def test_lake_over_a_folder_with_only_os_litter(run, home):
    folder = home / "files" / "l"
    folder.mkdir(parents=True)
    (folder / ".DS_Store").write_bytes(b"x")
    ok(run("storage.create", scope="l", kind="lake"))
