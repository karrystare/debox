"""``storage.copy_in``: verified copies into a project, receipts, git exclude, refresh."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import uuid

import pytest

import debox
from debox.contracts import ColumnSchema, SourceReference, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer
from debox.modules.database import AdapterRegistry

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )

    return run


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report


def publish(home, dataset="rates", rows=3):
    writer = DatasetWriter(home, dataset, "run" + uuid.uuid4().hex[:8])
    pq.write_table(pa.table({"x": list(range(rows))}), writer.staging / "part-0000.parquet")
    _, final = writer.publish(
        row_count=rows,
        columns=(ColumnSchema("x", "int64", "NUMBER(10)"),),
        source=SourceReference(query_hash="q"),
        tool="test",
    )
    DatasetIndexer(home).index(None, final)


@pytest.fixture
def project(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    return home / "files" / "p"


def test_copy_dataset_into_project_with_receipt(run, home, project):
    publish(home)
    report = ok(run("storage.copy_in", scope="p", source="rates"))
    assert report["to"] == "inputs/rates" and report["version"] == 1
    assert (project / "inputs" / "rates" / "part-0000.parquet").exists()
    assert report["files"] == ["inputs/rates/part-0000.parquet"]
    assert not list(project.glob("inputs/*.partial-*"))
    receipt = (home / "state" / "projects" / "p" / "receipts.jsonl").read_text()
    assert '"dataset": "rates"' in receipt
    status = ok(run("storage.status", scope="p"))
    assert "inputs/rates/part-0000.parquet" not in status["unknown_origin"]


def test_copy_in_adds_git_exclude(run, home, project):
    publish(home)
    ok(run("storage.copy_in", scope="p", source="rates"))
    ok(run("storage.copy_in", scope="p", source="rates", to="inputs/again"))
    exclude = (project / ".git" / "info" / "exclude").read_text().splitlines()
    assert exclude.count("/inputs/rates") == 1 and "/inputs/again" in exclude
    porcelain = subprocess.run(
        ["git", "-C", str(project), "status", "--porcelain"], capture_output=True, text=True
    ).stdout
    assert "inputs" not in porcelain


def test_copy_in_creates_exclude_when_info_dir_missing(run, home, project):
    publish(home)
    shutil.rmtree(project / ".git" / "info", ignore_errors=True)
    ok(run("storage.copy_in", scope="p", source="rates"))
    assert "/inputs/rates" in (project / ".git" / "info" / "exclude").read_text()


def test_copy_in_warns_without_git_repo(run, home, project):
    publish(home)
    # git's object files are read-only, which Windows won't delete without a chmod
    shutil.rmtree(project / ".git", onexc=lambda f, p, e: (os.chmod(p, stat.S_IWRITE), f(p)))
    out = run("storage.copy_in", scope="p", source="rates")
    assert out.result.status is Status.SUCCESS
    assert [w.code for w in out.result.warnings] == ["NOT_EXCLUDED"]
    assert not (project / ".git").exists()  # never a fake repo


def test_confidential_into_remote_project_refused(run, home, project):
    publish(home)
    ok(run("dataset.annotate", dataset="rates", classification="confidential"))
    subprocess.run(
        ["git", "-C", str(project), "remote", "add", "origin", "https://example.com/r.git"],
        check=True,
    )
    out = run("storage.copy_in", scope="p", source="rates")
    assert out.result.errors[0].code == "CLASSIFICATION_BLOCKED"
    ok(run("storage.copy_in", scope="p", source="rates", allow_classification=True))


def test_copy_in_refuses_existing_without_replace(run, home, project):
    publish(home)
    ok(run("storage.copy_in", scope="p", source="rates"))
    out = run("storage.copy_in", scope="p", source="rates")
    assert out.result.errors[0].code == "FILE_EXISTS"
    ok(run("storage.copy_in", scope="p", source="rates", replace=True))


def test_copy_file_from_folder_scope(run, home, project):
    ok(run("storage.create", scope="downloads"))
    (home / "files" / "downloads" / "rates.csv").write_text("a,b\n")
    report = ok(run("storage.copy_in", scope="p", source="downloads:rates.csv"))
    assert report["files"] == ["inputs/rates.csv"] and report["kind"] == "file"
    assert (project / "inputs" / "rates.csv").read_text() == "a,b\n"


def test_refresh_recopies_newer_version(run, home, project):
    publish(home, rows=3)
    ok(run("storage.copy_in", scope="p", source="rates"))
    publish(home, rows=5)
    stale = ok(run("storage.status", scope="p"))["stale_inputs"]
    assert [(s["to"], s["have"], s["newest"]) for s in stale] == [("inputs/rates", 1, 2)]
    refreshed = ok(run("storage.copy_in", scope="p", refresh=True))["refreshed"]
    assert len(refreshed) == 1
    table = pq.read_table(project / "inputs" / "rates" / "part-0000.parquet")
    assert table.num_rows == 5
    assert ok(run("storage.status", scope="p"))["stale_inputs"] == []


def test_copy_in_only_into_projects(run, home):
    ok(run("storage.create", scope="f"))
    out = run("storage.copy_in", scope="f", source="rates")
    assert out.result.errors[0].code == "NOT_A_PROJECT"


def test_classification_through_child_scope(run, home, project):
    ok(run("storage.create", scope="downloads", classification="internal"))
    ok(run("storage.create", scope="downloads/bank", classification="restricted"))
    (home / "files" / "downloads" / "bank" / "s.csv").write_text("x\n")
    subprocess.run(
        ["git", "-C", str(project), "remote", "add", "origin", "https://example.com/r.git"],
        check=True,
    )
    out = run("storage.copy_in", scope="p", source="downloads:bank")
    assert out.result.errors[0].code == "CLASSIFICATION_BLOCKED"


def test_copy_from_folder_holding_a_project_refused(run, home, project):
    ok(run("storage.create", scope="work/q", kind="project"))
    out = run("storage.copy_in", scope="p", source="work:")
    assert out.result.errors[0].code == "INVALID_PARAMS"


def test_folder_copy_skips_venv_and_git(run, home, project):
    ok(run("storage.create", scope="drop"))
    base = home / "files" / "drop" / "pkg"
    (base / ".venv").mkdir(parents=True)
    (base / ".venv" / "x").write_text("v")
    (base / "data.csv").write_text("d")
    report = ok(run("storage.copy_in", scope="p", source="drop:pkg"))
    assert report["files"] == ["inputs/pkg/data.csv"]


def test_exclude_escapes_glob_characters(run, home, project):
    ok(run("storage.create", scope="drop"))
    (home / "files" / "drop" / "rep[1].csv").write_text("x\n")
    ok(run("storage.copy_in", scope="p", source="drop:rep[1].csv", to="inputs/rep[1].csv"))
    porcelain = subprocess.run(
        ["git", "-C", str(project), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
    ).stdout
    assert "rep" not in porcelain


def test_failed_single_file_copy_leaves_nothing(tmp_path):
    from debox.runtime import HandlerError
    from debox.storage.project import copy_verified

    source = tmp_path / "s.csv"
    source.write_text("x")
    target = tmp_path / "p" / "inputs" / "s.csv"
    with pytest.raises(HandlerError) as exc:
        copy_verified(
            [(source, "", "0" * 64)], target, target.with_name("s.csv.partial-1"), replace=False
        )
    assert exc.value.code == "INTEGRITY_FAILED"
    assert not target.exists() and list((tmp_path / "p" / "inputs").iterdir()) == []


def test_replace_swaps_without_leftovers(run, home, project):
    publish(home)
    ok(run("storage.copy_in", scope="p", source="rates"))
    ok(run("storage.copy_in", scope="p", source="rates", replace=True))
    assert sorted(p.name for p in (project / "inputs").iterdir()) == ["rates"]


def test_show_lists_came_from(run, home, project):
    publish(home)
    ok(run("storage.copy_in", scope="p", source="rates"))
    came = ok(run("storage.show", scope="p"))["came_from"]
    assert [(c["to"], c["dataset"], c["version"]) for c in came] == [("inputs/rates", "rates", 1)]
