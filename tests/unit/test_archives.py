"""Zip and tar containers: listing, unpacking, member reads and hostile archives."""

from __future__ import annotations

import io
import tarfile
import zipfile

import pytest

from debox.contracts import ErrorCategory, Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.modules.files import archive
from debox.storage import StorageProvider, open_scope

pytest.importorskip("duckdb")


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"
    scope = open_scope(home, "inbox", create=True)

    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)}, adapters=AdapterRegistry([]), storage=StorageProvider(home)
        ) as d:
            return d.dispatch(operation, {"scope": "inbox", **params})

    run.path, run.home = scope.path, home
    return run


def make_zip(path, members):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)


def error(out):
    assert out.result.status is Status.FAILED
    return out.result.errors[0].code


def test_list_unpack_and_read_a_member(run):
    inner = io.BytesIO()
    make_zip(inner, {"deep.csv": "x\n1\n"})
    make_zip(
        run.path("Batch 2026.zip"),
        {"data/a.csv": "id,code\n1,001\n", "nested.zip": inner.getvalue()},
    )
    listed = run("file.inspect", path="Batch 2026.zip").report["members"]
    assert [m["name"] for m in listed] == ["data/a.csv", "nested.zip"]
    out = run("file.ingest", path="Batch 2026.zip!/data/a.csv", dataset="a")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["inputs"][0]["path"] == "Batch 2026.zip!/data/a.csv"
    assert run("file.inspect", path="Batch 2026.zip!/data/a.csv").report["sample"] == [
        {"id": 1, "code": "001"}
    ]
    out = run("file.unpack", path="Batch 2026.zip")
    assert out.report == {"scope": "inbox/batch-2026", "files": ["data/a.csv", "nested.zip"]}
    out = run("file.unpack", path="Batch 2026.zip", into="inbox/deep", depth=2)
    assert out.report["files"] == ["data/a.csv", "nested.zip", "nested/deep.csv"]
    assert (
        error(run("file.unpack", path="Batch 2026.zip", into="inbox/deep"))
        == "ARCHIVE_TARGET_EXISTS"
    )


@pytest.mark.parametrize("name", ["../evil.csv", "/abs.csv", "C:/x.csv", "a\\..\\b.csv"])
def test_zip_slip_is_refused(run, name):
    make_zip(run.path("slip.zip"), {"ok.csv": "a\n", name: "pwned"})
    assert error(run("file.unpack", path="slip.zip")) == "ARCHIVE_UNSAFE_PATH"
    assert not (run.home / "files/inbox/slip/ok.csv").exists()
    assert not list(run.home.rglob("evil.csv"))


def test_links_are_refused(run):
    with tarfile.open(run.path("link.tar"), "w") as tar:
        link = tarfile.TarInfo("etc")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc"
        tar.addfile(link)
    assert error(run("file.unpack", path="link.tar")) == "ARCHIVE_UNSAFE_MEMBER"
    info = zipfile.ZipInfo("ln")
    info.external_attr = 0o120777 << 16
    with zipfile.ZipFile(run.path("link.zip"), "w") as z:
        z.writestr(info, "/etc/passwd")
    assert error(run("file.unpack", path="link.zip")) == "ARCHIVE_UNSAFE_MEMBER"


def test_bomb_and_size_limit(run):
    make_zip(run.path("bomb.zip"), {"zeros.bin": b"\0" * (5 << 20)})
    assert error(run("file.unpack", path="bomb.zip")) == "ARCHIVE_BOMB"
    (run.home / "config").mkdir(exist_ok=True)
    (run.home / "config/settings.toml").write_text("[storage]\nmax_unpack_bytes = 10\n")
    make_zip(run.path("big.zip"), {"a.txt": "more than ten bytes"})
    assert error(run("file.unpack", path="big.zip")) == "ARCHIVE_TOO_LARGE"


def test_lying_header_stops_while_streaming(tmp_path):
    path = tmp_path / "liar.zip"
    make_zip(path, {"a.txt": b"x" * 1000})
    with archive.Archive(path) as a:
        (member,) = a.check(a.members())
        liar = archive.Member(member.name, 10, member.compressed, "file")
        with pytest.raises(Exception) as caught:
            a.copy(liar, tmp_path / "out", [1 << 30])
    assert caught.value.code == "ARCHIVE_SIZE_MISMATCH"


def test_encrypted_member_is_unsupported(tmp_path):
    path = tmp_path / "enc.zip"
    make_zip(path, {"a.txt": "x"})
    data = bytearray(path.read_bytes())
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):  # set the encrypted flag bit in both headers
        at = data.find(sig)
        flag = at + (6 if sig == b"PK\x03\x04" else 8)
        data[flag] |= 1
    path.write_bytes(bytes(data))
    with archive.Archive(path) as a, pytest.raises(Exception) as caught:
        a.check(a.members())
    assert (caught.value.code, caught.value.category) == (
        "ARCHIVE_ENCRYPTED",
        ErrorCategory.UNSUPPORTED,
    )
