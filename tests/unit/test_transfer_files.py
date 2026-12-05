"""``transfer.*`` and ``file.*`` through the Dispatcher, with a fake transport and reader."""

from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from debox.contracts import DatasetManifest, Status, Target
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import PASSED, ConnectionReport, Stage
from debox.modules.files import FormatRegistry
from debox.modules.transfer import RemoteEntry, TransportAdapter, TransportRegistry
from debox.storage import StorageProvider

pa = pytest.importorskip("pyarrow")
pytest.importorskip("pyarrow.parquet")


@dataclass
class Settings:
    host: str
    profile: str | None = None

    def target(self):
        return {"host": self.host}

    def result_target(self):
        return Target(platform="fake-sftp", profile=self.profile, name=self.host)


class Remote:
    """Files on the fake server: name -> bytes. ``short`` names arrive truncated."""

    def __init__(self):
        self.files = {"in/a.txt": b"1\n2\n", "in/b.txt": b"3\n", "in/skip.dat": b"x"}
        self.short: set[str] = set()
        self.closed = 0

    def list(self, session, location, pattern):
        import fnmatch

        return [
            RemoteEntry(
                id=f"id:{n}", name=n.split("/", 1)[1], size=len(b), modified="2026-12-01T00:00:00Z"
            )
            for n, b in self.files.items()
            if n.startswith((location or "") + "/") and fnmatch.fnmatch(n, f"*{pattern or '*'}")
        ]

    def fetch(self, session, entry, dest, *, resume):
        data = self.files[f"in/{entry.name}"]
        dest.write_bytes(data[:-1] if entry.name in self.short else data)


class Session:
    def __init__(self, remote):
        self.remote = remote

    def close(self):
        self.remote.closed += 1


class Probe:
    def run(self, settings):
        return ConnectionReport([Stage("login", PASSED, 1.0)])


class FakeTransport(TransportAdapter):
    platform = "fake-sftp"
    connection_params = frozenset({"host", "profile"})

    def __init__(self, remote):
        self.remote = remote
        self.connection_probe = Probe()
        self.lister = remote
        self.fetcher = remote

    def check_driver(self):
        pass

    def resolve_settings(self, params, *, secret=None, prompt=True):
        return Settings(params["host"], params.get("profile"))

    def connect(self, settings):
        return Session(self.remote)

    def diagnose(self, exc, settings=None):
        return Diagnosis("FAKE", "unknown", type(exc).__name__, None)


class LinesReader:
    """One integer per line, column ``n``."""

    name = "lines"
    extensions = (".txt",)
    options = frozenset({"column"})

    def sniff(self, path):
        return 0.0

    def describe(self, path, options, warn):
        return {"columns": [{"name": options.get("column", "n"), "type": "int64"}]}

    def batches(self, path, options, size, warn):
        values = [int(x) for x in path.read_text().split()]
        yield pa.record_batch({options.get("column", "n"): pa.array(values, pa.int64())})


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"
    remote = Remote()

    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)},
            adapters=AdapterRegistry([]),
            transports=TransportRegistry([FakeTransport(remote)]),
            formats=FormatRegistry([LinesReader()]),
            storage=StorageProvider(home),
        ) as d:
            return d.dispatch(operation, params)

    run.home, run.remote = home, remote
    return run


def fetch(run, **params):
    return run(
        "transfer.fetch",
        platform="fake-sftp",
        host="h",
        location="in",
        pattern="*.txt",
        scope="inbox",
        **params,
    )


def test_test_and_list(run):
    assert run("transfer.test", platform="fake-sftp", host="h").result.status is Status.SUCCESS
    out = run("transfer.list", platform="fake-sftp", host="h", location="in", pattern="*.txt")
    assert [e["name"] for e in out.report["entries"]] == ["a.txt", "b.txt"]
    assert run.remote.closed == 1


def test_fetch_logs_and_skips_unchanged(run):
    out = fetch(run)
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [f["path"] for f in out.report["fetched"]] == ["a.txt", "b.txt"]
    root = run.home / "files" / "inbox"
    assert (root / "a.txt").read_bytes() == b"1\n2\n" and not list(root.glob("*.part"))
    log = [json.loads(x) for x in (root / "fetched.jsonl").read_text().splitlines()]
    assert [r["remote_id"] for r in log] == ["id:in/a.txt", "id:in/b.txt"]
    again = fetch(run, skip_fetched=True)
    assert (again.report["skipped"], again.report["fetched"]) == (["a.txt", "b.txt"], [])
    run.remote.files["in/b.txt"] = b"30\n"
    changed = fetch(run, skip_fetched=True)
    assert [f["path"] for f in changed.report["fetched"]] == ["b.txt"]


def test_fetch_limits_and_size_check(run):
    out = fetch(run, max_files=1)
    assert out.result.status is Status.PARTIAL
    assert [w.code for w in out.result.warnings] == ["TRUNCATED"]
    run.remote.short.add("b.txt")
    out = fetch(run)
    assert out.result.status is Status.PARTIAL
    assert out.report["failed"][0]["code"] == "SIZE_MISMATCH"
    assert (run.home / "files/inbox/b.txt.part").exists()


def test_vault_profiles_work_for_transports(run):
    out = run("vault.add", name="bank", platform="fake-sftp", params={"host": "sftp.bank"})
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (
        run("vault.add", name="x", platform="fake-sftp", params={"colour": "red"})
        .result.errors[0]
        .code
        == "UNKNOWN_PARAMS"
    )
    out = run("transfer.list", profile="bank", location="in")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["connection"] == {"host": "sftp.bank"}


def test_inspect_and_ingest(run):
    fetch(run)
    out = run("file.inspect", scope="inbox", path="a.txt")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (out.report["format"], out.report["sample"]) == ("lines", [{"n": 1}, {"n": 2}])
    out = run(
        "file.ingest", scope="inbox", pattern="*.txt", dataset="numbers", options={"column": "v"}
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["rows"] == 3
    from pathlib import Path

    manifest = DatasetManifest.load(Path(out.report["path"]) / "manifest.json")
    files = manifest.source.files
    assert (files["scope_uri"], files["format"], files["options"]) == (
        "scope:inbox",
        "lines",
        {"column": "v"},
    )
    assert [i["path"] for i in files["inputs"]] == ["a.txt", "b.txt"]
    assert all(len(i["sha256"]) == 64 for i in files["inputs"])


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({"path": "nope.txt"}, "FILE_NOT_FOUND"),
        ({"path": "a.txt", "options": {"bad": 1}}, "UNKNOWN_OPTIONS"),
        ({"path": "a.txt", "format": "xml"}, "UNSUPPORTED_FORMAT"),
        ({"path": "../x"}, "PATH_OUTSIDE_SCOPE"),
    ],
)
def test_inspect_refusals(run, params, code):
    fetch(run)
    assert run("file.inspect", scope="inbox", **params).result.errors[0].code == code
