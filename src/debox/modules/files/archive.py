"""Zip and tar containers: list, unpack into a scope, or read one member.

Safety, checked from the headers and again while streaming:

* member names must be safe relative paths (no absolute paths, ``..``, drive letters or
  backslashes; ``storage.scope.check_relative``), and tar members also pass
  ``tarfile.data_filter``;
* symlink and hard-link members are refused, as are duplicate names;
* at most ``MAX_MEMBERS`` members, ``max_bytes`` uncompressed in total (settings
  ``[storage] max_unpack_bytes``, default 10 GiB) and a compression ratio of at most
  ``MAX_RATIO`` for anything over 1 MiB. Bytes are counted as they are written, so a
  member that yields more than its header declared stops the run;
* encrypted zip members are ``UNSUPPORTED`` (``ARCHIVE_ENCRYPTED``).

A failed unpack removes what it wrote.
"""

from __future__ import annotations

import shutil
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError
from debox.storage.scope import check_relative

MAX_MEMBERS = 10_000
MAX_RATIO = 100
RATIO_FLOOR = 1 << 20  # ratios only count above 1 MiB
DEFAULT_MAX_BYTES = 10 * 1024**3
CHUNK = 1 << 20
SUFFIXES = (".zip", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")


@dataclass(frozen=True)
class Member:
    name: str
    size: int
    compressed: int | None
    kind: str  # file | dir | link | other
    encrypted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "size": self.size, "kind": self.kind}


def is_archive(path: Path) -> bool:
    return path.name.lower().endswith(SUFFIXES)


class Archive:
    def __init__(self, path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self.path = path
        self.max_bytes = max_bytes
        try:
            if zipfile.is_zipfile(path):
                self._zip: zipfile.ZipFile | None = zipfile.ZipFile(path)
                self._tar: tarfile.TarFile | None = None
            elif tarfile.is_tarfile(path):
                self._zip, self._tar = None, tarfile.open(path, "r:*")  # noqa: SIM115 - __exit__
            else:
                raise _bad("NOT_AN_ARCHIVE", f"{path.name} is not a zip or tar archive")
        except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
            raise _bad("ARCHIVE_CORRUPT", f"{path.name}: {type(exc).__name__}") from exc

    def __enter__(self) -> Archive:
        return self

    def __exit__(self, *exc) -> None:
        (self._zip or self._tar).close()

    def members(self) -> list[Member]:
        out = []
        entries = self._zip.infolist() if self._zip else self._tar
        for entry in entries:
            if len(out) >= MAX_MEMBERS:
                raise _bad("ARCHIVE_TOO_MANY_MEMBERS", f"more than {MAX_MEMBERS} members")
            out.append(self._member(entry))
        return out

    def _member(self, entry) -> Member:
        if self._zip:
            mode = entry.external_attr >> 16
            kind = "dir" if entry.is_dir() else "link" if stat.S_ISLNK(mode) else "file"
            return Member(
                entry.filename,
                entry.file_size,
                entry.compress_size,
                kind,
                bool(entry.flag_bits & 0x1),
            )
        kind = (
            "file"
            if entry.isfile()
            else "dir"
            if entry.isdir()
            else "link"
            if entry.issym() or entry.islnk()
            else "other"
        )
        return Member(entry.name, entry.size, None, kind)

    def check(self, members: list[Member]) -> list[Member]:
        """The file members, after every header check; raise on the first problem."""
        files, seen, total = [], set(), 0
        for m in members:
            if m.kind == "dir":
                continue
            if m.kind != "file":
                raise _bad("ARCHIVE_UNSAFE_MEMBER", f"{m.name!r} is a link or special file")
            if m.encrypted:
                raise HandlerError(
                    ErrorCategory.UNSUPPORTED, "ARCHIVE_ENCRYPTED", f"{m.name!r} is encrypted"
                )
            safe_name(m.name)
            if m.name in seen:
                raise _bad("ARCHIVE_UNSAFE_MEMBER", f"{m.name!r} appears twice")
            seen.add(m.name)
            total += m.size
            if (
                m.compressed is not None
                and m.size > RATIO_FLOOR
                and m.size > MAX_RATIO * max(m.compressed, 1)
            ):
                raise _bad("ARCHIVE_BOMB", f"{m.name!r} expands more than {MAX_RATIO}x")
            files.append(m)
        if total > self.max_bytes:
            raise _bad(
                "ARCHIVE_TOO_LARGE",
                f"{total} bytes uncompressed; the limit is "
                f"{self.max_bytes} (settings [storage] max_unpack_bytes)",
            )
        if self._tar and total > RATIO_FLOOR and total > MAX_RATIO * self.path.stat().st_size:
            raise _bad("ARCHIVE_BOMB", f"expands more than {MAX_RATIO}x")
        if self._tar:
            for entry in self._tar.getmembers():
                try:
                    tarfile.data_filter(entry, str(tempfile.gettempdir()))
                except tarfile.FilterError as exc:
                    raise _bad(
                        "ARCHIVE_UNSAFE_MEMBER", f"{entry.name!r}: {type(exc).__name__}"
                    ) from exc
        return files

    @contextmanager
    def open(self, member: Member) -> Iterator[IO[bytes]]:
        try:
            if self._zip:
                with self._zip.open(member.name) as fh:
                    yield fh
            else:
                fh = self._tar.extractfile(member.name)
                if fh is None:
                    raise _bad("ARCHIVE_UNSAFE_MEMBER", f"{member.name!r} is not a file")
                with fh:
                    yield fh
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError) as exc:
            raise _bad("ARCHIVE_CORRUPT", f"{member.name!r}: {type(exc).__name__}") from exc

    def copy(self, member: Member, dest: Path, budget: list[int]) -> None:
        """Stream one member to ``dest``; ``budget[0]`` is the bytes still allowed."""
        written = 0
        with self.open(member) as src, open(dest, "wb") as out:
            while chunk := _read(src):
                written += len(chunk)
                budget[0] -= len(chunk)
                if written > member.size:
                    raise _bad(
                        "ARCHIVE_SIZE_MISMATCH", f"{member.name!r} holds more than its header says"
                    )
                if budget[0] < 0:
                    raise _bad("ARCHIVE_TOO_LARGE", f"over {self.max_bytes} bytes unpacked")
                if (
                    member.compressed is not None
                    and written > RATIO_FLOOR
                    and written > MAX_RATIO * max(member.compressed, 1)
                ):
                    raise _bad("ARCHIVE_BOMB", f"{member.name!r} expands more than {MAX_RATIO}x")
                out.write(chunk)


def _read(src: IO[bytes]) -> bytes:
    try:
        return src.read(CHUNK)
    except (zipfile.BadZipFile, EOFError, OSError, tarfile.TarError) as exc:
        raise _bad("ARCHIVE_CORRUPT", f"{type(exc).__name__} while reading") from exc


def safe_name(name: str) -> str:
    try:
        check_relative(name.rstrip("/"))
    except HandlerError as exc:
        raise _bad("ARCHIVE_UNSAFE_PATH", f"{name!r}: {exc.message}") from exc
    return name


def unpack(archive_path: Path, dest_root: Path, max_bytes: int, depth: int) -> list[str]:
    """Extract every file under ``dest_root``; nested archives too while ``depth > 1``.
    Returns the written paths relative to ``dest_root``. Nothing is left on failure."""
    written: list[Path] = []
    try:
        _unpack(archive_path, dest_root, [max_bytes], max_bytes, depth, written)
    except BaseException:
        for path in reversed(written):
            path.unlink(missing_ok=True)
        raise
    return [p.relative_to(dest_root).as_posix() for p in written]


def _unpack(path, root, budget, max_bytes, depth, written) -> None:
    with Archive(path, max_bytes) as archive:
        files = archive.check(archive.members())
        nested = []
        for member in files:
            dest = root.joinpath(*Path(member.name).parts)
            if dest.exists():
                raise _bad("ARCHIVE_TARGET_EXISTS", f"{member.name!r} already exists there")
            dest.parent.mkdir(parents=True, exist_ok=True)
            written.append(dest)
            archive.copy(member, dest, budget)
            if depth > 1 and is_archive(dest):
                nested.append(dest)
    for inner in nested:
        stem = inner.name[: -len(next(s for s in SUFFIXES if inner.name.lower().endswith(s)))]
        _unpack(inner, inner.parent / stem, budget, max_bytes, depth - 1, written)


@contextmanager
def member_file(archive_path: Path, inner: str, max_bytes: int) -> Iterator[Path]:
    """One member copied to a temporary file (removed after), with every check."""
    with Archive(archive_path, max_bytes) as archive:
        files = {m.name: m for m in archive.check(archive.members())}
        member = files.get(inner)
        if member is None:
            raise _bad("MEMBER_NOT_FOUND", f"{archive_path.name} has no member {inner!r}")
        tmp = Path(tempfile.mkdtemp(prefix="debox-member-"))
        try:
            dest = tmp / Path(inner).name
            archive.copy(member, dest, [max_bytes])
            yield dest
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def _bad(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)


class ArchiveReader:
    """``file.inspect`` lists an archive's members; it holds no table itself."""

    name = "archive"
    extensions = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz")
    options = frozenset()

    def sniff(self, path: Path) -> float:
        return 0.9 if zipfile.is_zipfile(path) or tarfile.is_tarfile(path) else 0.0

    def describe(self, path, options, warn) -> dict[str, Any]:
        with Archive(path) as archive:
            members = archive.members()
        return {"columns": [], "members": [m.to_dict() for m in members]}

    def batches(self, path, options, size, warn):
        raise _bad(
            "NOT_TABULAR",
            f"{path.name} is an archive: use `file unpack`, or a path "
            "like archive.zip!/inner/data.csv",
        )
