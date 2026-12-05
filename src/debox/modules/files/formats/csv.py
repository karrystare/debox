"""CSV reader: DuckDB's dialect sniffer, all text first, then an explicit cast plan.

Encoding is never guessed silently: a UTF-8 BOM or valid UTF-8 is used as is; otherwise
the file is decoded as cp1258 (Vietnamese Windows) when that works, else latin-1, with an
``ENCODING_ASSUMED`` warning. Non-UTF-8 files are transcoded to a temporary UTF-8 copy.

Every column is read as text and cast by the plan: the sniffed types (DuckDB keeps
values with leading zeros as text) overridden by the ``schema`` option (``{column:
duckdb type}``), so ``001`` never silently becomes ``1``. A value that does not cast fails
with ``CSV_CAST_FAILED``. Options: ``delimiter``, ``quote``, ``encoding``, ``header``,
``skip_rows``, ``schema``.
"""

from __future__ import annotations

import codecs
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue
from debox.datasets.quality import connect
from debox.runtime import HandlerError

CHUNK = 1 << 20


class CsvReader:
    name = "csv"
    extensions = (".csv", ".tsv")
    options = frozenset({"delimiter", "quote", "encoding", "header", "skip_rows", "schema"})

    def sniff(self, path: Path) -> float:
        head = path.read_bytes()[:4096]
        if b"\0" in head:
            return 0.0
        lines = head.decode("latin-1").splitlines()[:5]
        for sep in (",", ";", "\t", "|"):
            counts = {line.count(sep) for line in lines if line}
            if len(counts) == 1 and counts.pop() > 0:
                return 0.5
        return 0.0

    def describe(self, path, options, warn):
        with _source(path, options, warn) as (src, encoding, con):
            dialect, columns = _plan(con, src, options)
        return {
            "columns": [{"name": n, "type": t} for n, t in columns],
            "encoding": encoding,
            **dialect,
        }

    def batches(self, path, options, size, warn) -> Iterator[Any]:
        with _source(path, options, warn) as (src, _, con):
            _, columns = _plan(con, src, options)
            select = ", ".join(f"CAST({_ident(n)} AS {t}) AS {_ident(n)}" for n, t in columns)
            try:
                relation = con.sql(
                    f"SELECT {select} FROM read_csv({_literal(src)}, {_args(options, True)})"
                )
                # newer DuckDB names it to_arrow_reader; fetch_arrow_reader is the deprecated name
                reader = getattr(relation, "to_arrow_reader", None) or relation.fetch_arrow_reader
                reader = reader(size)
                yielded = False
                for batch in reader:
                    yielded = True
                    yield batch
            except _duckdb().ConversionException as exc:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "CSV_CAST_FAILED",
                    f"{path.name}: {str(exc).splitlines()[0][:200]}; "
                    "set the column's type in the schema option",
                ) from exc
            except _duckdb().Error as exc:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "CSV_UNREADABLE",
                    f"{path.name}: {str(exc).splitlines()[0][:200]}",
                ) from exc
            if not yielded:
                yield _empty(reader.schema)


def _empty(schema):
    import pyarrow as pa

    return pa.RecordBatch.from_pylist([], schema=schema)


def _plan(con, src: str, options: Mapping[str, Any]) -> tuple[dict, list[tuple[str, str]]]:
    try:
        row = con.execute(
            "SELECT Delimiter, Quote, HasHeader, Columns FROM "
            f"sniff_csv({_literal(src)}, {_args(options, False)})"
        ).fetchall()[0]
    except _duckdb().Error as exc:
        raise HandlerError(
            ErrorCategory.INVALID_INPUT, "CSV_UNREADABLE", str(exc).splitlines()[0][:200]
        ) from exc
    schema = options.get("schema") or {}
    if not isinstance(schema, Mapping):
        raise HandlerError(
            ErrorCategory.INVALID_INPUT, "INVALID_OPTIONS", "schema must map column names to types"
        )
    columns = [(c["name"], str(schema.get(c["name"], c["type"]))) for c in row[3]]
    unknown = set(schema) - {n for n, _ in columns}
    if unknown:
        raise HandlerError(
            ErrorCategory.INVALID_INPUT,
            "INVALID_OPTIONS",
            f"schema names columns not in the file: {', '.join(sorted(unknown))}",
        )
    for _, type_name in columns:
        if (
            not type_name.replace("(", "")
            .replace(")", "")
            .replace(",", "")
            .replace(" ", "")
            .isalnum()
        ):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_OPTIONS", f"not a type: {type_name!r}"
            )
    quote = None if row[1] == "(empty)" else row[1]
    return {"delimiter": row[0], "quote": quote, "header": bool(row[2])}, columns


def _args(options: Mapping[str, Any], all_varchar: bool) -> str:
    args = [f"all_varchar = {str(all_varchar).lower()}"]
    for key, arg in (("delimiter", "delim"), ("quote", "quote")):
        if key in options:
            args.append(f"{arg} = {_literal(str(options[key]))}")
    if "header" in options:
        args.append(f"header = {str(bool(options['header'])).lower()}")
    if "skip_rows" in options:
        skip = options["skip_rows"]
        if isinstance(skip, bool) or not isinstance(skip, int) or skip < 0:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "INVALID_OPTIONS",
                "skip_rows must be a non-negative integer",
            )
        args.append(f"skip = {skip}")
    return ", ".join(args)


@contextmanager
def _source(path: Path, options: Mapping[str, Any], warn):
    """``(utf-8 path, encoding, sandboxed DuckDB)``; a transcoded copy is removed after."""
    encoding = options.get("encoding") or _detect(path, warn)
    try:
        codecs.lookup(encoding)
    except (LookupError, TypeError) as exc:
        raise HandlerError(
            ErrorCategory.INVALID_INPUT, "INVALID_OPTIONS", f"unknown encoding {encoding!r}"
        ) from exc
    tmp = None
    src = path
    if codecs.lookup(encoding).name not in ("utf-8", "utf-8-sig"):
        tmp = Path(tempfile.mkdtemp(prefix="debox-csv-"))
        src = tmp / (path.stem + ".utf8.csv")
        try:
            with (
                open(path, encoding=encoding, newline="") as fin,
                open(src, "w", encoding="utf-8", newline="") as fout,
            ):
                shutil.copyfileobj(fin, fout, CHUNK)
        except UnicodeDecodeError as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "ENCODING_MISMATCH",
                f"{path.name} is not valid {encoding}",
            ) from exc
    con = connect([path.parent, *([tmp] if tmp else [])])
    try:
        yield str(src.resolve()), encoding, con
    finally:
        con.close()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def _detect(path: Path, warn) -> str:
    with open(path, "rb") as fh:
        if fh.read(3) == codecs.BOM_UTF8:
            return "utf-8-sig"
    for encoding in ("utf-8", "cp1258"):
        decoder = codecs.getincrementaldecoder(encoding)()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(CHUNK), b""):  # noqa: B023
                    decoder.decode(chunk)
                decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            continue
        if encoding != "utf-8":
            warn(
                Issue(
                    "ENCODING_ASSUMED",
                    f"{path.name}: not UTF-8; read as {encoding}. "
                    "Pass the encoding option if that is wrong.",
                )
            )
        return encoding
    warn(
        Issue(
            "ENCODING_ASSUMED",
            f"{path.name}: not UTF-8 or cp1258; read as latin-1. "
            "Pass the encoding option if that is wrong.",
        )
    )
    return "latin-1"


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _duckdb():
    import duckdb

    return duckdb
