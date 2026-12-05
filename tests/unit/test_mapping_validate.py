"""``mapping.validate`` findings and the approval gate."""

from __future__ import annotations

import pytest
from test_catalog_diff import col, snapshot
from test_quality import publish

import debox
from debox.contracts import CatalogSnapshot, ErrorCategory, ExitCode, Status

pa = pytest.importorskip("pyarrow")
PROJECT = "customer-migration"
GOOD = {
    "fields": [
        {"target": "customer_id", "kind": "direct", "source": ["CLIENT_NO"]},
        {
            "target": "full_name",
            "kind": "expression",
            "source": ["CLIENT_NM"],
            "expr": "trim(CLIENT_NM)",
        },
        {
            "target": "birth_date",
            "kind": "expression",
            "source": ["DOB"],
            "expr": "parse_date(DOB, '%Y%m%d')",
        },
        {"target": "branch_id", "kind": "lookup", "source": ["BRANCH_CD"], "lookup": "branch"},
    ],
    "lookups": {
        "branch": {
            "key": ["BRANCH_CD"],
            "on_missing": "error",
            "entries": [
                {"source": ["001"], "target": 10},
                {"source": ["002"], "target": 20},
                {"source": ["003"], "target": 30},
            ],
        }
    },
}


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "home"
    publish(
        home,
        "legacy_clients",
        pa.table(
            {
                "CLIENT_NO": [1, 2, 3],
                "CLIENT_NM": [" a ", "b", "c"],
                "DOB": ["19800131"] * 3,
                "BRANCH_CD": ["001", "002", "003"],
                "CUSTOMER_GRP": ["x", "y", None],
            }
        ),
    )
    snapshot(
        home / "artifacts" / "catalog",
        "snap",
        [("DEBOX_OWNER", "CUSTOMERS", "TABLE")],
        [
            col("CUSTOMERS", "CUSTOMER_ID", "NUMBER(10)", "integer", False, "DEBOX_OWNER"),
            col("CUSTOMERS", "FULL_NAME", "VARCHAR2(200)", "string", False, "DEBOX_OWNER"),
            col("CUSTOMERS", "BIRTH_DATE", "DATE", "date", True, "DEBOX_OWNER"),
            col("CUSTOMERS", "BRANCH_ID", "NUMBER(5)", "integer", True, "DEBOX_OWNER"),
            col("CUSTOMERS", "BALANCE", "NUMBER(12,2)", "decimal", True, "DEBOX_OWNER"),
        ],
    )
    sid = CatalogSnapshot.load(home / "artifacts/catalog/snap").snapshot_id
    out = run(
        home,
        "mapping.create",
        project=PROJECT,
        source="legacy_clients",
        target=f"catalog:{sid}/DEBOX_OWNER.CUSTOMERS",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    return home


def run(home, operation, **params):
    return debox.run(operation, params, settings={"home": str(home)})


def edit(home, patch):
    out = run(home, "mapping.edit", project=PROJECT, patch=patch)
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report["revision"]["rev"]


def codes(home, rev):
    out = run(home, "mapping.validate", project=PROJECT, rev=rev)
    return {(f["code"], f["level"]) for f in out.report["findings"]}


def test_a_good_mapping_only_warns_about_the_undecided_source(home):
    rev = edit(home, GOOD)
    assert codes(home, rev) == {("UNMAPPED_SOURCE", "warning")}


@pytest.mark.parametrize(
    ("patch", "finding"),
    [
        (
            {"fields": [{"target": "CUSTOMER_ID", "kind": "direct", "source": ["CLIENT_NO"]}]},
            ("CONFLICTING_RULES", "error"),
        ),
        (
            {
                "lookups": {
                    "branch": {
                        **GOOD["lookups"]["branch"],
                        "entries": [
                            *GOOD["lookups"]["branch"]["entries"],
                            {"source": ["001"], "target": 11},
                        ],
                    }
                }
            },
            ("AMBIGUOUS_KEY", "error"),
        ),
        (
            {
                "lookups": {
                    "branch": {
                        **GOOD["lookups"]["branch"],
                        "entries": [
                            *GOOD["lookups"]["branch"]["entries"],
                            {"source": ["001"], "target": 10},
                        ],
                    }
                }
            },
            ("DUPLICATE_KEY", "warning"),
        ),
        (
            {"fields": [{"target": "nope", "kind": "direct", "source": ["CLIENT_NO"]}]},
            ("UNKNOWN_TARGET_COLUMN", "error"),
        ),
        (
            {"fields": [{"target": "balance", "kind": "direct", "source": ["MISSING"]}]},
            ("UNKNOWN_SOURCE_COLUMN", "error"),
        ),
        (
            {"fields": [{"target": "balance", "kind": "direct", "source": ["CLIENT_NM"]}]},
            ("TYPE_INCOMPATIBLE", "error"),
        ),
        (
            {"fields": [{"target": "full_name", "remove": True}]},
            ("UNMAPPED_REQUIRED_TARGET", "error"),
        ),
        (
            {
                "lookups": {
                    "branch": {
                        **GOOD["lookups"]["branch"],
                        "entries": GOOD["lookups"]["branch"]["entries"][:2],
                    }
                }
            },
            ("UNMAPPED_VALUES", "error"),
        ),
    ],
)
def test_each_finding(home, patch, finding):
    edit(home, GOOD)
    assert finding in codes(home, edit(home, patch))


def test_cast_and_widening_are_compatible(home):
    edit(home, GOOD)
    rev = edit(
        home,
        {
            "fields": [
                {
                    "target": "balance",
                    "kind": "expression",
                    "source": ["CLIENT_NM"],
                    "expr": "cast(CLIENT_NM, 'decimal(12,2)')",
                }
            ]
        },
    )
    assert not any(c == "TYPE_INCOMPATIBLE" for c, _ in codes(home, rev))
    rev = edit(home, {"fields": [{"target": "balance", "kind": "direct", "source": ["CLIENT_NO"]}]})
    assert not any(c == "TYPE_INCOMPATIBLE" for c, _ in codes(home, rev))


def test_unmapped_values_sample(home):
    edit(home, GOOD)
    rev = edit(
        home,
        {
            "lookups": {
                "branch": {
                    **GOOD["lookups"]["branch"],
                    "entries": GOOD["lookups"]["branch"]["entries"][:1],
                }
            }
        },
    )
    found = run(home, "mapping.validate", project=PROJECT, rev=rev).report["findings"]
    (values,) = [f for f in found if f["code"] == "UNMAPPED_VALUES"]
    assert values["sample"] == [["002"], ["003"]]


def approve(home, rev):
    return run(home, "mapping.approve", project=PROJECT, rev=rev)


def test_approve_refused_with_ambiguous_key(home):
    edit(home, GOOD)
    rev = edit(
        home,
        {
            "unmapped": [{"source": "CUSTOMER_GRP", "decision": "ignore", "note": "unused"}],
            "lookups": {
                "branch": {
                    **GOOD["lookups"]["branch"],
                    "entries": [
                        *GOOD["lookups"]["branch"]["entries"],
                        {"source": ["001"], "target": 11},
                    ],
                }
            },
        },
    )
    assert run(home, "mapping.submit", project=PROJECT, rev=rev).result.status is Status.SUCCESS
    out = approve(home, rev)
    assert out.result.status is Status.FAILED
    assert out.result.exit_code is ExitCode.QUALITY
    assert out.result.errors[0].category is ErrorCategory.QUALITY
    assert [e.code for e in out.result.errors] == ["AMBIGUOUS_KEY"]


def test_approve_refused_while_a_source_is_pending_then_passes(home):
    rev = edit(home, GOOD)
    run(home, "mapping.submit", project=PROJECT, rev=rev)
    out = approve(home, rev)
    assert [e.code for e in out.result.errors] == ["UNMAPPED_SOURCE"]

    rev = edit(
        home,
        {"unmapped": [{"source": "CUSTOMER_GRP", "decision": "ignore", "note": "not migrated"}]},
    )
    path = home / f"mappings/{PROJECT}/revisions/r{rev:04d}.json"
    before = path.read_bytes()
    assert approve(home, rev).result.errors[0].code == "WRONG_STATUS"  # still a draft
    run(home, "mapping.submit", project=PROJECT, rev=rev)
    out = approve(home, rev)
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert path.read_bytes() == before
    rows = {r["rev"]: r for r in run(home, "mapping.show", project=PROJECT).report["revisions"]}
    assert rows[rev]["status"] == "approved" and rows[rev]["decided_at"]


def test_approve_refuses_a_changed_file_and_reject_needs_a_note(home):
    rev = edit(
        home, {**GOOD, "unmapped": [{"source": "CUSTOMER_GRP", "decision": "ignore", "note": "x"}]}
    )
    run(home, "mapping.submit", project=PROJECT, rev=rev)
    path = home / f"mappings/{PROJECT}/revisions/r{rev:04d}.json"
    path.write_bytes(path.read_bytes() + b" ")
    assert approve(home, rev).result.errors[0].code == "INTEGRITY_FAILED"
    assert (
        run(home, "mapping.reject", project=PROJECT, rev=rev, note=" ").result.errors[0].code
        == "INVALID_PARAMS"
    )
    out = run(home, "mapping.reject", project=PROJECT, rev=rev, note="redo")
    assert out.report["status"] == "rejected"


# -- spreadsheet review ------------------------------------------------------------------


def test_review_round_trip_and_the_docs_acceptance(home, tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    rev = edit(home, GOOD)
    sheet = tmp_path / "review.xlsx"
    out = run(home, "mapping.export_review", project=PROJECT, rev=rev, to=str(sheet))
    assert out.result.status is Status.SUCCESS, out.result.errors
    book = openpyxl.load_workbook(sheet)
    assert book.sheetnames == ["meta", "fields", "lookups", "unmapped", "findings"]
    meta = {r[0]: r[1] for r in book["meta"].iter_rows(values_only=True)}
    assert meta["rev"] == rev and len(meta["sha256"]) == 64

    unchanged = run(home, "mapping.import_review", file=str(sheet))
    assert unchanged.report["changes"] == [] and unchanged.report["parent"] == rev

    book["lookups"].append(["branch", "BRANCH_CD", "error", "001", 11])  # 001 -> 10 and 11
    book["unmapped"].append(["CUSTOMER_GRP", "ignore", "not migrated"])
    book.save(sheet)
    out = run(home, "mapping.import_review", file=str(sheet))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [w.code for w in out.result.warnings] == ["STALE_PARENT", "AMBIGUOUS_KEY"]
    draft = out.report["rev"]
    assert (out.report["parent"], out.report["status"]) == (rev, "draft")
    run(home, "mapping.submit", project=PROJECT, rev=draft)
    refused = approve(home, draft)
    assert refused.result.exit_code is ExitCode.QUALITY
    assert [e.code for e in refused.result.errors] == ["AMBIGUOUS_KEY"]


def test_review_export_refuses_an_existing_file_and_import_a_bad_one(home, tmp_path):
    pytest.importorskip("openpyxl")
    taken = tmp_path / "taken.xlsx"
    taken.write_bytes(b"x")
    out = run(home, "mapping.export_review", project=PROJECT, to=str(taken))
    assert out.result.errors[0].code == "OUTPUT_EXISTS"
    assert (
        run(home, "mapping.import_review", file=str(taken)).result.errors[0].code
        == "REVIEW_UNREADABLE"
    )
    out = run(home, "mapping.export_review", project=PROJECT, to=str(tmp_path / "x.csv"))
    assert out.result.errors[0].code == "UNSUPPORTED_FORMAT"
