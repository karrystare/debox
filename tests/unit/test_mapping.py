"""``mapping.*``: projects, immutable revisions, patches and comparison."""

from __future__ import annotations

import json

import pytest
from test_catalog_diff import col, snapshot
from test_quality import publish

import debox
from debox.contracts import CatalogSnapshot, Status

pa = pytest.importorskip("pyarrow")

FIELDS = [
    {"target": "customer_id", "kind": "direct", "source": ["CLIENT_NO"]},
    {
        "target": "full_name",
        "kind": "expression",
        "source": ["CLIENT_NM"],
        "expr": "trim(CLIENT_NM)",
    },
    {"target": "branch_id", "kind": "lookup", "source": ["BRANCH_CD"], "lookup": "branch"},
]
LOOKUPS = {
    "branch": {
        "key": ["BRANCH_CD"],
        "on_missing": "error",
        "entries": [{"source": ["001"], "target": 10}],
    }
}


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "home"
    publish(
        home,
        "legacy_clients",
        pa.table(
            {"CLIENT_NO": [1], "CLIENT_NM": [" a "], "BRANCH_CD": ["001"], "CUSTOMER_GRP": ["x"]}
        ),
    )
    path = snapshot(
        home / "artifacts" / "catalog",
        "snap",
        [("DEBOX_OWNER", "CUSTOMERS", "TABLE")],
        [col("CUSTOMERS", "CUSTOMER_ID", "NUMBER", "integer", schema="DEBOX_OWNER")],
    )
    assert path
    return home


def sid(home):
    return CatalogSnapshot.load(home / "artifacts/catalog/snap").snapshot_id


def run(home, operation, **params):
    return debox.run(operation, params, settings={"home": str(home)})


def create(home):
    out = run(
        home,
        "mapping.create",
        project="customer-migration",
        source="legacy_clients",
        target=f"catalog:{sid(home)}/debox_owner.customers",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out


def test_create_pins_refs_and_writes_revision_1(home):
    report = create(home).report
    assert report["revision"]["source"]["ref"] == "legacy_clients@1"
    assert [(r["rev"], r["status"]) for r in report["revisions"]] == [(1, "draft")]
    assert (home / "mappings/customer-migration/revisions/r0001.json").is_file()
    again = run(
        home,
        "mapping.create",
        project="customer-migration",
        source="legacy_clients",
        target="legacy_clients",
    )
    assert again.result.errors[0].code == "PROJECT_EXISTS"


@pytest.mark.parametrize(
    ("source", "target", "code"),
    [
        ("nope", "legacy_clients", "DATASET_NOT_FOUND"),
        ("legacy_clients", "catalog:missing/A.B", "SNAPSHOT_NOT_FOUND"),
        ("legacy_clients", "catalog:{id}/DEBOX_OWNER.NOPE", "TARGET_NOT_FOUND"),
        ("legacy_clients", "catalog:{id}", "BAD_REF"),
    ],
)
def test_refs_must_resolve(home, source, target, code):
    out = run(
        home,
        "mapping.create",
        project="p",
        source=source,
        target=target.format(id=sid(home)),
    )
    assert out.result.errors[0].code == code


def test_edit_makes_a_new_draft_and_leaves_the_parent_byte_identical(home):
    create(home)
    first = home / "mappings/customer-migration/revisions/r0001.json"
    before = first.read_bytes()
    out = run(
        home,
        "mapping.edit",
        project="customer-migration",
        note="first pass",
        patch={
            "fields": FIELDS,
            "lookups": LOOKUPS,
            "unmapped": [{"source": "CUSTOMER_GRP", "decision": "pending", "note": ""}],
        },
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (out.report["revision"]["rev"], out.report["revision"]["parent"]) == (2, 1)
    assert first.read_bytes() == before
    shown = run(home, "mapping.show", project="customer-migration").report
    assert shown["revision"]["rev"] == 2 and shown["intact"] and shown["status"] == "draft"
    assert (
        json.loads((home / "mappings/customer-migration/revisions/r0002.json").read_text())[
            "fields"
        ]
        == FIELDS
    )

    out = run(
        home,
        "mapping.edit",
        project="customer-migration",
        patch={
            "fields": [{"target": "full_name", "remove": True}],
            "lookups": {
                "branch": {
                    **LOOKUPS["branch"],
                    "entries": [
                        {"source": ["001"], "target": 11},
                        {"source": ["002"], "target": 20},
                    ],
                }
            },
            "unmapped": [{"source": "CUSTOMER_GRP", "decision": "ignore", "note": "legacy only"}],
        },
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    changes = run(home, "mapping.compare", project="customer-migration", a=2, b="r3").report[
        "changes"
    ]
    assert [(c["kind"], c["key"], c["status"]) for c in changes] == [
        ("field", "full_name", "removed"),
        ("unmapped", "CUSTOMER_GRP", "changed"),
        ("lookup:branch", "001", "changed"),
        ("lookup:branch", "002", "added"),
    ]


@pytest.mark.parametrize(
    ("patch", "code"),
    [
        ({}, "INVALID_PATCH"),
        ({"other": 1}, "INVALID_PATCH"),
        ({"fields": [{"target": "x", "remove": True}]}, "INVALID_PATCH"),
        ({"fields": [{"target": "x", "kind": "nope", "source": ["A"]}]}, "INVALID_MAPPING"),
        ({"fields": [FIELDS[2]]}, "INVALID_MAPPING"),  # lookup not defined
        (
            {
                "fields": [
                    {
                        "target": "x",
                        "kind": "expression",
                        "source": ["CLIENT_NM"],
                        "expr": "__import__('os')",
                    }
                ]
            },
            "INVALID_EXPRESSION",
        ),
        (
            {
                "fields": [
                    {
                        "target": "x",
                        "kind": "expression",
                        "source": ["CLIENT_NM"],
                        "expr": "CLIENT_NM.__class__",
                    }
                ]
            },
            "INVALID_EXPRESSION",
        ),
        (
            {
                "fields": [
                    {
                        "target": "x",
                        "kind": "expression",
                        "source": ["CLIENT_NM"],
                        "expr": "trim(CLIENT_NO)",
                    }
                ]
            },
            "INVALID_EXPRESSION",
        ),
    ],
)
def test_bad_patches_write_nothing(home, patch, code):
    create(home)
    out = run(home, "mapping.edit", project="customer-migration", patch=patch)
    assert out.result.errors[0].code == code
    assert not (home / "mappings/customer-migration/revisions/r0002.json").exists()
