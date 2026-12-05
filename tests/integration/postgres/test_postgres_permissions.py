from debox.modules.database.reports import DENIED, SUPPORTED, UNVERIFIED
from debox.modules.database.types.postgres.permissions import ObjectRef, collect_permissions


def by_target(report, capability):
    return {o.target: o for o in report.observations if o.capability == capability}


def test_reader_gets_access_through_its_role(connect):
    report = collect_permissions(
        connect("reader"),
        tables=[
            ObjectRef.parse("debox_owner.customers"),
            ObjectRef.parse("debox_owner.transactions"),
        ],
        routines=[ObjectRef.parse("debox_owner.account_count")],
    )

    assert report.identity["session_user"] == "debox_reader"
    assert [r["role"] for r in report.roles] == ["debox_read_role"]
    assert report.session_roles == ["debox_read_role"]
    role_grants = {
        (p["object"], p["privilege"])
        for p in report.object_privileges
        if p["source"] == "role:debox_read_role"
    }
    assert ("customers", "SELECT") in role_grants
    assert ("transactions", "SELECT") not in role_grants

    tables = by_target(report, "select_table")
    assert tables["debox_owner.customers"].status == SUPPORTED
    assert tables["debox_owner.transactions"].status == DENIED
    assert by_target(report, "execute_routine")["debox_owner.account_count"].status == SUPPORTED

    assert report.missing == [
        {"type": "object", "privilege": "SELECT", "object": "debox_owner.transactions"}
    ]
    assert report.proposed_grants == [
        'GRANT SELECT ON "debox_owner"."transactions" TO "debox_reader";'
    ]
    assert report.collection_errors == []


def test_minimal_account_lacks_select_and_schema_usage(connect):
    report = collect_permissions(
        connect("minimal"),
        tables=[ObjectRef.parse("debox_owner.customers")],
        routines=[ObjectRef.parse("debox_owner.account_count")],
        required_privileges=["CREATEDB"],
    )

    assert report.roles == []
    assert report.session_privileges == ["CONNECT"]
    assert by_target(report, "select_table")["debox_owner.customers"].status == DENIED
    assert by_target(report, "execute_routine")["debox_owner.account_count"].status == DENIED
    views = by_target(report, "metadata_view")
    assert views["pg_catalog.pg_class"].status == SUPPORTED
    assert views["pg_catalog.pg_authid"].status == DENIED
    assert views["pg_catalog.pg_authid"].error.code == "42501"
    assert report.proposed_grants == [
        'GRANT USAGE ON SCHEMA "debox_owner" TO "debox_minimal";',
        'GRANT SELECT ON "debox_owner"."customers" TO "debox_minimal";',
        'GRANT EXECUTE ON FUNCTION "debox_owner"."account_count" TO "debox_minimal";',
        'ALTER ROLE "debox_minimal" CREATEDB;',
    ]


def test_missing_table_is_denied_not_an_error(connect):
    report = collect_permissions(connect("reader"), tables=[ObjectRef.parse("debox_owner.nope")])
    obs = by_target(report, "select_table")["debox_owner.nope"]
    assert obs.status == DENIED
    assert obs.evidence == "no such table or view"


def test_owner_declares_create(connect):
    report = collect_permissions(connect("owner"))
    declared = {o.capability: o for o in report.observations if o.method == "declared"}
    assert declared["create_objects"].status == UNVERIFIED  # owns its schema, never exercised
    assert declared["read_all_data"].status == DENIED
