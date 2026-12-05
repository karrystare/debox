import pytest

from debox.handlers import default_adapters
from debox.modules.database.types.postgres.adapter import PostgresAdapter
from debox.modules.database.types.postgres.catalog import logical_type, numeric_modifiers
from debox.modules.database.types.postgres.permissions import ObjectRef, normalize_privilege
from debox.runtime import HandlerError


def test_registered_with_database_param_and_no_ddl():
    adapter = default_adapters().get("postgres")
    assert isinstance(adapter, PostgresAdapter)
    assert "database" in adapter.connection_params
    assert "service_name" not in adapter.connection_params
    assert adapter.ddl is None and adapter.capability("ddl") is None


def test_invalid_settings_are_invalid_input_without_the_password():
    with pytest.raises(HandlerError) as info:
        PostgresAdapter().resolve_settings(
            {"dsn": "postgresql://u:topsecret@db/x", "user": "u"}, secret="pw"
        )
    assert info.value.code == "INVALID_SETTINGS"
    assert "topsecret" not in str(info.value)


def test_object_names_fold_to_lowercase_unless_quoted():
    assert ObjectRef.parse("Debox_Owner.Customers") == ObjectRef("debox_owner", "customers")
    assert ObjectRef.parse('s."MixedCase"').sql() == '"s"."MixedCase"'
    with pytest.raises(ValueError):
        ObjectRef.parse("a.b.c")


def test_privileges_are_attributes_or_database_privileges():
    assert normalize_privilege("createdb") == "CREATEDB"
    assert normalize_privilege("temp") == "TEMPORARY"
    with pytest.raises(ValueError):
        normalize_privilege("CREATE TABLE")


@pytest.mark.parametrize(
    ("typname", "precision", "scale", "expected"),
    [
        ("int4", None, None, "integer"),
        ("numeric", 10, 0, "integer"),
        ("numeric", 18, 2, "decimal"),
        ("numeric", None, None, "decimal"),
        ("varchar", None, None, "string"),
        ("uuid", None, None, "string"),
        ("text", None, None, "text"),
        ("timestamptz", None, None, "timestamp_tz"),
        ("date", None, None, "date"),
        ("jsonb", None, None, "json"),
        ("_int4", None, None, "array"),
        ("geometry", None, None, "other"),
    ],
)
def test_logical_types(typname, precision, scale, expected):
    assert logical_type(typname, precision, scale) == expected


def test_type_modifiers():
    assert numeric_modifiers("numeric", (18 << 16 | 2) + 4) == (None, 18, 2)
    assert numeric_modifiers("varchar", 204) == (200, None, None)
    assert numeric_modifiers("numeric", -1) == (None, None, None)
