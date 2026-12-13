"""Loader tests: native dump, BloodHound export, and invalid input."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bloodhound_lite.loaders import load_bloodhound, load_data, load_dump, load_native
from bloodhound_lite.model import (
    COMPUTER,
    CONTAINS,
    GPLINK,
    GROUP,
    HAS_SESSION,
    MEMBER_OF,
    DumpError,
    GraphError,
)

DUMPS = Path(__file__).resolve().parent / "dumps"


def test_load_native_dump_summary() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert graph.domain == "CORP.LOCAL"
    assert len(graph.objects) == 8
    assert {obj.type for obj in graph.objects.values()} == {"user", "group", "computer"}
    assert len(graph.edges) == 6
    assert graph.warnings == []


def test_load_native_accepts_inline_and_top_level_relations() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert graph.has_edge("user:helpdesk1", "group:helpdesk", MEMBER_OF)
    assert graph.has_edge("user:da", "group:domain-admins", MEMBER_OF)


def test_load_native_derives_acl_on_ou() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert graph.has_edge("user:helpdesk1", "group:domain-admins", "GenericAll")
    assert graph.has_edge("user:helpdesk1", "group:server-admins", "GenericAll")
    derived = [edge for edge in graph.edges if edge.relation == "GenericAll" and edge.derived_from]
    assert derived
    assert all(edge.derived_from == "OU=ADMINS,DC=CORP,DC=LOCAL" for edge in derived)


def test_load_native_containment_from_ou_property() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert graph.has_edge("ou:admins", "group:domain-admins", CONTAINS)
    assert graph.outgoing("ou:admins")[0].relation == CONTAINS


def test_load_native_keeps_object_names_and_defaults() -> None:
    graph = load_native(
        {
            "objects": [
                {"id": "user:noname", "type": "user"},
                {"id": "group:a", "name": "A", "type": "group", "relations": []},
            ]
        }
    )
    assert graph.objects["user:noname"].name == "noname"
    assert graph.domain is None


def test_load_data_detects_bloodhound_export() -> None:
    graph = load_data(
        {"users": [{"ObjectIdentifier": "S-1-5-21-1-1", "Properties": {"name": "X"}}]}
    )
    assert [obj.id for obj in graph.by_type("user")] == ["S-1-5-21-1-1"]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"objects": []}, "non-empty 'objects' list"),
        ({"objects": {}}, "non-empty 'objects' list"),
        ({"objects": [{"name": "X", "type": "user"}]}, "needs a non-empty string 'id'"),
        ({"objects": [{"id": "user:x", "type": "unicorn"}]}, "has type 'unicorn'"),
        ({"objects": [{"id": "user:x", "type": "user", "properties": 5}]}, "must be a JSON object"),
        ({"objects": [{"id": "user:x", "type": "user", "relations": 5}]}, "must be a list"),
        (
            {"objects": [{"id": "user:x", "type": "user", "relations": [5]}]},
            "must be a JSON object",
        ),
        (
            {"objects": [{"id": "user:x", "type": "user", "relations": [{"target": "user:y"}]}]},
            "needs a non-empty string 'relation'",
        ),
        (
            {
                "objects": [
                    {"id": "user:x", "type": "user"},
                    {"id": "user:y", "type": "user"},
                ],
                "relations": [{"source": "user:x", "relation": "TeleportsTo", "target": "user:y"}],
            },
            "Unknown relation 'TeleportsTo'",
        ),
        (
            {
                "objects": [{"id": "user:x", "type": "user"}],
                "relations": [{"source": "user:x", "relation": "MemberOf"}],
            },
            "needs a non-empty string 'target'",
        ),
        (
            {
                "objects": [{"id": "user:x", "type": "user"}],
                "relations": [{"relation": "MemberOf", "target": "user:x"}],
            },
            "needs a non-empty string 'source'",
        ),
        (
            {
                "objects": [{"id": "group:a", "type": "group"}],
                "relations": [{"source": "group:a", "relation": "MemberOf", "target": "group:b"}],
            },
            "not in the dump: group:b",
        ),
        (
            {"objects": [{"id": "user:x", "type": "user"}, {"id": "user:x", "type": "user"}]},
            "Duplicate object id",
        ),
        (
            {"objects": [{"id": "user:x", "type": "user", "properties": {"ou": "ou:gone"}}]},
            "names unknown OU",
        ),
        (
            {
                "objects": [
                    {"id": "user:x", "type": "user", "properties": {"ou": "group:g"}},
                    {"id": "group:g", "type": "group"},
                ]
            },
            "must point to an OU",
        ),
        (
            {
                "objects": [
                    {"id": "user:x", "type": "user", "properties": {"ou": ""}},
                ]
            },
            "'ou' of object 'user:x' must be a string id",
        ),
        ({"objects": [{"id": "user:x", "type": "user"}], "relations": 5}, "must be a list"),
    ],
)
def test_native_dump_rejects_invalid_content(payload: Any, message: str) -> None:
    with pytest.raises(GraphError, match=message):
        load_data(payload)


def test_unrecognised_formats_are_dump_errors() -> None:
    with pytest.raises(DumpError, match="Unrecognised dump format"):
        load_data({})
    with pytest.raises(DumpError, match="Unrecognised dump format"):
        load_data({"meta": {"type": "unknown"}})


def test_invalid_json_file_is_a_dump_error() -> None:
    with pytest.raises(DumpError, match="not valid JSON"):
        load_dump(DUMPS / "broken_json.json")


def test_missing_file_is_a_dump_error() -> None:
    with pytest.raises(DumpError, match="Cannot read dump"):
        load_dump(DUMPS / "does_not_exist.json")


def test_json_root_must_be_an_object() -> None:
    with pytest.raises(DumpError, match="root must be a JSON object"):
        load_data([{"id": "user:x"}])


def test_bloodhound_dangling_group_is_a_warning_not_an_error() -> None:
    graph = load_dump(DUMPS / "dangling_group.json")
    assert graph.has_edge("S-1-5-21-1-9001", "S-1-5-21-1-9002", MEMBER_OF)
    assert len(graph.warnings) == 1
    assert "S-1-5-21-1-9999" in graph.warnings[0]
    assert "skipped" in graph.warnings[0]


def test_bloodhound_export_is_loaded() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert graph.domain == "CORP.LOCAL"
    assert len(graph.objects) == 11
    assert graph.has_edge("S-1-5-21-1-1001", "S-1-5-21-1-2001", MEMBER_OF)
    assert graph.has_edge("S-1-5-21-1-2001", "S-1-5-21-1-2002", MEMBER_OF)


def test_bloodhound_sessions_are_stored_from_user_to_computer() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert graph.has_edge("S-1-5-21-1-1001", "S-1-5-21-1-3001", HAS_SESSION)
    assert graph.sessions_on("S-1-5-21-1-3001") == ["S-1-5-21-1-1001"]


def test_bloodhound_dn_containment_is_derived() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert graph.has_edge("OU-ADMINS", "S-1-5-21-1-2001", CONTAINS)
    assert graph.has_edge("OU-WORKSTATIONS", "S-1-5-21-1-3002", CONTAINS)


def test_bloodhound_gpo_links_are_mapped_to_objects() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert graph.has_edge("GPO-BASELINE", "OU-ADMINS", GPLINK)


def test_bloodhound_inherited_aces_and_unknown_rights() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert graph.has_edge("S-1-5-21-1-1002", "S-1-5-21-1-3002", "GenericWrite")
    assert not graph.has_edge("S-1-5-21-1-1003", "S-1-5-21-1-3002", "GenericAll")
    assert any("WriteSPN" in warning for warning in graph.warnings)


def test_bloodhound_flags_are_normalized() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    bob = graph.objects["S-1-5-21-1-1002"]
    assert bob.bool_prop("preauth_required") is False
    dc = graph.objects["S-1-5-21-1-3001"]
    assert dc.bool_prop("is_dc") is True
    admins = graph.objects["S-1-5-21-1-2002"]
    assert admins.int_prop("admin_count") == 2
    svc = graph.objects["S-1-5-21-1-1003"]
    assert svc.list_prop("spn") == ("MSSQLSvc/sql01.corp.local:1433",)


def test_bloodhound_allowed_to_delegate_is_resolved_by_spn() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-1",
                    "Properties": {
                        "name": "SVC",
                        "samaccountname": "svc",
                        "allowedtodelegate": ["HOST/PC01.corp.local"],
                    },
                }
            ],
            "computers": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2",
                    "Properties": {
                        "name": "PC01.CORP.LOCAL",
                        "serviceprincipalnames": ["HOST/PC01.corp.local"],
                        "isdc": 0,
                    },
                }
            ],
        }
    )
    assert graph.has_edge("S-1-5-21-1-1", "S-1-5-21-1-2", "AllowedToDelegate")


def test_bloodhound_domain_is_guessed_from_dn() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-1",
                    "Properties": {
                        "name": "ALICE@CORP.LOCAL",
                        "distinguishedname": "CN=Alice,OU=Staff,DC=corp,DC=local",
                    },
                }
            ]
        }
    )
    assert graph.domain == "CORP.LOCAL"


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"users": {}}, "must be a list"),
        ({"users": [5]}, "must be a JSON object"),
        ({"users": [{"Properties": {"name": "X"}}]}, "needs 'ObjectIdentifier'"),
        (
            {"users": [{"ObjectIdentifier": "S-1-5-21-1-1", "Properties": 3}]},
            "must be a JSON object",
        ),
        (
            {"groups": [{"ObjectIdentifier": "S-1-5-21-1-1", "Members": 3}]},
            "field 'Members' must be a list",
        ),
        (
            {"groups": [{"ObjectIdentifier": "S-1-5-21-1-1", "Members": ["S-1-5-21-1-2"]}]},
            "must be a JSON object",
        ),
    ],
)
def test_bloodhound_rejects_invalid_structure(payload: Any, message: str) -> None:
    with pytest.raises(GraphError, match=message):
        load_bloodhound(payload)


def test_duplicate_object_id_in_a_bloodhound_export_is_an_error() -> None:
    with pytest.raises(GraphError, match="Duplicate object id"):
        load_bloodhound(
            {
                "users": [
                    {"ObjectIdentifier": "S-1-5-21-1-7001", "Properties": {"name": "A"}},
                    {"ObjectIdentifier": "S-1-5-21-1-7001", "Properties": {"name": "B"}},
                ]
            }
        )


def test_cross_domain_edge_is_an_error_in_a_native_dump() -> None:
    with pytest.raises(GraphError, match="joins two domains"):
        load_dump(DUMPS / "cross_domain.json")


def test_cross_domain_edge_is_a_warning_in_a_bloodhound_dump() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-7001",
                    "Properties": {
                        "name": "A@corp.local",
                        "distinguishedname": "CN=A,DC=corp,DC=local",
                    },
                }
            ],
            "groups": [
                {
                    "ObjectIdentifier": "S-1-5-21-2-7002",
                    "Properties": {
                        "name": "B@other.local",
                        "distinguishedname": "CN=B,DC=other,DC=local",
                    },
                    "Members": [{"ObjectIdentifier": "S-1-5-21-1-7001"}],
                }
            ],
        }
    )
    assert any("joins two domains" in warning for warning in graph.warnings)
    assert not graph.has_edge("S-1-5-21-1-7001", "S-1-5-21-2-7002", MEMBER_OF)


def test_session_on_a_computer_missing_from_the_dump_is_a_warning() -> None:
    graph = load_dump(DUMPS / "session_unknown_computer.json")
    assert len(graph.warnings) == 1
    assert "Session skipped" in graph.warnings[0]
    assert "S-1-5-21-1-9999" in graph.warnings[0]
    assert graph.sessions_on("S-1-5-21-1-9999") == []


def test_native_session_to_a_missing_computer_is_an_error() -> None:
    with pytest.raises(GraphError, match="not in the dump"):
        load_data(
            {
                "objects": [{"id": "user:a", "type": "user"}],
                "relations": [
                    {"source": "user:a", "relation": "HasSession", "target": "computer:gone"}
                ],
            }
        )


def test_native_session_must_point_to_a_computer() -> None:
    with pytest.raises(GraphError, match="HasSession must point to a computer"):
        load_data(
            {
                "objects": [
                    {"id": "user:a", "type": "user"},
                    {"id": "group:g", "type": "group"},
                ],
                "relations": [{"source": "user:a", "relation": "HasSession", "target": "group:g"}],
            }
        )


def test_invalid_sid_in_a_bloodhound_export_is_an_error() -> None:
    with pytest.raises(GraphError, match="Invalid SID"):
        load_dump(DUMPS / "invalid_sid.json")


def test_invalid_sid_in_a_reference_is_a_warning() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-7001",
                    "Properties": {"name": "A"},
                    "Aces": [
                        {"PrincipalSID": "S-1-5-21-BAD", "RightName": "GenericAll"},
                    ],
                    "Members": [{"ObjectIdentifier": "SHOULD-BE-A-SID"}],
                }
            ]
        }
    )
    assert any("Invalid SID" in warning for warning in graph.warnings)
    assert graph.edges == []


def test_bloodhound_session_with_an_explicit_computer() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-7001",
                    "Properties": {"name": "A"},
                    "Sessions": [{"UserSID": "S-1-5-21-1-7001", "ComputerSID": "S-1-5-21-1-8001"}],
                }
            ],
            "computers": [{"ObjectIdentifier": "S-1-5-21-1-8001", "Properties": {"name": "PC1"}}],
        }
    )
    assert graph.has_edge("S-1-5-21-1-7001", "S-1-5-21-1-8001", HAS_SESSION)


def test_bloodhound_object_identifier_falls_back_to_properties() -> None:
    graph = load_bloodhound(
        {
            "users": [
                {
                    "Properties": {
                        "objectid": "S-1-5-21-1-9",
                        "name": "NINE@CORP.LOCAL",
                    }
                }
            ]
        }
    )
    assert [obj.id for obj in graph.by_type("user")] == ["S-1-5-21-1-9"]
    assert graph.objects["S-1-5-21-1-9"].name == "NINE@CORP.LOCAL"


def test_bloodhound_computer_type_and_ace_without_principal() -> None:
    graph = load_bloodhound(
        {
            "computers": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-1",
                    "Properties": {"name": "PC01"},
                    "Aces": [
                        {"RightName": "GenericAll"},
                        {"PrincipalSID": "S-1-5-21-1-2", "RightName": "GenericAll"},
                        {"PrincipalSID": "S-1-5-21-1-2"},
                    ],
                }
            ],
            "users": [{"ObjectIdentifier": "S-1-5-21-1-2", "Properties": {"name": "BOB"}}],
        }
    )
    assert graph.by_type(COMPUTER)[0].id == "S-1-5-21-1-1"
    assert graph.has_edge("S-1-5-21-1-2", "S-1-5-21-1-1", "GenericAll")
    assert len(graph.edges) == 1
    assert graph.by_type(GROUP) == []
