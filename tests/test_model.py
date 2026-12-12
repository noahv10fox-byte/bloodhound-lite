"""Unit tests for the graph model."""

from __future__ import annotations

from pathlib import Path

import pytest

from bloodhound_lite.loaders import load_data, load_dump
from bloodhound_lite.model import (
    ALLOWED_TO_DELEGATE,
    COMPUTER,
    CONTAINS,
    GROUP,
    MEMBER_OF,
    USER,
    ADObject,
    DumpError,
    Graph,
    GraphError,
    ObjectNotFoundError,
    canonical_relation,
    normalize_name,
)

DUMPS = Path(__file__).resolve().parent / "dumps"


def test_canonical_relation_is_case_insensitive() -> None:
    assert canonical_relation("genericall") == "GenericAll"
    assert canonical_relation("WriteDacl") == "WriteDACL"
    assert canonical_relation("write owner") == "WriteOwner"
    assert canonical_relation("DCsync") == "DCSync"
    assert canonical_relation("MemberOf") == MEMBER_OF


def test_canonical_relation_unknown_returns_none() -> None:
    assert canonical_relation("OwnsEverything") is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ALICE@CORP.LOCAL", "ALICE"),
        ("CORP\\alice", "ALICE"),
        ("Domain_Admins", "DOMAIN ADMINS"),
        ("  domain-admins ", "DOMAIN ADMINS"),
    ],
)
def test_normalize_name(raw: str, expected: str) -> None:
    assert normalize_name(raw) == expected


def test_object_property_helpers() -> None:
    obj = ADObject(
        id="user:x",
        name="X",
        type=USER,
        properties={
            "enabled": "false",
            "admin_count": "3",
            "flags": ["a", "b"],
            "spn": "MSSQLSvc/x:1433",
            "empty": "  ",
            "noise": 5,
        },
    )
    assert obj.label == "X (user)"
    assert obj.bool_prop("enabled") is False
    assert obj.bool_prop("missing", default=True) is True
    assert obj.bool_prop("noise") is True
    assert obj.int_prop("admin_count") == 3
    assert obj.int_prop("admin_count_junk", default=7) == 7
    assert obj.list_prop("flags") == ("a", "b")
    assert obj.list_prop("spn") == ("MSSQLSvc/x:1433",)
    assert obj.list_prop("empty") == ()
    assert obj.list_prop("whole_number") == ()
    assert obj.get("noise") == 5


def test_int_prop_ignores_bad_strings() -> None:
    obj = ADObject(id="user:x", name="X", type=USER, properties={"admin_count": "many"})
    assert obj.int_prop("admin_count") == 0


def test_add_object_rejects_duplicates_and_bad_types() -> None:
    graph = Graph()
    graph.add_object(ADObject(id="user:x", name="X", type=USER))
    with pytest.raises(GraphError, match="Duplicate object id"):
        graph.add_object(ADObject(id="user:x", name="X again", type=USER))
    with pytest.raises(GraphError, match="unknown type"):
        graph.add_object(ADObject(id="user:y", name="Y", type="unicorn"))
    with pytest.raises(GraphError, match="empty id"):
        graph.add_object(ADObject(id="  ", name="Z", type=USER))


def test_add_edge_skips_self_loops_and_duplicates() -> None:
    graph = Graph()
    graph.add_object(ADObject(id="user:x", name="X", type=USER))
    graph.add_object(ADObject(id="group:g", name="G", type=GROUP))
    assert graph.add_edge("user:x", "group:g", MEMBER_OF) is True
    assert graph.add_edge("user:x", "group:g", MEMBER_OF) is False
    assert graph.add_edge("user:x", "user:x", MEMBER_OF) is False
    assert graph.has_edge("user:x", "group:g", MEMBER_OF) is True
    assert graph.has_edge("group:g", "user:x", MEMBER_OF) is False
    assert len(graph.edges) == 1


def test_outgoing_and_incoming_filters() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    outgoing = graph.outgoing("user:alice")
    assert [(edge.relation, edge.target) for edge in outgoing] == [(MEMBER_OF, "group:helpdesk")]
    assert graph.outgoing("user:alice", traversable_only=True) == outgoing
    assert graph.outgoing("user:nobody") == []
    incoming = graph.incoming("group:domain-admins")
    assert {(edge.source, edge.relation) for edge in incoming} == {
        ("group:tier2", MEMBER_OF),
        ("user:da", MEMBER_OF),
    }
    assert graph.incoming("group:domain-admins", MEMBER_OF) == incoming
    assert graph.incoming("group:domain-admins", "GenericAll") == []


def test_sessions_on_returns_users_with_a_session() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert graph.sessions_on("computer:ws01") == ["user:da"]
    assert graph.sessions_on("computer:dc01") == []


def test_groups_of_follows_membership_and_stops_at_depth() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert graph.groups_of("user:alice") == [
        "group:helpdesk",
        "group:tier2",
        "group:domain-admins",
    ]
    assert graph.groups_of("user:alice", max_depth=1) == ["group:helpdesk"]
    assert [group.name for group in graph.membership_groups("user:alice")] == [
        "HELPDESK",
        "TIER2 ADMINS",
        "DOMAIN ADMINS",
    ]
    assert graph.groups_of("group:domain-admins") == []


def test_groups_of_survives_a_membership_cycle() -> None:
    graph = load_data(
        {
            "objects": [
                {"id": "group:a", "name": "A", "type": "group"},
                {"id": "group:b", "name": "B", "type": "group"},
            ],
            "relations": [
                {"source": "group:a", "relation": "MemberOf", "target": "group:b"},
                {"source": "group:b", "relation": "MemberOf", "target": "group:a"},
            ],
        }
    )
    assert graph.groups_of("group:a") == ["group:b", "group:a"]


def test_descendants_walks_containment() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert graph.descendants("ou:admins") == ["group:domain-admins", "group:server-admins"]


def test_resolve_by_id_name_and_short_name() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert graph.resolve("user:alice").name == "ALICE"
    assert graph.resolve("USER:ALICE").name == "ALICE"
    assert graph.resolve("ALICE").name == "ALICE"
    assert graph.resolve("alice").name == "ALICE"
    assert graph.resolve("alice@corp.local").name == "ALICE"
    assert graph.resolve("CORP\\alice").name == "ALICE"


def test_resolve_reports_unknown_ambiguous_and_empty_references() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    with pytest.raises(ObjectNotFoundError, match="Object not found"):
        graph.resolve("nobody")
    with pytest.raises(ObjectNotFoundError, match="Empty object reference"):
        graph.resolve("   ")
    graph.add_object(ADObject(id="computer:alice", name="ALICE", type=COMPUTER))
    with pytest.raises(ObjectNotFoundError, match="ambiguous"):
        graph.resolve("ALICE")


def test_privilege_and_tier0_helpers() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert graph.is_privileged("group:domain-admins") is True
    assert graph.is_privileged("group:helpdesk") is True  # nested under Domain Admins
    assert graph.is_privileged("user:alice") is True  # nested under Domain Admins
    assert graph.is_privileged("user:bob") is False
    assert graph.is_privileged("user:missing") is False
    assert graph.is_tier0("group:domain-admins") is True
    assert graph.is_tier0("group:helpdesk") is True  # nested under a tier-0 group
    acl_graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert acl_graph.is_tier0("group:server-admins") is False
    assert graph.is_tier0("computer:dc01") is True
    assert graph.is_tier0("computer:ws01") is False
    assert graph.is_high_value("group:domain-admins") is True
    assert graph.is_high_value("user:bob") is False
    assert graph.is_high_value("nobody") is False
    assert graph.is_domain_controller("computer:dc01") is True
    assert graph.is_domain_controller("computer:ws01") is False
    assert graph.is_domain_controller("user:alice") is False
    assert graph.is_privileged_group("user:alice") is False


def test_domain_object_is_privileged_and_tier0() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert graph.is_privileged("domain:corp") is True
    assert graph.is_tier0("domain:corp") is True
    assert graph.is_high_value("domain:corp") is True


def test_high_value_flag_on_plain_object() -> None:
    graph = load_data(
        {
            "objects": [
                {
                    "id": "group:extra",
                    "name": "EXTRA",
                    "type": "group",
                    "properties": {"high_value": True},
                }
            ]
        }
    )
    assert graph.is_high_value("group:extra") is True


def test_by_type_and_containment_edge_relation() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert [obj.id for obj in graph.by_type("ou")] == ["ou:admins"]
    assert graph.by_type("gpo") == []
    assert graph.has_edge("ou:admins", "group:domain-admins", CONTAINS)
    assert ALLOWED_TO_DELEGATE not in graph.outgoing("user:dave")[0].relation


def test_dump_error_is_a_graph_error_sibling() -> None:
    assert issubclass(DumpError, Exception)
    assert not issubclass(DumpError, GraphError)
