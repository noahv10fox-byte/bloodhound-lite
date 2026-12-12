"""Path search tests: exact hops, depth limits and unreachable targets."""

from __future__ import annotations

from pathlib import Path

import pytest

from bloodhound_lite.loaders import load_dump
from bloodhound_lite.model import ObjectNotFoundError
from bloodhound_lite.paths import explain_edge, parse_targets, search_paths

DUMPS = Path(__file__).resolve().parent / "dumps"


def hop_tuples(result) -> list[tuple[str, str, str]]:
    return [(step.source.id, step.relation, step.target.id) for step in result.steps]


def test_path_from_user_to_domain_admin_through_nested_groups() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    search = search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=8)
    assert search.found is True
    assert search.unreachable == ()
    result = search.results[0]
    assert hop_tuples(result) == [
        ("user:alice", "MemberOf", "group:helpdesk"),
        ("group:helpdesk", "MemberOf", "group:tier2"),
        ("group:tier2", "MemberOf", "group:domain-admins"),
    ]
    assert result.node_ids() == (
        "user:alice",
        "group:helpdesk",
        "group:tier2",
        "group:domain-admins",
    )
    assert [step.source.name for step in result.steps] == ["ALICE", "HELPDESK", "TIER2 ADMINS"]
    assert result.length == 3
    assert result.relations() == ("MemberOf", "MemberOf", "MemberOf")
    assert result.steps[0].explanation == "ALICE is a member of HELPDESK"


def test_path_through_an_acl_inherited_from_an_ou() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    search = search_paths(graph, "HELPDESK1", "DOMAIN ADMINS", max_depth=8)
    result = search.results[0]
    assert hop_tuples(result) == [("user:helpdesk1", "GenericAll", "group:domain-admins")]
    assert result.steps[0].derived_from == "OU=ADMINS,DC=CORP,DC=LOCAL"
    assert "inherited from OU=ADMINS,DC=CORP,DC=LOCAL" in result.steps[0].explanation


def test_uses_the_shortest_path_not_the_first_one() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    search = search_paths(graph, "helpdesk1", "group:server-admins", max_depth=8)
    assert hop_tuples(search.results[0]) == [
        ("user:helpdesk1", "GenericAll", "group:server-admins")
    ]


def test_multiple_targets_and_unreachable_targets() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    search = search_paths(graph, "helpdesk1", "DOMAIN ADMINS,DA.ADMIN,DC01", max_depth=8)
    assert len(search.results) == 1
    assert [obj.id for obj in search.unreachable] == ["user:da", "computer:dc01"]
    assert search.found is True


def test_max_depth_cuts_the_search() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    short = search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=2)
    assert short.found is False
    assert [obj.id for obj in short.unreachable] == ["group:domain-admins"]
    exact = search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=3)
    assert exact.found is True


def test_long_chain_needs_the_matching_depth() -> None:
    graph = load_dump(DUMPS / "large_enterprise.json")
    shallow = search_paths(graph, "deepuser", "DOMAIN ADMINS", max_depth=10)
    assert shallow.found is False
    deep = search_paths(graph, "deepuser", "DOMAIN ADMINS", max_depth=11)
    assert deep.found is True
    assert deep.results[0].length == 11


def test_target_equal_to_source_is_a_zero_length_path() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    search = search_paths(graph, "alice", "alice", max_depth=4)
    assert search.found is True
    assert search.results[0].length == 0
    assert search.results[0].node_ids() == ("user:alice",)


def test_search_accepts_a_list_of_targets() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    search = search_paths(graph, "alice", ["group:helpdesk", "group:tier2"], max_depth=4)
    assert [result.length for result in search.results] == [1, 2]


def test_unknown_references_raise() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    with pytest.raises(ObjectNotFoundError):
        search_paths(graph, "ghost", "DOMAIN ADMINS", max_depth=4)
    with pytest.raises(ObjectNotFoundError):
        search_paths(graph, "alice", "ghost", max_depth=4)


def test_invalid_max_depth_raises() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    with pytest.raises(ValueError, match="--max-depth must be 1 or more"):
        search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=0)


def test_parse_targets() -> None:
    assert parse_targets("a, b ,,") == ["a", "b"]
    with pytest.raises(ObjectNotFoundError, match="at least one object"):
        parse_targets(" , ")


def test_explain_edge_handles_unknown_relations() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    edge = next(edge for edge in graph.edges if edge.relation == "MemberOf")
    source = graph.objects[edge.source]
    target = graph.objects[edge.target]
    assert explain_edge(edge, source, target) == "ALICE is a member of HELPDESK"
    odd = type(edge)(source=edge.source, target=edge.target, relation="TeleportsTo")
    assert explain_edge(odd, source, target) == "ALICE has TeleportsTo over HELPDESK"


def test_json_payload_shape() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    payload = search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=8).to_dict()
    assert payload["source"] == {"id": "user:alice", "name": "ALICE", "type": "user"}
    assert payload["max_depth"] == 8
    assert payload["unreachable"] == []
    path = payload["paths"][0]
    assert path["length"] == 3
    assert path["relations"] == ["MemberOf", "MemberOf", "MemberOf"]
    assert path["nodes"][-1] == "group:domain-admins"
    assert path["hops"][0]["from"]["id"] == "user:alice"
    assert path["hops"][0]["to"]["id"] == "group:helpdesk"
    assert path["hops"][0]["explanation"] == "ALICE is a member of HELPDESK"
    assert path["hops"][0]["derived_from"] is None
