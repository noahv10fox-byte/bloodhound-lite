"""Path search tests: exact hops, depth limits and unreachable targets."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from bloodhound_lite.loaders import load_data, load_dump
from bloodhound_lite.model import Graph, ObjectNotFoundError
from bloodhound_lite.paths import edge_evidence, explain_edge, parse_targets, search_paths

DUMPS = Path(__file__).resolve().parent / "dumps"


def hop_tuples(result) -> list[tuple[str, str, str]]:
    return [(step.source.id, step.relation, step.target.id) for step in result.steps]


def diamond_graph() -> Graph:
    """Two shortest paths from user:root to group:da, both of length 2."""
    return load_data(
        {
            "format": "bloodhound-lite",
            "domain": "CORP.LOCAL",
            "objects": [
                {"id": "user:root", "name": "ROOT", "type": "user"},
                {"id": "group:a", "name": "A", "type": "group"},
                {"id": "group:b", "name": "B", "type": "group"},
                {"id": "group:da", "name": "DOMAIN ADMINS", "type": "group"},
            ],
            "relations": [
                {"source": "user:root", "relation": "MemberOf", "target": "group:a"},
                {"source": "user:root", "relation": "MemberOf", "target": "group:b"},
                {"source": "group:a", "relation": "MemberOf", "target": "group:da"},
                {"source": "group:b", "relation": "MemberOf", "target": "group:da"},
            ],
        }
    )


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


def test_all_shortest_paths_are_returned() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5)
    assert [result.node_ids() for result in search.results] == [
        ("user:root", "group:a", "group:da"),
        ("user:root", "group:b", "group:da"),
    ]
    assert search.truncated == ()
    assert search.limit == 10


def test_limit_caps_the_paths_and_marks_the_result() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, limit=1)
    assert len(search.results) == 1
    assert search.results[0].node_ids() == ("user:root", "group:a", "group:da")
    assert search.truncated == ("group:da",)


def test_through_filters_paths() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, through=["group:a"])
    assert [result.node_ids() for result in search.results] == [
        ("user:root", "group:a", "group:da"),
    ]
    assert search.through == ("group:a",)


def test_avoid_removes_an_object_from_the_search() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, avoid=["group:a"])
    assert [result.node_ids() for result in search.results] == [
        ("user:root", "group:b", "group:da"),
    ]
    assert search.avoid == ("group:a",)


def test_avoiding_a_target_makes_it_unreachable() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, avoid="DA")
    assert search.results == ()
    assert [obj.id for obj in search.unreachable] == ["group:da"]


def test_avoiding_the_source_is_an_error() -> None:
    graph = diamond_graph()
    with pytest.raises(ValueError, match="also listed in --avoid"):
        search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, avoid=["root"])


def test_limit_must_be_positive() -> None:
    graph = diamond_graph()
    with pytest.raises(ValueError, match="--limit must be 1 or more"):
        search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, limit=0)


def test_hop_evidence_names_the_source_of_the_permission() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    search = search_paths(graph, "helpdesk1", "DOMAIN ADMINS", max_depth=8)
    step = search.results[0].steps[0]
    assert step.evidence == (
        "ACE GenericAll on OU=ADMINS,DC=CORP,DC=LOCAL, inherited by DOMAIN ADMINS"
    )
    nested = load_dump(DUMPS / "nested_groups.json")
    membership = search_paths(nested, "alice", "group:helpdesk", max_depth=2).results[0].steps[0]
    assert membership.evidence == "group membership: ALICE is a member of HELPDESK"


def test_edge_evidence_covers_the_other_relation_kinds() -> None:
    graph = load_dump(DUMPS / "large_enterprise.json")
    admin = search_paths(graph, "admin01", "computer:pc010", max_depth=1).results[0].steps[0]
    assert admin.evidence.startswith("local group:")
    session_graph = load_dump(DUMPS / "nested_groups.json")
    edge = next(edge for edge in session_graph.edges if edge.relation == "AdminTo")
    admin_to = edge_evidence(
        edge, session_graph.objects[edge.source], session_graph.objects[edge.target]
    )
    assert admin_to == "local group: DA.ADMIN is in the local Administrators of DC01.CORP.LOCAL"
    gpo_graph = load_dump(DUMPS / "bloodhound_mini.json")
    link = next(edge for edge in gpo_graph.edges if edge.relation == "GPLink")
    assert edge_evidence(link, gpo_graph.objects[link.source], gpo_graph.objects[link.target]) == (
        "GPO link: OU=Admins,DC=corp,DC=local has Baseline GPO linked"
    )


def test_search_of_the_large_dump_with_depth_12_is_fast() -> None:
    graph = load_dump(DUMPS / "large_enterprise.json")
    started = time.perf_counter()
    search = search_paths(graph, "deepuser", "DOMAIN ADMINS", max_depth=12)
    elapsed = time.perf_counter() - started
    assert search.found is True
    assert search.results[0].length == 11
    assert elapsed < 5.0, f"search took {elapsed:.3f}s"


def test_explain_edge_handles_unknown_relations() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    edge = next(edge for edge in graph.edges if edge.relation == "MemberOf")
    source = graph.objects[edge.source]
    target = graph.objects[edge.target]
    assert explain_edge(edge, source, target) == "ALICE is a member of HELPDESK"
    odd = type(edge)(source=edge.source, target=edge.target, relation="TeleportsTo")
    assert explain_edge(odd, source, target) == "ALICE has TeleportsTo over HELPDESK"


def test_entry_points_reverse_reachability() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5)
    assert search.entry_points == ("group:a", "group:b", "group:da", "user:root")
    assert search.entry_distances == {
        "group:a": 1,
        "group:b": 1,
        "group:da": 0,
        "user:root": 2,
    }


def test_entry_points_one_hop() -> None:
    graph = diamond_graph()
    search = search_paths(graph, "root", "group:a", max_depth=1)
    assert search.entry_points == ("group:a", "user:root")
    assert search.entry_distances["user:root"] == 1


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
