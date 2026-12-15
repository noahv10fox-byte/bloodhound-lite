"""Tests for --exclude-relations on the path search."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bloodhound_lite.cli import main
from bloodhound_lite.loaders import load_data
from bloodhound_lite.paths import parse_relations, search_paths

DUMPS = Path(__file__).resolve().parent / "dumps"


def two_routes() -> object:
    """BOB reaches DOMAIN ADMINS either through groups or through two hosts."""
    return load_data(
        {
            "format": "bloodhound-lite",
            "domain": "CORP.LOCAL",
            "objects": [
                {"id": "user:bob", "name": "BOB", "type": "user"},
                {"id": "group:helpdesk", "name": "HELPDESK", "type": "group"},
                {"id": "group:da", "name": "DOMAIN ADMINS", "type": "group"},
                {"id": "computer:ws01", "name": "WS01.CORP.LOCAL", "type": "computer"},
            ],
            "relations": [
                {"source": "user:bob", "relation": "MemberOf", "target": "group:helpdesk"},
                {"source": "group:helpdesk", "relation": "GenericAll", "target": "group:da"},
                {"source": "user:bob", "relation": "AdminTo", "target": "computer:ws01"},
                {"source": "computer:ws01", "relation": "AdminTo", "target": "group:da"},
            ],
        }
    )


def hop_tuples(result) -> list[tuple[str, str, str]]:
    return [(step.source.id, step.relation, step.target.id) for step in result.steps]


def test_parse_relations_canonicalizes_and_dedupes() -> None:
    assert parse_relations(" admin to , MEMBEROF, AdminTo ") == ["AdminTo", "MemberOf"]


@pytest.mark.parametrize("raw", ["", ", ,"])
def test_parse_relations_rejects_empty_list(raw: str) -> None:
    with pytest.raises(ValueError, match="at least one relation"):
        parse_relations(raw)


def test_parse_relations_rejects_unknown_relation() -> None:
    with pytest.raises(ValueError, match="unknown relation"):
        parse_relations("MemberOf,Teleport")


def test_parse_relations_rejects_non_walkable_relation() -> None:
    with pytest.raises(ValueError, match="not a walkable hop"):
        parse_relations("HasSession")


def test_excluding_member_of_picks_the_other_route() -> None:
    graph = two_routes()
    full = search_paths(graph, "bob", "da", max_depth=4)
    routes = sorted(tuple(hop_tuples(result)) for result in full.results)
    assert routes == [
        (
            ("user:bob", "AdminTo", "computer:ws01"),
            ("computer:ws01", "AdminTo", "group:da"),
        ),
        (
            ("user:bob", "MemberOf", "group:helpdesk"),
            ("group:helpdesk", "GenericAll", "group:da"),
        ),
    ]
    filtered = search_paths(graph, "bob", "da", max_depth=4, exclude_relations="MemberOf")
    assert filtered.found is True
    assert hop_tuples(filtered.results[0]) == [
        ("user:bob", "AdminTo", "computer:ws01"),
        ("computer:ws01", "AdminTo", "group:da"),
    ]
    assert filtered.excluded_relations == ("MemberOf",)
    assert filtered.reachable == ("computer:ws01", "group:da", "user:bob")
    assert filtered.distances == {"user:bob": 0, "computer:ws01": 1, "group:da": 2}
    assert filtered.entry_points == (
        "computer:ws01",
        "group:da",
        "group:helpdesk",
        "user:bob",
    )
    assert filtered.entry_distances == {
        "group:da": 0,
        "computer:ws01": 1,
        "group:helpdesk": 1,
        "user:bob": 2,
    }


def test_all_paths_honors_excluded_relations() -> None:
    graph = load_data(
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
                {"source": "group:a", "relation": "MemberOf", "target": "group:da"},
                {"source": "user:root", "relation": "GenericAll", "target": "group:b"},
                {"source": "group:b", "relation": "GenericAll", "target": "group:da"},
            ],
        }
    )
    search = search_paths(
        graph, "root", "da", max_depth=4, all_paths=True, exclude_relations=["GenericAll"]
    )
    assert len(search.results) == 1
    assert hop_tuples(search.results[0]) == [
        ("user:root", "MemberOf", "group:a"),
        ("group:a", "MemberOf", "group:da"),
    ]
    assert search.excluded_relations == ("GenericAll",)


def test_excluding_all_walkable_relations_leaves_only_the_target() -> None:
    graph = two_routes()
    search = search_paths(
        graph,
        "bob",
        "da",
        max_depth=4,
        exclude_relations="MemberOf,GenericAll,AdminTo",
    )
    assert search.found is False
    assert [obj.id for obj in search.unreachable] == ["group:da"]
    assert search.reachable == ("user:bob",)
    assert search.distances == {"user:bob": 0}
    assert search.entry_points == ("group:da",)
    assert search.entry_distances == {"group:da": 0}
    assert search.truncated == ()


def test_empty_exclude_relations_keeps_the_full_search() -> None:
    graph = two_routes()
    search = search_paths(graph, "bob", "da", max_depth=4, exclude_relations="  ")
    assert search.excluded_relations == ()
    assert search.distances["group:helpdesk"] == 1
    assert search.entry_distances["group:helpdesk"] == 1


def test_json_contains_excluded_relations() -> None:
    search = search_paths(two_routes(), "bob", "da", max_depth=4, exclude_relations="MemberOf")
    payload = search.to_dict()
    assert payload["excluded_relations"] == ["MemberOf"]


def test_cli_exclude_relations_text_and_exit_code(capsys) -> None:
    code = main(
        [
            "paths",
            str(DUMPS / "nested_groups.json"),
            "--from",
            "alice",
            "--to",
            "DOMAIN ADMINS",
            "--exclude-relations",
            "MemberOf",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Excluding relations: MemberOf" in out
    assert "No path found from ALICE (user) within depth 8." in out
    assert "unreachable: DOMAIN ADMINS (group)" in out


def test_cli_exclude_relations_json(capsys) -> None:
    code = main(
        [
            "paths",
            str(DUMPS / "nested_groups.json"),
            "--from",
            "alice",
            "--to",
            "DOMAIN ADMINS",
            "--exclude-relations",
            "memberof",
            "--format",
            "json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["excluded_relations"] == ["MemberOf"]
    assert payload["paths"] == []
    assert payload["reachable"] == ["user:alice"]


def test_cli_rejects_unknown_relation_with_exit_two(capsys) -> None:
    code = main(
        [
            "paths",
            str(DUMPS / "nested_groups.json"),
            "--from",
            "alice",
            "--to",
            "DOMAIN ADMINS",
            "--exclude-relations",
            "Nope",
        ]
    )
    assert code == 2
    err = capsys.readouterr().err
    assert "unknown relation for --exclude-relations: 'Nope'" in err
    assert "Traceback" not in err
