"""Rendering tests: the text and JSON shapes the CLI prints."""

from __future__ import annotations

import json
from pathlib import Path

from bloodhound_lite.findings import CATEGORIES, collect_findings
from bloodhound_lite.loaders import load_data, load_dump
from bloodhound_lite.paths import search_paths
from bloodhound_lite.render import load_counts, render_findings, render_load, render_paths

DUMPS = Path(__file__).resolve().parent / "dumps"


def test_load_text() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    text = render_load(graph)
    assert text.splitlines() == [
        "Domain: CORP.LOCAL",
        "Objects: 8",
        "  computer   2",
        "  group      3",
        "  user       3",
        "Edges: 6 (walkable 6, derived 0)",
    ]


def test_load_text_reports_warnings() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert "Warnings: 1" in render_load(graph)


def test_load_json() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    payload = json.loads(render_load(graph, "json"))
    assert payload["domain"] == "CORP.LOCAL"
    assert payload["objects"] == 14
    assert payload["object_types"]["group"] == 3
    assert payload["derived_edges"] >= 2
    assert payload["warnings"] == []
    assert load_counts(graph)["edges"] == len(graph.edges)


def test_load_text_without_domain() -> None:
    graph = load_dump(DUMPS / "clean.json")
    graph.domain = None
    assert render_load(graph).startswith("Domain: (unknown)")


def test_paths_text_with_a_path() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    text = render_paths(search_paths(graph, "alice", "DOMAIN ADMINS", max_depth=8))
    assert "Source: ALICE (user)" in text
    assert "Max depth: 8" in text
    assert "Target: DOMAIN ADMINS (group)" in text
    assert "Limit: 10 path(s) per target" in text
    assert "Path 1 of 1 (length 3)" in text
    assert "1. ALICE (user) -[MemberOf]-> HELPDESK (group)" in text
    assert "ALICE is a member of HELPDESK" in text
    assert "why:" not in text


def test_paths_text_without_a_path() -> None:
    graph = load_dump(DUMPS / "clean.json")
    text = render_paths(search_paths(graph, "WS10", "carol", max_depth=1))
    assert "No path found from WS10.CLEAN.EXAMPLE (computer) within depth 1." in text


def test_paths_text_for_a_self_target() -> None:
    graph = load_dump(DUMPS / "clean.json")
    text = render_paths(search_paths(graph, "carol", "carol", max_depth=2))
    assert "The source is the target." in text


def test_paths_text_lists_unreachable_targets_next_to_a_path() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    text = render_paths(search_paths(graph, "helpdesk1", "DOMAIN ADMINS,DC01", max_depth=8))
    assert "Unreachable targets:" in text
    assert "DC01.CORP.LOCAL (computer)" in text


def test_paths_text_with_explain_edges() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    search = search_paths(graph, "helpdesk1", "DOMAIN ADMINS", max_depth=8)
    plain = render_paths(search)
    explained = render_paths(search, explain_edges=True)
    assert "why:" not in plain
    assert (
        "why: ACE GenericAll on OU=ADMINS,DC=CORP,DC=LOCAL, inherited by DOMAIN ADMINS" in explained
    )


def test_paths_text_shows_several_paths_and_the_limit() -> None:
    graph = load_data(
        {
            "format": "bloodhound-lite",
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
    text = render_paths(search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5))
    assert "Path 1 of 2 (length 2)" in text
    assert "Path 2 of 2 (length 2)" in text
    capped = render_paths(search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, limit=1))
    assert "Path 1 of 1 (length 2)" in capped
    assert "More shortest paths exist, only the first 1 are shown." in capped
    avoided = render_paths(
        search_paths(graph, "root", "DOMAIN ADMINS", max_depth=5, avoid=["group:a"])
    )
    assert "Avoiding: group:a" in avoided


def test_paths_json() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    payload = json.loads(
        render_paths(search_paths(graph, "alice", "DA.ADMIN", max_depth=2), "json")
    )
    assert payload["paths"] == []
    assert payload["unreachable"][0]["id"] == "user:da"


def test_findings_text() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    text = render_findings(collect_findings(graph))
    lines = text.splitlines()
    assert lines[0] == "Findings:"
    assert lines[1].startswith("  [critical] admin_session_untrusted")
    assert "Summary: 3 critical, 0 high, 0 medium, 0 low - 3 finding(s)" in text


def test_findings_text_empty() -> None:
    graph = load_dump(DUMPS / "clean.json")
    assert render_findings(collect_findings(graph)) == "No findings."


def test_findings_json() -> None:
    graph = load_dump(DUMPS / "clean.json")
    payload = json.loads(render_findings(collect_findings(graph), "json"))
    assert payload["findings"] == []
    assert payload["summary"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": 0,
        "by_category": dict.fromkeys(CATEGORIES, 0),
    }
