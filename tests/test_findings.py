"""Findings tests: exact categories, severities and objects."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from bloodhound_lite.findings import (
    CATEGORIES,
    LOCAL_ADMIN_THRESHOLD,
    FindingsReport,
    collect_findings,
)
from bloodhound_lite.loaders import load_data, load_dump
from bloodhound_lite.model import Graph

DUMPS = Path(__file__).resolve().parent / "dumps"


def triples(graph: Graph) -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (finding.category, finding.severity, finding.objects)
        for finding in collect_findings(graph).findings
    ]


def test_nested_group_findings_from_the_small_dump() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    assert triples(graph) == [
        ("admin_session_untrusted", "critical", ("user:da", "computer:ws01")),
        ("nested_groups", "critical", ("group:helpdesk", "group:domain-admins")),
        ("nested_groups", "critical", ("group:tier2", "group:domain-admins")),
    ]


def test_nested_group_detail_reports_the_hop_count() -> None:
    graph = load_dump(DUMPS / "nested_groups.json")
    report = collect_findings(graph)
    helpdesk = next(
        finding for finding in report.findings if finding.objects[0] == "group:helpdesk"
    )
    assert helpdesk.extra["hops"] == "2"
    assert "2 membership step(s)" in helpdesk.detail
    assert helpdesk.blocks is True


def test_findings_of_the_acl_dump() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    assert triples(graph) == [
        ("admin_session_untrusted", "critical", ("user:da", "computer:ws01")),
        ("dangerous_acl", "critical", ("user:helpdesk1", "group:domain-admins")),
        ("constrained_delegation", "high", ("user:svc-backup", "computer:dc01")),
        (
            "stale_admin_password",
            "high",
            ("user:dave", "computer:sql01", "computer:ws01", "computer:ws02"),
        ),
        ("unconstrained_delegation", "high", ("user:web",)),
        ("asrep_roastable", "medium", ("user:svc-backup",)),
        ("kerberoastable", "medium", ("user:dave",)),
        ("kerberoastable", "medium", ("user:svc-backup",)),
    ]


def test_dangerous_acl_records_the_relation_and_the_inheritance() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    report = collect_findings(graph)
    acl = next(finding for finding in report.findings if finding.category == "dangerous_acl")
    assert acl.extra["relation"] == "GenericAll"
    assert acl.extra["derived_from"] == "OU=ADMINS,DC=CORP,DC=LOCAL"
    assert "Inherited from OU=ADMINS,DC=CORP,DC=LOCAL." in acl.detail


def test_findings_of_the_bloodhound_export() -> None:
    graph = load_dump(DUMPS / "bloodhound_mini.json")
    assert triples(graph) == [
        ("dangerous_acl", "critical", ("S-1-5-21-1-1003", "S-1-5-21-1")),
        ("nested_groups", "critical", ("S-1-5-21-1-2001", "S-1-5-21-1-2002")),
        ("asrep_roastable", "medium", ("S-1-5-21-1-1002",)),
        ("kerberoastable", "medium", ("S-1-5-21-1-1003",)),
    ]


def test_protocol_delegation_and_admincount_findings() -> None:
    graph = load_dump(DUMPS / "delegation_and_admincount.json")
    assert triples(graph) == [
        ("protocol_delegation", "critical", ("computer:dc02",)),
        ("protocol_delegation", "high", ("computer:jump01",)),
        ("admincount_anomaly", "medium", ("user:legacy",)),
    ]


def test_protocol_delegation_detail_and_extra() -> None:
    graph = load_dump(DUMPS / "delegation_and_admincount.json")
    finding = next(
        finding for finding in collect_findings(graph).findings if finding.severity == "critical"
    )
    assert finding.extra == {"delegation": "protocol transition"}
    assert "protocol transition" in finding.detail


def test_protocol_delegation_is_only_reported_for_computers() -> None:
    graph = acl_dump(
        [
            {
                "id": "user:svc",
                "name": "SVC",
                "type": "user",
                "properties": {"trusted_to_auth_for_delegation": True},
            }
        ],
        [],
    )
    assert collect_findings(graph).findings == ()


def test_admincount_anomaly_is_not_reported_inside_a_privileged_group() -> None:
    graph = acl_dump(
        [
            {"id": "group:domain-admins", "name": "DOMAIN ADMINS", "type": "group"},
            {
                "id": "user:da",
                "name": "DA",
                "type": "user",
                "properties": {"admin_count": 1},
                "relations": [{"relation": "MemberOf", "target": "group:domain-admins"}],
            },
        ],
        [],
    )
    assert collect_findings(graph).findings == ()


def test_admincount_anomaly_ignores_zero_and_missing_counts() -> None:
    graph = acl_dump(
        [
            {"id": "user:zero", "name": "ZERO", "type": "user", "properties": {"admin_count": 0}},
            {"id": "user:none", "name": "NONE", "type": "user"},
        ],
        [],
    )
    assert collect_findings(graph).findings == ()


def test_admincount_anomaly_counts_through_nested_groups() -> None:
    graph = acl_dump(
        [
            {"id": "group:server-operators", "name": "SERVER OPERATORS", "type": "group"},
            {"id": "group:ops", "name": "OPS", "type": "group"},
            {
                "id": "user:legacy",
                "name": "LEGACY",
                "type": "user",
                "properties": {"admin_count": 2},
                "relations": [{"relation": "MemberOf", "target": "group:ops"}],
            },
        ],
        [{"source": "group:ops", "relation": "MemberOf", "target": "group:server-operators"}],
    )
    # user:legacy reaches a privileged group, so the adminCount is not an anomaly
    categories = [finding.category for finding in collect_findings(graph).findings]
    assert "admincount_anomaly" not in categories


def test_protocol_delegation_on_a_bloodhound_export() -> None:
    graph = load_data(
        {
            "computers": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-4001",
                    "Properties": {"name": "APP01.CORP.LOCAL", "trustedtoauth": True},
                }
            ]
        }
    )
    assert triples(graph) == [("protocol_delegation", "high", ("S-1-5-21-1-4001",))]


def test_clean_dump_has_no_findings() -> None:
    graph = load_dump(DUMPS / "clean.json")
    report = collect_findings(graph)
    assert report.findings == ()
    assert report.blocking is False
    assert report.counts()["total"] == 0
    assert report.to_dict()["summary"]["total"] == 0  # type: ignore[index]


def test_summary_counts_and_json_shape() -> None:
    graph = load_dump(DUMPS / "acl_on_admin_ou.json")
    report = collect_findings(graph)
    counts = report.counts()
    assert counts["critical"] == 2
    assert counts["high"] == 3
    assert counts["medium"] == 3
    assert counts["low"] == 0
    assert counts["total"] == 8
    by_category = report.by_category()
    assert set(by_category) == set(CATEGORIES)
    assert by_category["kerberoastable"] == 2
    payload = report.to_dict()
    assert payload["summary"]["by_category"]["dangerous_acl"] == 1  # type: ignore[index]
    first = payload["findings"][0]  # type: ignore[index]
    assert first["severity"] == "critical"  # type: ignore[index]
    assert isinstance(first["objects"], list)  # type: ignore[index]


def test_large_dump_is_processed_quickly() -> None:
    started = time.monotonic()
    graph = load_dump(DUMPS / "large_enterprise.json")
    report = collect_findings(graph)
    elapsed = time.monotonic() - started
    assert len(graph.objects) >= 200
    assert elapsed < 10.0
    assert report.counts()["critical"] >= 1
    assert any(finding.category == "nested_groups" for finding in report.findings)


def acl_dump(objects: list[dict[str, Any]], relations: list[dict[str, str]]) -> Graph:
    return load_data({"objects": objects, "relations": relations})


def test_acl_from_a_privileged_principal_is_not_reported() -> None:
    graph = acl_dump(
        [
            {"id": "group:domain-admins", "name": "DOMAIN ADMINS", "type": "group"},
            {
                "id": "group:other",
                "name": "OTHER",
                "type": "group",
                "properties": {"high_value": 1},
            },
            {
                "id": "user:da",
                "name": "DA",
                "type": "user",
                "relations": [{"relation": "MemberOf", "target": "group:domain-admins"}],
            },
        ],
        [{"source": "user:da", "relation": "GenericAll", "target": "group:other"}],
    )
    assert collect_findings(graph).findings == ()


def test_acl_severity_is_high_for_a_high_value_target_that_is_not_tier0() -> None:
    graph = acl_dump(
        [
            {
                "id": "group:finance",
                "name": "FINANCE",
                "type": "group",
                "properties": {"highvalue": True},
            },
            {"id": "user:mallory", "name": "MALLORY", "type": "user"},
        ],
        [{"source": "user:mallory", "relation": "WriteOwner", "target": "group:finance"}],
    )
    assert triples(graph) == [("dangerous_acl", "high", ("user:mallory", "group:finance"))]


def test_acl_on_an_object_without_children_is_ignored() -> None:
    graph = acl_dump(
        [
            {"id": "ou:empty", "name": "OU=EMPTY", "type": "ou"},
            {"id": "user:mallory", "name": "MALLORY", "type": "user"},
        ],
        [{"source": "user:mallory", "relation": "GenericAll", "target": "ou:empty"}],
    )
    assert collect_findings(graph).findings == ()


def test_disabled_accounts_are_not_roastable() -> None:
    graph = acl_dump(
        [
            {
                "id": "user:old",
                "name": "OLD",
                "type": "user",
                "properties": {"enabled": False, "spn": ["svc/old"], "preauth_required": False},
            }
        ],
        [],
    )
    assert collect_findings(graph).findings == ()


def test_kerberoastable_computer_account() -> None:
    graph = acl_dump(
        [
            {
                "id": "computer:app01",
                "name": "APP01",
                "type": "computer",
                "properties": {"spn": ["HOST/APP01.corp.local"]},
            }
        ],
        [],
    )
    assert triples(graph) == [("kerberoastable", "medium", ("computer:app01",))]


def test_tier0_identity_makes_roasting_critical() -> None:
    graph = acl_dump(
        [
            {"id": "group:domain-admins", "name": "DOMAIN ADMINS", "type": "group"},
            {
                "id": "user:da",
                "name": "DA",
                "type": "user",
                "properties": {"spn": ["krbtgt/CORP"]},
                "relations": [{"relation": "MemberOf", "target": "group:domain-admins"}],
            },
        ],
        [],
    )
    assert triples(graph) == [("kerberoastable", "critical", ("user:da",))]


def test_privileged_but_not_tier0_identity_is_high() -> None:
    graph = acl_dump(
        [
            {
                "id": "group:server-operators",
                "name": "SERVER OPERATORS",
                "type": "group",
            },
            {
                "id": "user:op",
                "name": "OP",
                "type": "user",
                "properties": {"preauth_required": False},
                "relations": [{"relation": "MemberOf", "target": "group:server-operators"}],
            },
        ],
        [],
    )
    assert triples(graph) == [("asrep_roastable", "high", ("user:op",))]


def test_nested_group_into_a_privileged_group_that_is_not_tier0_is_high() -> None:
    graph = acl_dump(
        [
            {"id": "group:server-operators", "name": "SERVER OPERATORS", "type": "group"},
            {"id": "group:ops", "name": "OPS", "type": "group"},
        ],
        [{"source": "group:ops", "relation": "MemberOf", "target": "group:server-operators"}],
    )
    assert triples(graph) == [("nested_groups", "high", ("group:ops", "group:server-operators"))]


def test_unconstrained_delegation_on_a_domain_controller_is_critical() -> None:
    graph = acl_dump(
        [
            {
                "id": "computer:dc02",
                "name": "DC02",
                "type": "computer",
                "properties": {"is_dc": True, "unconstrained_delegation": True},
            }
        ],
        [],
    )
    assert triples(graph) == [("unconstrained_delegation", "critical", ("computer:dc02",))]


def test_constrained_delegation_to_a_plain_computer_is_medium() -> None:
    graph = acl_dump(
        [
            {"id": "user:svc", "name": "SVC", "type": "user"},
            {"id": "computer:app02", "name": "APP02", "type": "computer"},
        ],
        [{"source": "user:svc", "relation": "AllowedToDelegate", "target": "computer:app02"}],
    )
    assert triples(graph) == [("constrained_delegation", "medium", ("user:svc", "computer:app02"))]


def test_session_on_a_trusted_computer_is_not_reported() -> None:
    graph = acl_dump(
        [
            {"id": "group:domain-admins", "name": "DOMAIN ADMINS", "type": "group"},
            {
                "id": "user:da",
                "name": "DA",
                "type": "user",
                "relations": [{"relation": "MemberOf", "target": "group:domain-admins"}],
            },
            {
                "id": "computer:jump01",
                "name": "JUMP01",
                "type": "computer",
                "properties": {"trusted": True},
            },
        ],
        [{"source": "user:da", "relation": "HasSession", "target": "computer:jump01"}],
    )
    assert collect_findings(graph).findings == ()


def test_session_of_an_unprivileged_user_is_not_reported() -> None:
    graph = acl_dump(
        [
            {"id": "user:plain", "name": "PLAIN", "type": "user"},
            {"id": "computer:pc01", "name": "PC01", "type": "computer"},
        ],
        [{"source": "user:plain", "relation": "HasSession", "target": "computer:pc01"}],
    )
    assert collect_findings(graph).findings == ()


def test_stale_admin_needs_the_threshold() -> None:
    relations = [
        {
            "source": "user:old",
            "relation": "AdminTo",
            "target": f"computer:pc{index}",
        }
        for index in range(LOCAL_ADMIN_THRESHOLD)
    ]
    objects: list[dict[str, Any]] = [
        {
            "id": "user:old",
            "name": "OLD",
            "type": "user",
            "properties": {"password_never_expires": True},
        },
        *(
            {"id": f"computer:pc{index}", "name": f"PC{index}", "type": "computer"}
            for index in range(LOCAL_ADMIN_THRESHOLD)
        ),
    ]
    graph = acl_dump(objects, relations[: LOCAL_ADMIN_THRESHOLD - 1])
    assert collect_findings(graph).findings == ()
    graph = acl_dump(objects, relations)
    assert triples(graph) == [
        (
            "stale_admin_password",
            "high",
            (
                "user:old",
                *(f"computer:pc{index}" for index in range(LOCAL_ADMIN_THRESHOLD)),
            ),
        )
    ]


def test_stale_admin_counts_admin_rights_held_by_a_group() -> None:
    graph = acl_dump(
        [
            {
                "id": "user:old",
                "name": "OLD",
                "type": "user",
                "properties": {"password_never_expires": True},
                "relations": [{"relation": "MemberOf", "target": "group:pc-admins"}],
            },
            {"id": "group:pc-admins", "name": "PC ADMINS", "type": "group"},
            {"id": "computer:pc1", "name": "PC1", "type": "computer"},
            {"id": "computer:pc2", "name": "PC2", "type": "computer"},
            {"id": "computer:pc3", "name": "PC3", "type": "computer"},
        ],
        [
            {"source": "group:pc-admins", "relation": "AdminTo", "target": "computer:pc1"},
            {"source": "group:pc-admins", "relation": "AdminTo", "target": "computer:pc2"},
            {"source": "group:pc-admins", "relation": "AdminTo", "target": "computer:pc3"},
        ],
    )
    report = collect_findings(graph)
    assert [finding.category for finding in report.findings] == ["stale_admin_password"]
    assert "3 computers" in report.findings[0].title


def test_report_without_findings_does_not_block() -> None:
    report = FindingsReport(findings=())
    assert report.blocking is False
    assert report.findings == ()


def test_rbcd_finding_from_dump() -> None:
    graph = load_dump(DUMPS / "rbcd.json")
    assert triples(graph) == [("rbcd", "high", ("user:attacker", "computer:dc01"))]


def test_circular_group_findings() -> None:
    graph = load_dump(DUMPS / "circular_groups.json")
    assert triples(graph) == [
        ("circular_groups", "medium", ("group:a",)),
        ("circular_groups", "medium", ("group:b",)),
    ]
