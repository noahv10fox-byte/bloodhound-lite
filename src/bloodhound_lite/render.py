"""Text and JSON output for the three commands."""

from __future__ import annotations

import json

from bloodhound_lite.findings import FindingsReport
from bloodhound_lite.model import Graph
from bloodhound_lite.paths import PathSearch


def _dumps(payload: object) -> str:
    return json.dumps(payload, indent=2, sort_keys=False)


def load_counts(graph: Graph) -> dict[str, object]:
    """Summary of the graph, shared by the text and JSON output."""
    types: dict[str, int] = {}
    for obj in graph.objects.values():
        types[obj.type] = types.get(obj.type, 0) + 1
    walkable = sum(1 for edge in graph.edges if edge.derived_from is None)
    derived = len(graph.edges) - walkable
    return {
        "domain": graph.domain,
        "objects": len(graph.objects),
        "object_types": dict(sorted(types.items())),
        "edges": len(graph.edges),
        "walkable_edges": walkable,
        "derived_edges": derived,
        "warnings": list(graph.warnings),
    }


def render_load(graph: Graph, output_format: str = "text") -> str:
    counts = load_counts(graph)
    if output_format == "json":
        return _dumps(counts)
    lines = [f"Domain: {graph.domain or '(unknown)'}"]
    lines.append(f"Objects: {counts['objects']}")
    object_types = counts["object_types"]
    assert isinstance(object_types, dict)
    for name, count in object_types.items():
        lines.append(f"  {name:<10} {count}")
    lines.append(
        f"Edges: {counts['edges']} (walkable {counts['walkable_edges']}, "
        f"derived {counts['derived_edges']})"
    )
    if graph.warnings:
        lines.append(f"Warnings: {len(graph.warnings)}")
    return "\n".join(lines)


def render_paths(search: PathSearch, output_format: str = "text") -> str:
    if output_format == "json":
        return _dumps(search.to_dict())
    lines = [f"Source: {search.source.label}", f"Max depth: {search.max_depth}"]
    if not search.results:
        lines.append("")
        lines.append(f"No path found from {search.source.label} within depth {search.max_depth}.")
        for target in search.unreachable:
            lines.append(f"  unreachable: {target.label}")
        return "\n".join(lines)

    for result in search.results:
        lines.append("")
        lines.append(f"Target: {result.target.label}")
        if result.length == 0:
            lines.append("  The source is the target.")
            continue
        lines.append(f"  Path length: {result.length}")
        for number, step in enumerate(result.steps, start=1):
            lines.append(
                f"  {number}. {step.source.label} -[{step.relation}]-> {step.target.label}"
            )
            lines.append(f"     {step.explanation}")
    if search.unreachable:
        lines.append("")
        lines.append("Unreachable targets:")
        for target in search.unreachable:
            lines.append(f"  {target.label}")
    return "\n".join(lines)


def render_findings(report: FindingsReport, output_format: str = "text") -> str:
    if output_format == "json":
        return _dumps(report.to_dict())
    if not report.findings:
        return "No findings."
    lines = ["Findings:"]
    width = max(len(finding.category) for finding in report.findings)
    for finding in report.findings:
        lines.append(f"  [{finding.severity:<8}] {finding.category:<{width}}  {finding.title}")
    counts = report.counts()
    summary = ", ".join(
        f"{counts[severity]} {severity}" for severity in counts if severity != "total"
    )
    lines.append("")
    lines.append(f"Summary: {summary} - {counts['total']} finding(s)")
    return "\n".join(lines)
