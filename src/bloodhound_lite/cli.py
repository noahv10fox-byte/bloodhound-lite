"""Command line interface: load, paths and findings."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from bloodhound_lite import __version__
from bloodhound_lite.findings import collect_findings
from bloodhound_lite.loaders import load_dump
from bloodhound_lite.model import BloodhoundLiteError, DumpError, Graph, GraphError
from bloodhound_lite.paths import DEFAULT_LIMIT, DEFAULT_MAX_DEPTH, parse_targets, search_paths
from bloodhound_lite.render import render_findings, render_load, render_paths

FORMATS = ("text", "json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bloodhound-lite",
        description="Find Active Directory attack paths and misconfigurations in a JSON dump.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    load = subparsers.add_parser("load", help="Build the graph and print a summary")
    load.add_argument("dump", help="Path to the JSON dump")
    load.add_argument("--format", choices=FORMATS, default="text", help="Output format")

    paths = subparsers.add_parser("paths", help="Search attack paths between objects")
    paths.add_argument("dump", help="Path to the JSON dump")
    paths.add_argument("--from", dest="source", required=True, help="Start object (id or name)")
    paths.add_argument(
        "--to",
        dest="targets",
        required=True,
        help="Target object(s), comma separated (id or name)",
    )
    paths.add_argument(
        "--max-depth",
        dest="max_depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"Maximum number of hops (default {DEFAULT_MAX_DEPTH})",
    )
    paths.add_argument(
        "--limit",
        dest="limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=f"Maximum shortest paths printed per target (default {DEFAULT_LIMIT})",
    )
    paths.add_argument(
        "--avoid",
        dest="avoid",
        default="",
        help="Objects to exclude from the search, comma separated (id or name)",
    )
    paths.add_argument(
        "--through",
        dest="through",
        default="",
        help="Only show paths that pass through this object (id or name)",
    )
    paths.add_argument(
        "--all-paths",
        dest="all_paths",
        action="store_true",
        help="Show every simple path, not only the shortest ones",
    )
    paths.add_argument(
        "--all",
        dest="all_paths",
        action="store_true",
        help="Alias for --all-paths",
    )
    paths.add_argument(
        "--exclude-relations",
        dest="exclude_relations",
        default="",
        help="Relation types to ignore in the search, comma separated",
    )
    paths.add_argument(
        "--explain-edges",
        dest="explain_edges",
        action="store_true",
        help="Print the ACE or membership behind every hop",
    )
    paths.add_argument("--format", choices=FORMATS, default="text", help="Output format")

    findings = subparsers.add_parser("findings", help="List findings by category and severity")
    findings.add_argument("dump", help="Path to the JSON dump")
    findings.add_argument("--format", choices=FORMATS, default="text", help="Output format")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except DumpError as exc:
        print(f"bloodhound-lite: dump error: {exc}", file=sys.stderr)
        return 2
    except BloodhoundLiteError as exc:
        print(f"bloodhound-lite: invalid graph: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"bloodhound-lite: error: {exc}", file=sys.stderr)
        return 2


def _run(args: argparse.Namespace) -> int:
    graph = load_dump(args.dump)
    for warning in graph.warnings:
        print(f"bloodhound-lite: warning: {warning}", file=sys.stderr)
    if args.command == "load":
        print(render_load(graph, args.format))
        return 0
    if args.command == "paths":
        return _run_paths(graph, args)
    if args.command == "findings":
        report = collect_findings(graph)
        print(render_findings(report, args.format))
        return 1 if report.blocking else 0
    raise GraphError(f"Unknown command {args.command!r}")


def _run_paths(graph: Graph, args: argparse.Namespace) -> int:
    if args.max_depth < 1:
        print("bloodhound-lite: error: --max-depth must be 1 or more", file=sys.stderr)
        return 2
    if args.limit < 1:
        print("bloodhound-lite: error: --limit must be 1 or more", file=sys.stderr)
        return 2
    avoid = parse_targets(args.avoid) if args.avoid.strip() else []
    through = parse_targets(args.through) if args.through.strip() else []
    search = search_paths(
        graph,
        args.source,
        args.targets,
        args.max_depth,
        limit=args.limit,
        avoid=avoid,
        through=through,
        all_paths=getattr(args, "all_paths", False),
        exclude_relations=args.exclude_relations,
    )
    print(render_paths(search, args.format, explain_edges=args.explain_edges))
    return 1 if search.found else 0


if __name__ == "__main__":
    sys.exit(main())
