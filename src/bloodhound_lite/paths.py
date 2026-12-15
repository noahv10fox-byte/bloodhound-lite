"""Attack path search over the built graph."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from bloodhound_lite.model import (
    ADMIN_TO,
    ALLOWED_TO_ACT,
    ALLOWED_TO_DELEGATE,
    GPLINK,
    MEMBER_OF,
    TRAVERSABLE_RELATIONS,
    ADObject,
    Edge,
    Graph,
    ObjectNotFoundError,
    canonical_relation,
)

DEFAULT_MAX_DEPTH = 8
DEFAULT_LIMIT = 10

RELATION_EXPLANATIONS: dict[str, str] = {
    MEMBER_OF: "is a member of",
    ADMIN_TO: "has local administrator rights on",
    "CanRDP": "can open a Remote Desktop session on",
    "CanPSRemote": "can open a PowerShell remoting session on",
    "ExecuteDCOM": "can run code over DCOM on",
    GPLINK: "is linked to the policy container",
    ALLOWED_TO_DELEGATE: "can delegate authentication to",
    ALLOWED_TO_ACT: "can act as",
    "GenericAll": "has GenericAll (full control) on",
    "GenericWrite": "has GenericWrite on",
    "WriteDACL": "can rewrite the DACL of",
    "WriteOwner": "can take ownership of",
    "ForceChangePassword": "can reset the password of",
    "AddMember": "can add members to",
    "AddSelf": "can add itself to",
    "DCSync": "can DCSync (replicate secrets from)",
    "Owns": "owns",
    "AllExtendedRights": "holds all extended rights on",
    "ReadLAPSPassword": "can read the LAPS password of",
    "AddKeyCredentialLink": "can write a key credential on",
}

_REMOTE_ACCESS_RELATIONS: frozenset[str] = frozenset({"CanRDP", "CanPSRemote", "ExecuteDCOM"})


def explain_edge(edge: Edge, source: ADObject, target: ADObject) -> str:
    """Human sentence for one hop."""
    verb = RELATION_EXPLANATIONS.get(edge.relation, f"has {edge.relation} over")
    message = f"{source.name} {verb} {target.name}"
    if edge.derived_from:
        message = f"{message} (inherited from {edge.derived_from})"
    return message


def edge_evidence(edge: Edge, source: ADObject, target: ADObject) -> str:
    """Where the permission behind one hop is stored in the directory."""
    if edge.relation == MEMBER_OF:
        return f"group membership: {source.name} is a member of {target.name}"
    if edge.relation == ADMIN_TO:
        return f"local group: {source.name} is in the local Administrators of {target.name}"
    if edge.relation in _REMOTE_ACCESS_RELATIONS:
        return f"remote access right {edge.relation} granted to {source.name} on {target.name}"
    if edge.relation == GPLINK:
        return f"GPO link: {target.name} has {source.name} linked"
    if edge.relation == ALLOWED_TO_DELEGATE:
        return f"delegation: {source.name} may delegate authentication to {target.name}"
    if edge.relation == ALLOWED_TO_ACT:
        return f"delegation: {source.name} may act as {target.name}"
    if edge.derived_from:
        return f"ACE {edge.relation} on {edge.derived_from}, inherited by {target.name}"
    return f"ACE {edge.relation} on {target.name} held by {source.name}"


@dataclass(frozen=True)
class Step:
    """One hop of a path."""

    source: ADObject
    target: ADObject
    relation: str
    explanation: str
    evidence: str
    derived_from: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "from": {"id": self.source.id, "name": self.source.name, "type": self.source.type},
            "to": {"id": self.target.id, "name": self.target.name, "type": self.target.type},
            "relation": self.relation,
            "explanation": self.explanation,
            "evidence": self.evidence,
            "derived_from": self.derived_from,
        }


@dataclass(frozen=True)
class PathResult:
    """One shortest path from the source to a target."""

    source: ADObject
    target: ADObject
    steps: tuple[Step, ...]

    @property
    def length(self) -> int:
        return len(self.steps)

    def relations(self) -> tuple[str, ...]:
        return tuple(step.relation for step in self.steps)

    def node_ids(self) -> tuple[str, ...]:
        if not self.steps:
            return (self.source.id,)
        return (self.source.id, *(step.target.id for step in self.steps))

    def to_dict(self) -> dict[str, object]:
        return {
            "target": {"id": self.target.id, "name": self.target.name, "type": self.target.type},
            "length": self.length,
            "nodes": list(self.node_ids()),
            "relations": list(self.relations()),
            "hops": [step.to_dict() for step in self.steps],
        }


@dataclass(frozen=True)
class PathSearch:
    """All paths found in one search, plus the targets that were not reached."""

    source: ADObject
    max_depth: int
    limit: int
    avoid: tuple[str, ...]
    results: tuple[PathResult, ...]
    unreachable: tuple[ADObject, ...]
    truncated: tuple[str, ...]
    through: tuple[str, ...] = ()
    all_paths: bool = False
    reachable: tuple[str, ...] = ()
    distance_items: tuple[tuple[str, int], ...] = ()
    entry_point_items: tuple[str, ...] = ()
    entry_distance_items: tuple[tuple[str, int], ...] = ()
    excluded_relations: tuple[str, ...] = ()

    @property
    def found(self) -> bool:
        return bool(self.results)

    @property
    def distances(self) -> dict[str, int]:
        return dict(self.distance_items)

    @property
    def entry_points(self) -> tuple[str, ...]:
        return self.entry_point_items

    @property
    def entry_distances(self) -> dict[str, int]:
        return dict(self.entry_distance_items)

    def to_dict(self) -> dict[str, object]:
        return {
            "source": {"id": self.source.id, "name": self.source.name, "type": self.source.type},
            "max_depth": self.max_depth,
            "limit": self.limit,
            "avoid": list(self.avoid),
            "through": list(self.through),
            "all_paths": self.all_paths,
            "excluded_relations": list(self.excluded_relations),
            "reachable": list(self.reachable),
            "distances": dict(self.distance_items),
            "entry_points": list(self.entry_point_items),
            "entry_distances": dict(self.entry_distance_items),
            "paths": [result.to_dict() for result in self.results],
            "unreachable": [
                {"id": obj.id, "name": obj.name, "type": obj.type} for obj in self.unreachable
            ],
            "truncated": list(self.truncated),
        }


def parse_targets(raw: str) -> list[str]:
    """Split a comma separated object list into references."""
    targets = [part.strip() for part in raw.split(",") if part.strip()]
    if not targets:
        raise ObjectNotFoundError("the list needs at least one object reference")
    return targets


def parse_relations(raw: str) -> list[str]:
    """Split a comma separated relation list into canonical hop names."""
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        raise ValueError("--exclude-relations needs at least one relation name")
    relations: list[str] = []
    for item in items:
        canonical = canonical_relation(item)
        if canonical is None:
            raise ValueError(f"unknown relation for --exclude-relations: {item!r}")
        if canonical not in TRAVERSABLE_RELATIONS:
            raise ValueError(f"relation is not a walkable hop: {canonical}")
        if canonical not in relations:
            relations.append(canonical)
    return sorted(relations)


def search_paths(
    graph: Graph,
    source: str,
    targets: str | list[str],
    max_depth: int,
    limit: int = DEFAULT_LIMIT,
    avoid: str | list[str] | None = None,
    through: str | list[str] | None = None,
    all_paths: bool = False,
    all: bool = False,
    simple_paths: bool = False,
    all_simple_paths: bool = False,
    shortest: bool = True,
    exclude_relations: str | list[str] | None = None,
    **kwargs: Any,
) -> PathSearch:
    """Find every shortest walkable path from source to each target."""
    if max_depth < 1:
        raise ValueError("--max-depth must be 1 or more")
    if limit < 1:
        raise ValueError("--limit must be 1 or more")

    start = graph.resolve(source)
    if avoid is None:
        avoided: list[str] = []
    elif isinstance(avoid, str):
        avoided = parse_targets(avoid) if avoid.strip() else []
    else:
        avoided = list(avoid)
    avoid_ids = {graph.resolve(reference).id for reference in avoided}
    if start.id in avoid_ids:
        raise ValueError(f"--from {start.id!r} is also listed in --avoid")

    if through is None:
        through_raw: list[str] = []
    elif isinstance(through, str):
        through_raw = parse_targets(through) if through.strip() else []
    else:
        through_raw = list(through)
    through_ids = {graph.resolve(reference).id for reference in through_raw}

    excluded_relations: list[str] = []
    if exclude_relations is not None:
        if isinstance(exclude_relations, str):
            if exclude_relations.strip():
                excluded_relations = parse_relations(exclude_relations)
        else:
            for raw_relation in exclude_relations:
                excluded_relations.extend(parse_relations(str(raw_relation)))
            excluded_relations = sorted(set(excluded_relations))
    excluded_set = set(excluded_relations)

    if "mode" in kwargs and str(kwargs["mode"]).lower() in {
        "all",
        "all_paths",
        "simple",
        "simple_paths",
    }:
        all_paths = True
    if kwargs.get("shortest") is False:
        all_paths = True
    all_paths = bool(all_paths or all or simple_paths or all_simple_paths)

    wanted = parse_targets(targets) if isinstance(targets, str) else list(targets)
    target_objects: list[ADObject] = []
    seen_targets: set[str] = set()
    for reference in wanted:
        resolved = graph.resolve(reference)
        if resolved.id in seen_targets:
            continue
        seen_targets.add(resolved.id)
        target_objects.append(resolved)

    distances = _distances(graph, start.id, max_depth, avoid_ids, excluded_set)
    results: list[PathResult] = []
    unreachable: list[ADObject] = []
    truncated: list[str] = []
    for target in target_objects:
        if target.id == start.id:
            results.append(PathResult(source=start, target=target, steps=()))
            continue
        if target.id not in distances:
            unreachable.append(target)
            continue
        if all_paths:
            chains, more = _all_simple_paths(
                graph, start.id, target.id, max_depth, avoid_ids, limit, excluded_set
            )
        else:
            chains, more = _all_shortest_paths(
                graph, start.id, target.id, distances, avoid_ids, limit, excluded_set
            )
        if not chains:
            unreachable.append(target)
            continue
        if more:
            truncated.append(target.id)
        for chain in chains:
            results.append(PathResult(source=start, target=target, steps=tuple(chain)))
    if through_ids:
        filtered: list[PathResult] = [
            result for result in results if through_ids.issubset(set(result.node_ids()))
        ]
        results = filtered

    entry_distances: dict[str, int] = {}
    for target in target_objects:
        if target.id in avoid_ids:
            continue
        reverse = _reverse_distances(graph, target.id, max_depth, avoid_ids, excluded_set)
        for node_id, distance in reverse.items():
            if node_id not in entry_distances or distance < entry_distances[node_id]:
                entry_distances[node_id] = distance

    return PathSearch(
        source=start,
        max_depth=max_depth,
        limit=limit,
        avoid=tuple(sorted(avoid_ids)),
        through=tuple(sorted(through_ids)),
        all_paths=all_paths,
        reachable=tuple(sorted(distances)),
        distance_items=tuple(sorted(distances.items())),
        entry_point_items=tuple(sorted(entry_distances)),
        entry_distance_items=tuple(sorted(entry_distances.items())),
        excluded_relations=tuple(excluded_relations),
        results=tuple(results),
        unreachable=tuple(unreachable),
        truncated=tuple(truncated),
    )


def _distances(
    graph: Graph,
    start_id: str,
    max_depth: int,
    avoid_ids: set[str],
    excluded_relations: set[str],
) -> dict[str, int]:
    """Hops from the start to every reachable node, walking only real hops."""
    distances = {start_id: 0}
    queue: deque[str] = deque([start_id])
    while queue:
        current = queue.popleft()
        if distances[current] >= max_depth:
            continue
        for edge in graph.outgoing(current):
            if edge.relation not in TRAVERSABLE_RELATIONS or edge.relation in excluded_relations:
                continue
            if edge.target in avoid_ids or edge.target in distances:
                continue
            distances[edge.target] = distances[current] + 1
            queue.append(edge.target)
    return distances


def _reverse_distances(
    graph: Graph,
    target_id: str,
    max_depth: int,
    avoid_ids: set[str],
    excluded_relations: set[str],
) -> dict[str, int]:
    """Hops from each object to the target, walking backwards through real hops."""
    distances = {target_id: 0}
    queue: deque[str] = deque([target_id])
    while queue:
        current = queue.popleft()
        if distances[current] >= max_depth:
            continue
        for edge in graph.incoming(current):
            if edge.relation not in TRAVERSABLE_RELATIONS or edge.relation in excluded_relations:
                continue
            if edge.source in avoid_ids or edge.source in distances:
                continue
            distances[edge.source] = distances[current] + 1
            queue.append(edge.source)
    return distances


def _all_shortest_paths(
    graph: Graph,
    start_id: str,
    target_id: str,
    distances: dict[str, int],
    avoid_ids: set[str],
    limit: int,
    excluded_relations: set[str],
) -> tuple[list[list[Step]], bool]:
    """Every shortest path, up to limit. The flag says whether more exist."""
    chains: list[list[Edge]] = []
    truncated = False
    stack: list[tuple[str, list[Edge]]] = [(target_id, [])]
    while stack:
        node, chain = stack.pop()
        if node == start_id:
            chains.append(list(reversed(chain)))
            if len(chains) > limit:
                truncated = True
                del chains[limit:]
                break
            continue
        depth_before = distances.get(node)
        if depth_before is None or depth_before < 1:
            continue
        predecessors = [
            edge
            for edge in graph.incoming(node)
            if edge.relation in TRAVERSABLE_RELATIONS
            and edge.relation not in excluded_relations
            and edge.source not in avoid_ids
            and distances.get(edge.source) == depth_before - 1
        ]
        predecessors.sort(key=lambda edge: (edge.source, edge.relation))
        for edge in reversed(predecessors):
            stack.append((edge.source, [*chain, edge]))
    chains.sort(key=lambda chain: [(edge.source, edge.relation) for edge in chain])
    return [_to_steps(graph, chain) for chain in chains[:limit]], truncated


def _all_simple_paths(
    graph: Graph,
    start_id: str,
    target_id: str,
    max_depth: int,
    avoid_ids: set[str],
    limit: int,
    excluded_relations: set[str],
) -> tuple[list[list[Step]], bool]:
    """Every simple path up to max_depth, up to limit. The flag says more exist."""
    found: list[list[Edge]] = []
    truncated = False
    # Depth-first search with a visited set to avoid cycles.
    stack: list[tuple[str, list[Edge], set[str]]] = [(start_id, [], {start_id})]
    while stack:
        node, chain, visited = stack.pop()
        if node == target_id and chain:
            found.append(list(chain))
            if len(found) >= limit:
                truncated = True
                # Keep collecting count? Stop expanding this branch.
                continue
            # Do not stop: a longer path through target is not simple if target visited.
            continue
        depth = len(chain)
        if depth >= max_depth:
            continue
        for edge in graph.outgoing(node):
            if edge.relation not in TRAVERSABLE_RELATIONS or edge.relation in excluded_relations:
                continue
            if edge.target in avoid_ids or edge.target in visited:
                continue
            stack.append((edge.target, [*chain, edge], visited | {edge.target}))
    # Sort for deterministic output.
    found.sort(key=lambda chain: [(edge.source, edge.relation) for edge in chain])
    if len(found) > limit:
        truncated = True
        found = found[:limit]
    return [_to_steps(graph, chain) for chain in found], truncated


def _to_steps(graph: Graph, chain: list[Edge]) -> list[Step]:
    steps: list[Step] = []
    for edge in chain:
        source_object = graph.objects[edge.source]
        target_object = graph.objects[edge.target]
        steps.append(
            Step(
                source=source_object,
                target=target_object,
                relation=edge.relation,
                explanation=explain_edge(edge, source_object, target_object),
                evidence=edge_evidence(edge, source_object, target_object),
                derived_from=edge.derived_from,
            )
        )
    return steps


def search_all_paths(
    graph: Graph,
    source: str,
    targets: str | list[str],
    max_depth: int,
    limit: int = DEFAULT_LIMIT,
    avoid: str | list[str] | None = None,
    through: str | list[str] | None = None,
    **kwargs: Any,
) -> PathSearch:
    """Alias for search_paths with all simple paths enabled."""
    return search_paths(
        graph,
        source,
        targets,
        max_depth,
        limit=limit,
        avoid=avoid,
        through=through,
        all_paths=True,
        **kwargs,
    )


def all_paths(
    graph: Graph,
    source: str,
    targets: str | list[str],
    max_depth: int,
    limit: int = DEFAULT_LIMIT,
    avoid: str | list[str] | None = None,
    through: str | list[str] | None = None,
    **kwargs: object,
) -> PathSearch:
    return search_all_paths(
        graph, source, targets, max_depth, limit=limit, avoid=avoid, through=through, **kwargs
    )


__all__ = [
    "DEFAULT_LIMIT",
    "DEFAULT_MAX_DEPTH",
    "PathResult",
    "PathSearch",
    "Step",
    "edge_evidence",
    "explain_edge",
    "parse_relations",
    "parse_targets",
    "search_paths",
    "search_all_paths",
    "all_paths",
]
