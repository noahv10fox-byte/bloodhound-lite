"""Attack path search over the built graph."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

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
)

DEFAULT_MAX_DEPTH = 8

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


def explain_edge(edge: Edge, source: ADObject, target: ADObject) -> str:
    """Human sentence for one hop."""
    verb = RELATION_EXPLANATIONS.get(edge.relation, f"has {edge.relation} over")
    message = f"{source.name} {verb} {target.name}"
    if edge.derived_from:
        message = f"{message} (inherited from {edge.derived_from})"
    return message


@dataclass(frozen=True)
class Step:
    """One hop of a path."""

    source: ADObject
    target: ADObject
    relation: str
    explanation: str
    derived_from: str | None = None


@dataclass(frozen=True)
class PathResult:
    """A path from the source to one target."""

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
        return (
            self.source.id,
            *(step.target.id for step in self.steps),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "target": {"id": self.target.id, "name": self.target.name, "type": self.target.type},
            "length": self.length,
            "nodes": list(self.node_ids()),
            "relations": list(self.relations()),
            "hops": [
                {
                    "from": {
                        "id": step.source.id,
                        "name": step.source.name,
                        "type": step.source.type,
                    },
                    "to": {
                        "id": step.target.id,
                        "name": step.target.name,
                        "type": step.target.type,
                    },
                    "relation": step.relation,
                    "explanation": step.explanation,
                    "derived_from": step.derived_from,
                }
                for step in self.steps
            ],
        }


@dataclass(frozen=True)
class PathSearch:
    """All paths found in one search, plus the targets that were not reached."""

    source: ADObject
    max_depth: int
    results: tuple[PathResult, ...]
    unreachable: tuple[ADObject, ...]

    @property
    def found(self) -> bool:
        return bool(self.results)

    def to_dict(self) -> dict[str, object]:
        return {
            "source": {"id": self.source.id, "name": self.source.name, "type": self.source.type},
            "max_depth": self.max_depth,
            "paths": [result.to_dict() for result in self.results],
            "unreachable": [
                {"id": obj.id, "name": obj.name, "type": obj.type} for obj in self.unreachable
            ],
        }


def parse_targets(raw: str) -> list[str]:
    """Split the --to argument into object references."""
    targets = [part.strip() for part in raw.split(",") if part.strip()]
    if not targets:
        raise ObjectNotFoundError("--to needs at least one object reference")
    return targets


def search_paths(graph: Graph, source: str, targets: str | list[str], max_depth: int) -> PathSearch:
    """Find the shortest walkable path from source to each target."""
    if max_depth < 1:
        raise ValueError("--max-depth must be 1 or more")
    start = graph.resolve(source)
    wanted = parse_targets(targets) if isinstance(targets, str) else list(targets)
    target_objects = [graph.resolve(reference) for reference in wanted]

    parents = _breadth_first(graph, start.id, max_depth)
    results: list[PathResult] = []
    unreachable: list[ADObject] = []
    for target in target_objects:
        if target.id == start.id:
            results.append(PathResult(source=start, target=target, steps=()))
            continue
        path = _rebuild(graph, start.id, target.id, parents)
        if path is None:
            unreachable.append(target)
        else:
            results.append(PathResult(source=start, target=target, steps=tuple(path)))
    return PathSearch(
        source=start,
        max_depth=max_depth,
        results=tuple(results),
        unreachable=tuple(unreachable),
    )


def _breadth_first(graph: Graph, start_id: str, max_depth: int) -> dict[str, Edge]:
    """Parents of every node reachable within max_depth, walking only real hops."""
    parents: dict[str, Edge] = {}
    seen = {start_id}
    queue: deque[tuple[str, int]] = deque([(start_id, 0)])
    while queue:
        current, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for edge in graph.outgoing(current):
            if edge.relation not in TRAVERSABLE_RELATIONS:
                continue
            if edge.target in seen:
                continue
            seen.add(edge.target)
            parents[edge.target] = edge
            queue.append((edge.target, depth + 1))
    return parents


def _rebuild(
    graph: Graph, start_id: str, target_id: str, parents: dict[str, Edge]
) -> list[Step] | None:
    if target_id not in parents:
        return None
    chain: list[Edge] = []
    current = target_id
    while current != start_id:
        edge = parents.get(current)
        if edge is None:
            return None
        chain.append(edge)
        current = edge.source
    chain.reverse()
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
                derived_from=edge.derived_from,
            )
        )
    return steps


__all__ = [
    "DEFAULT_MAX_DEPTH",
    "PathResult",
    "PathSearch",
    "Step",
    "explain_edge",
    "parse_targets",
    "search_paths",
]
