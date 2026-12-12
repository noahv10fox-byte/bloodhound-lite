"""Data model and graph store for bloodhound-lite."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

USER = "user"
GROUP = "group"
COMPUTER = "computer"
GPO = "gpo"
OU = "ou"
DOMAIN = "domain"

VALID_TYPES: frozenset[str] = frozenset({USER, GROUP, COMPUTER, GPO, OU, DOMAIN})

MEMBER_OF = "MemberOf"
ADMIN_TO = "AdminTo"
HAS_SESSION = "HasSession"
CONTAINS = "Contains"
GPLINK = "GPLink"
ALLOWED_TO_DELEGATE = "AllowedToDelegate"
ALLOWED_TO_ACT = "AllowedToAct"

_KNOWN_RELATION_NAMES = (
    MEMBER_OF,
    ADMIN_TO,
    HAS_SESSION,
    CONTAINS,
    GPLINK,
    ALLOWED_TO_DELEGATE,
    ALLOWED_TO_ACT,
    "GenericAll",
    "GenericWrite",
    "WriteDACL",
    "WriteOwner",
    "ForceChangePassword",
    "AddMember",
    "AddSelf",
    "DCSync",
    "Owns",
    "AllExtendedRights",
    "ReadLAPSPassword",
    "AddKeyCredentialLink",
    "CanRDP",
    "CanPSRemote",
    "ExecuteDCOM",
)

_CANONICAL_RELATIONS: dict[str, str] = {name.lower(): name for name in _KNOWN_RELATION_NAMES}

# Dangerous ACLs reported as findings. "Owns" is the same right as WriteOwner.
DANGEROUS_ACLS: frozenset[str] = frozenset(
    {
        "GenericAll",
        "GenericWrite",
        "WriteDACL",
        "WriteOwner",
        "ForceChangePassword",
        "AddMember",
        "DCSync",
        "Owns",
    }
)

# Rights that give control of every object below an OU once they sit on the OU.
CONTROL_RELATIONS: frozenset[str] = DANGEROUS_ACLS | frozenset(
    {"AddSelf", "AllExtendedRights", "ReadLAPSPassword", "AddKeyCredentialLink"}
)

# Relations a path may walk through. Containment and sessions are not hops.
TRAVERSABLE_RELATIONS: frozenset[str] = CONTROL_RELATIONS | frozenset(
    {
        MEMBER_OF,
        ADMIN_TO,
        GPLINK,
        ALLOWED_TO_DELEGATE,
        ALLOWED_TO_ACT,
        "CanRDP",
        "CanPSRemote",
        "ExecuteDCOM",
    }
)

# Relations accepted in a native dump, including the non-walkable ones.
NATIVE_RELATIONS: frozenset[str] = TRAVERSABLE_RELATIONS | frozenset({HAS_SESSION, CONTAINS})

_WORD_SEPARATORS = (" ", "-", "_")

# Well-known privileged groups. Names are compared after _normalize_name().
PRIVILEGED_GROUPS: frozenset[str] = frozenset(
    {
        "DOMAIN ADMINS",
        "ENTERPRISE ADMINS",
        "SCHEMA ADMINS",
        "ADMINISTRATORS",
        "DOMAIN CONTROLLERS",
        "ENTERPRISE KEY ADMINS",
        "KEY ADMINS",
        "ACCOUNT OPERATORS",
        "BACKUP OPERATORS",
        "PRINT OPERATORS",
        "SERVER OPERATORS",
        "GROUP POLICY CREATOR OWNERS",
        "DNSADMINS",
        "DOMAIN COMPUTERS",
        "HYPER-V ADMINISTRATORS",
        "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS",
        "READ-ONLY DOMAIN CONTROLLERS",
    }
)

TIER0_GROUPS: frozenset[str] = frozenset(
    {
        "DOMAIN ADMINS",
        "ENTERPRISE ADMINS",
        "SCHEMA ADMINS",
        "ADMINISTRATORS",
        "DOMAIN CONTROLLERS",
        "ENTERPRISE KEY ADMINS",
        "KEY ADMINS",
    }
)


class BloodhoundLiteError(Exception):
    """Base class for errors raised by bloodhound-lite."""


class DumpError(BloodhoundLiteError):
    """The dump file cannot be read or does not match a known format."""


class GraphError(BloodhoundLiteError):
    """The dump parses but its graph content is invalid."""


class ObjectNotFoundError(GraphError):
    """A query names an object that the dump does not contain."""


def canonical_relation(raw: str) -> str | None:
    """Return the canonical spelling of a relation, or None if unknown."""
    return _CANONICAL_RELATIONS.get(raw.strip().replace(" ", "").lower())


def normalize_name(raw: str) -> str:
    """Turn ALICE@CORP.LOCAL, CORP\\alice and \"Domain Admin\" into one key."""
    value = raw.strip()
    if "@" in value:
        value = value.split("@", 1)[0]
    if "\\" in value:
        value = value.rsplit("\\", 1)[-1]
    for separator in _WORD_SEPARATORS:
        value = value.replace(separator, " ")
    return " ".join(value.split()).upper()


@dataclass(frozen=True)
class Edge:
    """One directed relation between two objects."""

    source: str
    target: str
    relation: str
    derived_from: str | None = None

    def as_tuple(self) -> tuple[str, str, str]:
        return (self.source, self.relation, self.target)


@dataclass
class ADObject:
    """One directory object: user, group, computer, GPO, OU or domain."""

    id: str
    name: str
    type: str
    properties: dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return f"{self.name} ({self.type})"

    def get(self, key: str, default: Any = None) -> Any:
        return self.properties.get(key, default)

    def bool_prop(self, key: str, default: bool = False) -> bool:
        value = self.properties.get(key, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in {"true", "yes", "1"}
        if isinstance(value, int):
            return value != 0
        return default

    def int_prop(self, key: str, default: int = 0) -> int:
        value = self.properties.get(key, default)
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                return default
        return default

    def list_prop(self, key: str) -> tuple[str, ...]:
        value = self.properties.get(key)
        if value is None:
            return ()
        if isinstance(value, str):
            return (value,) if value.strip() else ()
        if isinstance(value, (list, tuple)):
            return tuple(str(item) for item in value if str(item).strip())
        return ()


@dataclass
class Graph:
    """The attack graph: objects plus directed, typed edges."""

    domain: str | None = None
    objects: dict[str, ADObject] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    _outgoing: dict[str, list[Edge]] = field(default_factory=dict, repr=False)
    _incoming: dict[str, list[Edge]] = field(default_factory=dict, repr=False)
    _types: dict[str, list[str]] = field(default_factory=dict, repr=False)
    _keys: set[tuple[str, str, str]] = field(default_factory=set, repr=False)

    # -- building ---------------------------------------------------------

    def add_object(self, obj: ADObject) -> ADObject:
        if obj.type not in VALID_TYPES:
            raise GraphError(f"Object {obj.id!r} has unknown type {obj.type!r}")
        if not obj.id.strip():
            raise GraphError("Object with an empty id")
        if obj.id in self.objects:
            raise GraphError(f"Duplicate object id {obj.id!r}")
        self.objects[obj.id] = obj
        self._types.setdefault(obj.type, []).append(obj.id)
        return obj

    def add_edge(
        self,
        source: str,
        target: str,
        relation: str,
        derived_from: str | None = None,
    ) -> bool:
        """Add an edge. Return False when it is a self-loop or a duplicate."""
        if source == target:
            return False
        key = (source, relation, target)
        if key in self._keys:
            return False
        edge = Edge(source=source, target=target, relation=relation, derived_from=derived_from)
        self._keys.add(key)
        self.edges.append(edge)
        self._outgoing.setdefault(source, []).append(edge)
        self._incoming.setdefault(target, []).append(edge)
        return True

    def has_edge(self, source: str, target: str, relation: str) -> bool:
        return (source, relation, target) in self._keys

    # -- reading ----------------------------------------------------------

    def by_type(self, object_type: str) -> list[ADObject]:
        return [self.objects[oid] for oid in self._types.get(object_type, ())]

    def outgoing(self, object_id: str, traversable_only: bool = False) -> list[Edge]:
        edges = self._outgoing.get(object_id, [])
        if traversable_only:
            return [edge for edge in edges if edge.relation in TRAVERSABLE_RELATIONS]
        return list(edges)

    def incoming(self, object_id: str, relation: str | None = None) -> list[Edge]:
        edges = self._incoming.get(object_id, [])
        if relation is None:
            return list(edges)
        return [edge for edge in edges if edge.relation == relation]

    def sessions_on(self, computer_id: str) -> list[str]:
        """User ids that have a session on this computer."""
        return sorted({edge.source for edge in self.incoming(computer_id, HAS_SESSION)})

    def groups_of(self, object_id: str, max_depth: int = 8) -> list[str]:
        """Group ids reachable through MemberOf, nearest first."""
        seen: set[str] = set()
        order: list[str] = []
        queue: deque[tuple[str, int]] = deque([(object_id, 0)])
        while queue:
            current, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for edge in self.outgoing(current):
                if edge.relation != MEMBER_OF or edge.target in seen:
                    continue
                seen.add(edge.target)
                order.append(edge.target)
                queue.append((edge.target, depth + 1))
        return order

    def descendants(self, ou_id: str) -> list[str]:
        """Objects inside an OU, including objects inside nested OUs."""
        seen: set[str] = set()
        order: list[str] = []
        queue: deque[str] = deque([ou_id])
        while queue:
            current = queue.popleft()
            for edge in self.outgoing(current):
                if edge.relation != CONTAINS or edge.target in seen:
                    continue
                seen.add(edge.target)
                order.append(edge.target)
                queue.append(edge.target)
        return order

    def resolve(self, query: str) -> ADObject:
        """Find an object by id, name or short name. Raise if unclear or absent."""
        text = query.strip()
        if not text:
            raise ObjectNotFoundError("Empty object reference")
        if text in self.objects:
            return self.objects[text]
        lowered = text.lower()
        for obj in self.objects.values():
            if obj.id.lower() == lowered:
                return obj
        matches = [obj for obj in self.objects.values() if obj.name.lower() == lowered]
        if not matches:
            wanted = normalize_name(text)
            matches = [
                obj
                for obj in self.objects.values()
                if normalize_name(obj.name) == wanted
                or normalize_name(obj.id.split(":", 1)[-1]) == wanted
            ]
        if not matches:
            raise ObjectNotFoundError(
                f"Object not found in dump: {query!r}. "
                "Use the object id, its name, or its short samAccountName."
            )
        if len(matches) > 1:
            ids = ", ".join(sorted(obj.id for obj in matches))
            raise ObjectNotFoundError(
                f"Object reference {query!r} is ambiguous, it matches: {ids}. Use a full id."
            )
        return matches[0]

    # -- judgement helpers ------------------------------------------------

    def is_domain_controller(self, object_id: str) -> bool:
        obj = self.objects.get(object_id)
        if obj is None or obj.type != COMPUTER:
            return False
        return obj.bool_prop("is_dc") or obj.bool_prop("isdc") or obj.bool_prop("domain_controller")

    def is_privileged_group(self, object_id: str) -> bool:
        obj = self.objects.get(object_id)
        if obj is None or obj.type != GROUP:
            return False
        return normalize_name(obj.name) in PRIVILEGED_GROUPS or obj.int_prop("admin_count") > 0

    def is_privileged(self, object_id: str) -> bool:
        """True when the object is or reaches a privileged group."""
        obj = self.objects.get(object_id)
        if obj is None:
            return False
        if obj.type == DOMAIN:
            return True
        if obj.int_prop("admin_count") > 0:
            return True
        if obj.type == GROUP and self.is_privileged_group(object_id):
            return True
        return any(self.is_privileged_group(group_id) for group_id in self.groups_of(object_id))

    def is_tier0(self, object_id: str) -> bool:
        """True for the domain, domain controllers and tier-0 groups."""
        obj = self.objects.get(object_id)
        if obj is None:
            return False
        if obj.type == DOMAIN:
            return True
        if self.is_domain_controller(object_id):
            return True
        if obj.type == GROUP and normalize_name(obj.name) in TIER0_GROUPS:
            return True
        return any(
            normalize_name(group.name) in TIER0_GROUPS
            for group in self.membership_groups(object_id)
        )

    def membership_groups(self, object_id: str) -> list[ADObject]:
        """Objects for the groups an object belongs to, directly or not."""
        return [self.objects[gid] for gid in self.groups_of(object_id) if gid in self.objects]

    def is_high_value(self, object_id: str) -> bool:
        """Objects worth reporting an ACL on."""
        obj = self.objects.get(object_id)
        if obj is None:
            return False
        if obj.bool_prop("highvalue") or obj.bool_prop("high_value"):
            return True
        return self.is_privileged(object_id) or self.is_tier0(object_id)
