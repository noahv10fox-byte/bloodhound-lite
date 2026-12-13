"""Readers for the native bloodhound-lite dump and for BloodHound exports."""

from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from typing import Any

from bloodhound_lite.model import (
    COMPUTER,
    CONTAINS,
    CONTROL_RELATIONS,
    DOMAIN,
    GPLINK,
    GPO,
    GROUP,
    HAS_SESSION,
    MEMBER_OF,
    OU,
    USER,
    VALID_TYPES,
    ADObject,
    DumpError,
    Graph,
    GraphError,
    canonical_relation,
)

NATIVE_FORMAT = "bloodhound-lite"

# A Windows security identifier, for example S-1-5-21-1004336348-1177238915-682003330-512.
_SID_PATTERN = re.compile(r"^S-1(-\d+)+$", re.IGNORECASE)

BLOODHOUND_KEYS: tuple[str, ...] = ("users", "groups", "computers", "gpos", "ous", "domains")
BLOODHOUND_TYPES: dict[str, str] = {
    "users": USER,
    "groups": GROUP,
    "computers": COMPUTER,
    "gpos": GPO,
    "ous": OU,
    "domains": DOMAIN,
}


def load_dump(path: str | Path) -> Graph:
    """Read a dump file and build its graph. Raise DumpError when unreadable."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise DumpError(f"Cannot read dump {str(path)!r}: {exc}") from exc
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise DumpError(f"Dump {str(path)!r} is not valid JSON: {exc}") from exc
    return load_data(data)


def load_data(data: Any) -> Graph:
    """Build a graph from already parsed JSON data."""
    if not isinstance(data, dict):
        raise DumpError("Dump root must be a JSON object")
    if "objects" in data or data.get("format") == NATIVE_FORMAT:
        return load_native(data)
    if any(key in data for key in BLOODHOUND_KEYS):
        return load_bloodhound(data)
    raise DumpError(
        "Unrecognised dump format: expected 'objects' (bloodhound-lite dump) "
        "or 'users'/'groups'/'computers' (BloodHound export)"
    )


# -- native format --------------------------------------------------------


def load_native(data: dict[str, Any]) -> Graph:
    """Build a graph from the documented bloodhound-lite format."""
    graph = Graph()
    domain = data.get("domain")
    if isinstance(domain, str) and domain.strip():
        graph.domain = domain.strip()

    objects = data.get("objects")
    if not isinstance(objects, list) or not objects:
        raise GraphError("Native dump needs a non-empty 'objects' list")

    pending: list[tuple[str, str, str]] = []
    for index, raw in enumerate(objects):
        item = _require_dict(raw, f"objects[{index}]")
        object_id = item.get("id")
        if not isinstance(object_id, str) or not object_id.strip():
            raise GraphError(f"objects[{index}] needs a non-empty string 'id'")
        object_id = object_id.strip()
        object_type = item.get("type")
        if not isinstance(object_type, str) or object_type not in VALID_TYPES:
            raise GraphError(
                f"Object {object_id!r} has type {object_type!r}; "
                f"use one of: {', '.join(sorted(VALID_TYPES))}"
            )
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            name = object_id.split(":", 1)[-1]
        properties = _lower_keys(item.get("properties"), f"properties of {object_id!r}")
        if object_id in graph.objects:
            raise GraphError(
                f"Duplicate object id {object_id!r} at objects[{index}]. "
                "Every object needs a unique id."
            )
        graph.add_object(
            ADObject(id=object_id, name=name.strip(), type=object_type, properties=properties)
        )

        inline = item.get("relations")
        if inline is not None and not isinstance(inline, list):
            raise GraphError(f"'relations' of object {object_id!r} must be a list")
        for position, relation in enumerate(inline or ()):
            entry = _require_dict(relation, f"relations[{position}] of {object_id!r}")
            pending.append((object_id, _relation_name(entry), _target_name(entry, object_id)))

    relations = data.get("relations")
    if relations is not None and not isinstance(relations, list):
        raise GraphError("'relations' must be a list")
    for index, relation in enumerate(relations or ()):
        entry = _require_dict(relation, f"relations[{index}]")
        source = entry.get("source")
        if not isinstance(source, str) or not source.strip():
            raise GraphError(f"relations[{index}] needs a non-empty string 'source'")
        pending.append((source.strip(), _relation_name(entry), _target_name(entry, source.strip())))

    for source, relation, target in pending:
        _apply_edge(graph, source, relation, target, strict=True)

    for obj in graph.objects.values():
        parent = obj.get("ou")
        if parent is None:
            continue
        if not isinstance(parent, str) or not parent.strip():
            raise GraphError(f"'ou' of object {obj.id!r} must be a string id")
        parent_id = parent.strip()
        parent_object = graph.objects.get(parent_id)
        if parent_object is None:
            raise GraphError(f"Object {obj.id!r} names unknown OU {parent_id!r}")
        if parent_object.type != OU:
            raise GraphError(
                f"'ou' of object {obj.id!r} must point to an OU, not {parent_object.type}"
            )
        graph.add_edge(parent_id, obj.id, CONTAINS)

    derive_ou_control(graph)
    return graph


def _relation_name(entry: dict[str, Any]) -> str:
    raw = entry.get("relation")
    if not isinstance(raw, str) or not raw.strip():
        raise GraphError("Every relation needs a non-empty string 'relation'")
    relation = canonical_relation(raw)
    if relation is None:
        raise GraphError(f"Unknown relation {raw!r} in native dump")
    return relation


def _target_name(entry: dict[str, Any], context: str) -> str:
    target = entry.get("target")
    if not isinstance(target, str) or not target.strip():
        raise GraphError(f"Every relation needs a non-empty string 'target' (in {context!r})")
    return target.strip()


# -- BloodHound format ----------------------------------------------------


def load_bloodhound(data: dict[str, Any]) -> Graph:
    """Build a graph from a BloodHound JSON export.

    BloodHound exports are often partial, so edges that point at objects the
    export does not include raise a warning instead of an error.
    """
    graph = Graph()

    dn_to_id: dict[str, str] = {}
    guid_to_id: dict[str, str] = {}
    spn_to_id: dict[str, str] = {}
    raw_items: list[tuple[str, dict[str, Any], str]] = []

    for key in BLOODHOUND_KEYS:
        collection = data.get(key)
        if collection is None:
            continue
        if not isinstance(collection, list):
            raise GraphError(f"BloodHound field {key!r} must be a list")
        for index, raw in enumerate(collection):
            item = _require_dict(raw, f"{key}[{index}]")
            obj = _bloodhound_object(item, BLOODHOUND_TYPES[key], key, index)
            if obj.id in graph.objects:
                raise GraphError(
                    f"Duplicate object id {obj.id!r} at {key}[{index}]. "
                    "Every object needs a unique ObjectIdentifier."
                )
            graph.add_object(obj)
            raw_items.append((key, item, obj.id))
            identifier = obj.id
            domain_name = obj.get("domain")
            if isinstance(domain_name, str) and graph.domain is None and obj.type == DOMAIN:
                graph.domain = domain_name.strip().upper() or None
            name = obj.get("name")
            dn = obj.get("dn") or obj.get("distinguishedname")
            if isinstance(dn, str) and dn.strip():
                dn_to_id[dn.strip().lower()] = identifier
                if isinstance(name, str) and name.strip():
                    dn_to_id.setdefault(name.strip().lower(), identifier)
            guid = obj.get("guid")
            if isinstance(guid, str) and guid.strip():
                guid_to_id[guid.strip().strip("{}").lower()] = identifier
            for spn in obj.list_prop("spn"):
                spn_to_id.setdefault(spn.strip().lower(), identifier)

    if not graph.objects:
        raise GraphError("Empty dump: contains no objects (no users, groups or computers)")

    pending: list[tuple[str, str, str]] = []
    for _key, item, identifier in raw_items:
        for member in _list_field(item, "Members", identifier):
            member_id = member.get("ObjectIdentifier") or member.get("MemberId")
            if not isinstance(member_id, str) or not member_id.strip():
                continue
            member_ref = member_id.strip()
            if not _valid_sid(graph, member_ref, "group member"):
                continue
            pending.append((member_ref, MEMBER_OF, identifier))

        for session in _list_field(item, "Sessions", identifier):
            user_id = session.get("UserID") or session.get("UserSID")
            computer_id = session.get("ComputerSID") or session.get("ComputerID")
            user_ref = user_id.strip() if isinstance(user_id, str) and user_id.strip() else ""
            computer_ref = (
                computer_id.strip() if isinstance(computer_id, str) and computer_id.strip() else ""
            )
            if user_ref and computer_ref:
                source_ref, target_ref = user_ref, computer_ref
            elif computer_ref:
                source_ref, target_ref = identifier, computer_ref
            elif user_ref:
                source_ref, target_ref = user_ref, identifier
            else:
                continue
            if not _valid_sid(graph, source_ref, "session user") or not _valid_sid(
                graph, target_ref, "session computer"
            ):
                continue
            pending.append((source_ref, HAS_SESSION, target_ref))

        for ace in _list_field(item, "Aces", identifier):
            principal = ace.get("PrincipalSID")
            right = ace.get("RightName")
            if not isinstance(principal, str) or not principal.strip():
                continue
            if not isinstance(right, str) or not right.strip():
                continue
            if ace.get("IsInherited") is True:
                continue
            if not _valid_sid(graph, principal.strip(), "ACE principal"):
                continue
            relation = canonical_relation(right)
            if relation is None:
                graph.warnings.append(
                    f"Unknown BloodHound right {right!r} on {identifier!r}; edge ignored"
                )
                continue
            if relation in (HAS_SESSION, CONTAINS):
                continue
            pending.append((principal.strip(), relation, identifier))

        for link in _list_field(item, "Links", identifier):
            guid = link.get("GUID") or link.get("ObjectIdentifier")
            if not isinstance(guid, str):
                continue
            target = guid_to_id.get(guid.strip().strip("{}").lower())
            if target is not None:
                pending.append((identifier, GPLINK, target))

        for spn in _string_list(item.get("AllowedToDelegate")):
            target = spn_to_id.get(spn.strip().lower())
            if target is not None:
                pending.append((identifier, "AllowedToDelegate", target))

        properties = item.get("Properties")
        if isinstance(properties, dict):
            for spn in _string_list(properties.get("allowedtodelegate")):
                target = spn_to_id.get(spn.strip().lower())
                if target is not None:
                    pending.append((identifier, "AllowedToDelegate", target))

    for source, relation, target in pending:
        _apply_edge(graph, source, relation, target, strict=False)

    _apply_dn_containment(graph, dn_to_id)
    derive_ou_control(graph)
    if graph.domain is None:
        graph.domain = _guess_domain(graph)
    return graph


def _bloodhound_object(item: dict[str, Any], object_type: str, key: str, index: int) -> ADObject:
    properties = _lower_keys(item.get("Properties"), f"Properties of {key}[{index}]")
    raw_id = (
        item.get("ObjectIdentifier") or properties.get("objectid") or properties.get("objectsid")
    )
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise GraphError(f"{key}[{index}] needs 'ObjectIdentifier'")
    object_id = raw_id.strip()
    spn = _string_list(properties.get("serviceprincipalnames"))
    if not spn:
        single = properties.get("spn")
        spn = _string_list(single)
    if _looks_like_sid(object_id) and not _is_valid_sid(object_id):
        raise GraphError(
            f"Invalid SID {object_id!r} at {key}[{index}]. "
            "A SID looks like S-1-5-21-<domain>-<rid>."
        )
    properties["spn"] = list(spn)
    _normalize_bloodhound_flags(properties)
    name = properties.get("name") or properties.get("samaccountname") or object_id
    return ADObject(
        id=object_id,
        name=str(name).strip(),
        type=object_type,
        properties=properties,
    )


def _normalize_bloodhound_flags(properties: dict[str, Any]) -> None:
    """Copy BloodHound flag names onto the names the checks read."""
    if "dontreqpreauth" in properties:
        properties["preauth_required"] = not _truthy(properties["dontreqpreauth"])
    if "pwdneverexpires" in properties:
        properties["password_never_expires"] = _truthy(properties["pwdneverexpires"])
    if "unconstraineddelegation" in properties:
        properties["unconstrained_delegation"] = _truthy(properties["unconstraineddelegation"])
    if "trustedtoauth" in properties:
        properties["trusted_to_auth_for_delegation"] = _truthy(properties["trustedtoauth"])
    if "isdc" in properties:
        properties["is_dc"] = _truthy(properties["isdc"])
    if "admincount" in properties:
        with contextlib.suppress(TypeError, ValueError):
            properties["admin_count"] = int(properties["admincount"])


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1"}
    if isinstance(value, int):
        return value != 0
    return False


def _apply_dn_containment(graph: Graph, dn_to_id: dict[str, str]) -> None:
    for obj in list(graph.objects.values()):
        dn = obj.get("dn") or obj.get("distinguishedname")
        if not isinstance(dn, str) or not dn.strip():
            continue
        parent = _parent_dn(dn)
        if not parent:
            continue
        parent_id = dn_to_id.get(parent.lower())
        if parent_id is None:
            continue
        parent_object = graph.objects[parent_id]
        if parent_object.type in (OU, DOMAIN):
            graph.add_edge(parent_id, obj.id, CONTAINS)


def _parent_dn(dn: str) -> str:
    parts = dn.split(",", 1)
    return parts[1].strip() if len(parts) > 1 else ""


def _guess_domain(graph: Graph) -> str | None:
    for obj in graph.objects.values():
        dn = obj.get("dn") or obj.get("distinguishedname")
        if isinstance(dn, str) and dn.count("DC=") >= 1:
            lower = dn.lower()
            index = lower.find("dc=")
            return dn[index:].replace("DC=", "").replace("dc=", "").replace(",", ".").upper()
    return None


# -- shared graph building ------------------------------------------------


def _apply_edge(graph: Graph, source: str, relation: str, target: str, strict: bool) -> None:
    missing = [name for name in (source, target) if name not in graph.objects]
    if missing:
        if strict:
            raise GraphError(
                f"Relation {relation!r} refers to object(s) not in the dump: {', '.join(missing)}"
            )
        if relation == HAS_SESSION:
            graph.warnings.append(
                f"Session skipped: {', '.join(missing)} not in the dump "
                f"(user {source!r} on computer {target!r})"
            )
        else:
            graph.warnings.append(
                f"Edge {relation!r} skipped: object(s) not in dump: {', '.join(missing)}"
            )
        return
    if strict and relation == HAS_SESSION and graph.objects[target].type != COMPUTER:
        raise GraphError(
            f"HasSession must point to a computer, not to {target!r} ({graph.objects[target].type})"
        )
    if _reject_cross_domain(graph, source, target, relation, strict):
        return
    graph.add_edge(source, target, relation)


def _reject_cross_domain(
    graph: Graph, source: str, target: str, relation: str, strict: bool
) -> bool:
    """Stop an edge that joins objects of two different domains. True if blocked."""
    source_domain = _domain_of(graph, source)
    target_domain = _domain_of(graph, target)
    if source_domain is None or target_domain is None or source_domain == target_domain:
        return False
    message = (
        f"Relation {relation!r} joins two domains: {source!r} in {source_domain} "
        f"and {target!r} in {target_domain}"
    )
    if strict:
        raise GraphError(message)
    graph.warnings.append(f"{message}; edge skipped")
    return True


def _domain_of(graph: Graph, object_id: str) -> str | None:
    obj = graph.objects.get(object_id)
    if obj is None:
        return graph.domain.upper() if graph.domain else None
    value = obj.get("domain")
    if isinstance(value, str) and value.strip():
        return value.strip().upper()
    dn = obj.get("dn") or obj.get("distinguishedname")
    if isinstance(dn, str):
        from_dn = _domain_from_dn(dn)
        if from_dn:
            return from_dn
    return graph.domain.upper() if graph.domain else None


def _domain_from_dn(dn: str) -> str | None:
    parts = [part.strip() for part in dn.split(",")]
    components = [part[3:].strip() for part in parts if part.lower().startswith("dc=")]
    if not components:
        return None
    return ".".join(components).upper()


def _looks_like_sid(value: str) -> bool:
    return value.strip().upper().startswith("S-")


def _is_valid_sid(value: str) -> bool:
    return _SID_PATTERN.match(value.strip()) is not None


def _valid_sid(graph: Graph, value: str, context: str) -> bool:
    """Warn and return False for a malformed SID reference."""
    if not _looks_like_sid(value) or _is_valid_sid(value):
        return True
    graph.warnings.append(f"Invalid SID {value!r} in a {context}; reference ignored")
    return False


def derive_ou_control(graph: Graph) -> None:
    """Copy a right on an OU down to the objects inside it, as BloodHound does."""
    for edge in list(graph.edges):
        if edge.relation not in CONTROL_RELATIONS:
            continue
        target = graph.objects.get(edge.target)
        if target is None or target.type != OU:
            continue
        for child_id in graph.descendants(target.id):
            graph.add_edge(
                edge.source,
                child_id,
                edge.relation,
                derived_from=target.name,
            )


def _require_dict(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise GraphError(f"{context} must be a JSON object")
    return value


def _list_field(item: dict[str, Any], key: str, context: str) -> list[dict[str, Any]]:
    value = item.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise GraphError(f"{context!r} field {key!r} must be a list")
    return [_require_dict(entry, f"{key} entry of {context!r}") for entry in value]


def _string_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(str(entry) for entry in value if str(entry).strip())
    return ()


def _lower_keys(value: Any, context: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise GraphError(f"{context} must be a JSON object")
    return {str(key).lower(): item for key, item in value.items()}
