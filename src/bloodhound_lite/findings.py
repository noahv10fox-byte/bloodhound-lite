"""Findings: misconfigurations in the directory, each with a severity."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from bloodhound_lite.model import (
    ADMIN_TO,
    ALLOWED_TO_ACT,
    ALLOWED_TO_DELEGATE,
    COMPUTER,
    DANGEROUS_ACLS,
    GROUP,
    MEMBER_OF,
    OU,
    TIER0_GROUPS,
    USER,
    ADObject,
    Graph,
    normalize_name,
)

CATEGORY_NESTED_GROUPS = "nested_groups"
CATEGORY_KERBEROASTABLE = "kerberoastable"
CATEGORY_ASREP = "asrep_roastable"
CATEGORY_UNCONSTRAINED_DELEGATION = "unconstrained_delegation"
CATEGORY_CONSTRAINED_DELEGATION = "constrained_delegation"
CATEGORY_DANGEROUS_ACL = "dangerous_acl"
CATEGORY_ADMIN_SESSION = "admin_session_untrusted"
CATEGORY_STALE_ADMIN = "stale_admin_password"
CATEGORY_PROTOCOL_DELEGATION = "protocol_delegation"
CATEGORY_ADMINCOUNT_ANOMALY = "admincount_anomaly"
CATEGORY_RBCD = "rbcd"
CATEGORY_CIRCULAR_GROUPS = "circular_groups"

CATEGORIES: tuple[str, ...] = (
    CATEGORY_NESTED_GROUPS,
    CATEGORY_KERBEROASTABLE,
    CATEGORY_ASREP,
    CATEGORY_UNCONSTRAINED_DELEGATION,
    CATEGORY_CONSTRAINED_DELEGATION,
    CATEGORY_DANGEROUS_ACL,
    CATEGORY_ADMIN_SESSION,
    CATEGORY_STALE_ADMIN,
    CATEGORY_PROTOCOL_DELEGATION,
    CATEGORY_ADMINCOUNT_ANOMALY,
    CATEGORY_RBCD,
    CATEGORY_CIRCULAR_GROUPS,
)

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")
SEVERITY_RANK: dict[str, int] = {
    name: len(SEVERITIES) - index for index, name in enumerate(SEVERITIES)
}

# A local admin on this many computers (or more) counts as "many".
LOCAL_ADMIN_THRESHOLD = 3


@dataclass(frozen=True)
class Finding:
    """One reported misconfiguration."""

    category: str
    severity: str
    title: str
    detail: str
    objects: tuple[str, ...] = ()
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def blocks(self) -> bool:
        """True for the severities that make the process exit with 1."""
        return self.severity in {"critical", "high"}

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "objects": list(self.objects),
            "extra": dict(self.extra),
        }


@dataclass(frozen=True)
class FindingsReport:
    """All findings of one dump."""

    findings: tuple[Finding, ...]

    @property
    def blocking(self) -> bool:
        return any(finding.blocks for finding in self.findings)

    def counts(self) -> dict[str, int]:
        counted = dict.fromkeys(SEVERITIES, 0)
        for finding in self.findings:
            counted[finding.severity] = counted.get(finding.severity, 0) + 1
        counted["total"] = len(self.findings)
        return counted

    def by_category(self) -> dict[str, int]:
        counted = dict.fromkeys(CATEGORIES, 0)
        for finding in self.findings:
            counted[finding.category] = counted.get(finding.category, 0) + 1
        return counted

    def to_dict(self) -> dict[str, object]:
        return {
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": {**self.counts(), "by_category": self.by_category()},
        }


def collect_findings(graph: Graph) -> FindingsReport:
    """Run every check and return the findings, most severe first."""
    findings: list[Finding] = []
    findings.extend(_nested_group_findings(graph))
    findings.extend(_kerberoastable_findings(graph))
    findings.extend(_asrep_findings(graph))
    findings.extend(_delegation_findings(graph))
    findings.extend(_acl_findings(graph))
    findings.extend(_admin_session_findings(graph))
    findings.extend(_stale_admin_findings(graph))
    findings.extend(_protocol_delegation_findings(graph))
    findings.extend(_admincount_anomaly_findings(graph))
    findings.extend(_rbcd_findings(graph))
    findings.extend(_circular_group_findings(graph))
    findings.sort(
        key=lambda item: (-SEVERITY_RANK.get(item.severity, 0), item.category, item.title)
    )
    return FindingsReport(findings=tuple(findings))


# -- individual checks ----------------------------------------------------


def _nested_group_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for group in graph.by_type(GROUP):
        if graph.is_privileged_group(group.id):
            continue
        chain = _membership_chain(graph, group.id)
        if chain is None:
            continue
        privileged, depth = chain
        severity = "critical" if normalize_name(privileged.name) in TIER0_GROUPS else "high"
        findings.append(
            Finding(
                category=CATEGORY_NESTED_GROUPS,
                severity=severity,
                title=f"{group.name} reaches {privileged.name} through nested group membership",
                detail=(
                    f"{group.name} is nested {depth} membership step(s) away from "
                    f"{privileged.name}: every member of {group.name} is a member of "
                    f"{privileged.name}."
                ),
                objects=(group.id, privileged.id),
                extra={"hops": str(depth), "privileged_group": privileged.id},
            )
        )
    return findings


def _membership_chain(graph: Graph, start_id: str) -> tuple[ADObject, int] | None:
    """Nearest privileged group above a group, and the number of MemberOf hops."""
    seen = {start_id}
    queue: deque[tuple[str, int]] = deque([(start_id, 0)])
    while queue:
        current, depth = queue.popleft()
        for edge in graph.outgoing(current):
            if edge.relation != MEMBER_OF or edge.target in seen:
                continue
            seen.add(edge.target)
            target = graph.objects.get(edge.target)
            if target is None:
                continue
            if graph.is_privileged_group(target.id):
                return target, depth + 1
            queue.append((edge.target, depth + 1))
    return None


def _identity_severity(graph: Graph, obj: ADObject) -> str:
    if graph.is_tier0(obj.id):
        return "critical"
    if graph.is_privileged(obj.id):
        return "high"
    return "medium"


def _kerberoastable_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for obj in [*graph.by_type(USER), *graph.by_type(COMPUTER)]:
        if not obj.bool_prop("enabled", default=True):
            continue
        spn = obj.list_prop("spn")
        if not spn and not obj.bool_prop("has_spn") and not obj.bool_prop("hasspn"):
            continue
        findings.append(
            Finding(
                category=CATEGORY_KERBEROASTABLE,
                severity=_identity_severity(graph, obj),
                title=f"{obj.name} ({obj.type}) has a service principal name",
                detail=(
                    f"{obj.name} owns the SPN {', '.join(spn) or '(SPN flag set)'}. "
                    "Any authenticated user can request a service ticket for it and crack "
                    "the encrypted part offline to recover its password."
                ),
                objects=(obj.id,),
                extra={"spn": ", ".join(spn)},
            )
        )
    return findings


def _asrep_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for user in graph.by_type(USER):
        if not user.bool_prop("enabled", default=True):
            continue
        if user.bool_prop("preauth_required", default=True):
            continue
        findings.append(
            Finding(
                category=CATEGORY_ASREP,
                severity=_identity_severity(graph, user),
                title=f"{user.name} does not require Kerberos pre-authentication",
                detail=(
                    f"{user.name} returns an AS-REP to any user without pre-authentication. "
                    "The reply can be cracked offline to recover the account password."
                ),
                objects=(user.id,),
            )
        )
    return findings


def _delegation_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for obj in [*graph.by_type(USER), *graph.by_type(COMPUTER)]:
        if not obj.bool_prop("unconstrained_delegation"):
            continue
        severity = (
            "critical" if graph.is_tier0(obj.id) or graph.is_domain_controller(obj.id) else "high"
        )
        findings.append(
            Finding(
                category=CATEGORY_UNCONSTRAINED_DELEGATION,
                severity=severity,
                title=f"{obj.name} ({obj.type}) has unconstrained delegation",
                detail=(
                    f"{obj.name} can receive and cache the Kerberos tickets of every user that "
                    "authenticates to it. A local administrator on it can impersonate those "
                    "users, including domain administrators."
                ),
                objects=(obj.id,),
            )
        )
    for edge in graph.edges:
        if edge.relation != ALLOWED_TO_DELEGATE:
            continue
        source = graph.objects.get(edge.source)
        target = graph.objects.get(edge.target)
        if source is None or target is None or source.id == target.id:
            continue
        severity = "high" if graph.is_tier0(target.id) else "medium"
        findings.append(
            Finding(
                category=CATEGORY_CONSTRAINED_DELEGATION,
                severity=severity,
                title=f"{source.name} can delegate authentication to {target.name}",
                detail=(
                    f"{source.name} holds an allowed-to-delegate right over {target.name}. "
                    "Code run as this account can request tickets for the target service and "
                    "act as any user towards it."
                ),
                objects=(source.id, target.id),
            )
        )
    return findings


def _acl_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for edge in graph.edges:
        if edge.relation not in DANGEROUS_ACLS:
            continue
        source = graph.objects.get(edge.source)
        target = graph.objects.get(edge.target)
        if source is None or target is None:
            continue
        if target.type == OU:
            continue  # the right is reported on the objects inside the OU
        if source.id == target.id:
            continue
        if not graph.is_high_value(target.id):
            continue
        if graph.is_privileged(source.id):
            continue  # an account that already reaches a privileged group owes nothing to this
        critical = edge.relation == "DCSync" or graph.is_tier0(target.id)
        inherited = f" Inherited from {edge.derived_from}." if edge.derived_from else ""
        findings.append(
            Finding(
                category=CATEGORY_DANGEROUS_ACL,
                severity="critical" if critical else "high",
                title=f"{source.name} has {edge.relation} on {target.name}",
                detail=(
                    f"{source.name} ({source.type}) holds {edge.relation} over the high value "
                    f"object {target.name} ({target.type}).{inherited}"
                ),
                objects=(source.id, target.id),
                extra={
                    "relation": edge.relation,
                    "derived_from": edge.derived_from or "",
                },
            )
        )
    return findings


def _admin_session_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for computer in graph.by_type(COMPUTER):
        if graph.is_domain_controller(computer.id) or computer.bool_prop("trusted"):
            continue
        for user_id in graph.sessions_on(computer.id):
            user = graph.objects.get(user_id)
            if user is None or not graph.is_privileged(user_id):
                continue
            severity = "critical" if graph.is_tier0(user_id) else "high"
            findings.append(
                Finding(
                    category=CATEGORY_ADMIN_SESSION,
                    severity=severity,
                    title=(
                        f"Privileged session of {user.name} on the untrusted "
                        f"computer {computer.name}"
                    ),
                    detail=(
                        f"{user.name} holds a session on {computer.name}, which is not a domain "
                        "controller and is not marked trusted. Credentials of a privileged "
                        "account can be recovered from the memory of that computer."
                    ),
                    objects=(user.id, computer.id),
                )
            )
    return findings


def _protocol_delegation_findings(graph: Graph) -> list[Finding]:
    """Computers trusted for protocol transition delegation."""
    findings: list[Finding] = []
    for computer in graph.by_type(COMPUTER):
        if not (
            computer.bool_prop("trusted_to_auth_for_delegation")
            or computer.bool_prop("trustedtoauth")
        ):
            continue
        severity = "critical" if graph.is_tier0(computer.id) else "high"
        findings.append(
            Finding(
                category=CATEGORY_PROTOCOL_DELEGATION,
                severity=severity,
                title=f"{computer.name} can delegate with protocol transition",
                detail=(
                    f"{computer.name} is trusted for protocol transition delegation. An account "
                    "that controls it can authenticate any user to the delegated service "
                    "without that user's password, so it can impersonate a domain administrator."
                ),
                objects=(computer.id,),
                extra={"delegation": "protocol transition"},
            )
        )
    return findings


def _admincount_anomaly_findings(graph: Graph) -> list[Finding]:
    """Users with adminCount set but no privileged group membership."""
    findings: list[Finding] = []
    for user in graph.by_type(USER):
        admin_count = user.int_prop("admin_count")
        if admin_count < 1:
            continue
        if any(graph.is_privileged_group(group_id) for group_id in graph.groups_of(user.id)):
            continue
        findings.append(
            Finding(
                category=CATEGORY_ADMINCOUNT_ANOMALY,
                severity="medium",
                title=(
                    f"{user.name} has adminCount {admin_count} but no privileged group membership"
                ),
                detail=(
                    f"{user.name} has adminCount {admin_count}, yet the account is not a member "
                    "of any privileged group, directly or through nesting. Either the account "
                    "kept rights that nobody reviewed, or AdminSDHolder protection was removed "
                    "and the value stayed behind."
                ),
                objects=(user.id,),
                extra={"admin_count": str(admin_count)},
            )
        )
    return findings


def _stale_admin_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for user in graph.by_type(USER):
        if not user.bool_prop("password_never_expires"):
            continue
        principals = {user.id, *graph.groups_of(user.id)}
        computers: set[str] = set()
        for principal in principals:
            for edge in graph.outgoing(principal):
                if edge.relation == ADMIN_TO:
                    computers.add(edge.target)
        if len(computers) < LOCAL_ADMIN_THRESHOLD:
            continue
        findings.append(
            Finding(
                category=CATEGORY_STALE_ADMIN,
                severity="high",
                title=f"{user.name} has a password that never expires and local admin on "
                f"{len(computers)} computers",
                detail=(
                    f"{user.name} is a local administrator on {len(computers)} computers "
                    f"(threshold {LOCAL_ADMIN_THRESHOLD}) and its password never expires. "
                    "One stolen password gives permanent access to every one of those hosts."
                ),
                objects=(user.id, *sorted(computers)),
                extra={"computers": str(len(computers))},
            )
        )
    return findings


def _rbcd_findings(graph: Graph) -> list[Finding]:
    findings: list[Finding] = []
    for edge in graph.edges:
        if edge.relation != ALLOWED_TO_ACT:
            continue
        source = graph.objects.get(edge.source)
        target = graph.objects.get(edge.target)
        if source is None or target is None or source.id == target.id:
            continue
        severity = (
            "high"
            if graph.is_tier0(target.id) or graph.is_domain_controller(target.id)
            else "medium"
        )
        findings.append(
            Finding(
                category=CATEGORY_RBCD,
                severity=severity,
                title=(
                    f"{source.name} can act on behalf of {target.name} "
                    "(resource-based constrained delegation)"
                ),
                detail=(
                    f"{source.name} holds an AllowedToAct right over {target.name}. "
                    "It can authenticate to that computer as any user, so control of "
                    "this account is enough to impersonate a privileged user on the target."
                ),
                objects=(source.id, target.id),
            )
        )
    return findings


def _circular_group_findings(graph: Graph) -> list[Finding]:
    """Groups that are members of themselves through a MemberOf cycle."""
    findings: list[Finding] = []
    for group in graph.by_type(GROUP):
        if not _group_in_cycle(graph, group.id):
            continue
        findings.append(
            Finding(
                category=CATEGORY_CIRCULAR_GROUPS,
                severity="medium",
                title=f"{group.name} is part of a circular group membership",
                detail=(
                    f"{group.name} reaches itself through a cycle of MemberOf edges. "
                    "Nested membership never terminates for this group, so every member "
                    "inherits its privileges indefinitely."
                ),
                objects=(group.id,),
            )
        )
    return findings


def _group_in_cycle(graph: Graph, start_id: str) -> bool:
    """True when start_id can reach itself through MemberOf edges."""
    seen = {start_id}
    queue: deque[str] = deque([start_id])
    while queue:
        current = queue.popleft()
        for edge in graph.outgoing(current):
            if edge.relation != MEMBER_OF:
                continue
            if edge.target == start_id:
                return True
            if edge.target not in seen:
                seen.add(edge.target)
                queue.append(edge.target)
    return False
