# bloodhound-lite

Find Active Directory attack paths from a JSON dump: nested groups that reach
privileged groups, Kerberoastable and AS-REP roastable accounts, delegation,
dangerous ACLs, privileged sessions on untrusted hosts and stale admin
passwords.

`bloodhound-lite` reads a file. It never talks to a domain controller, never
uses credentials and needs no network. Runtime code uses the Python standard
library only.

## Install

```console
$ python -m pip install -e .
$ bloodhound-lite --version
bloodhound-lite 0.9.0
```

Python 3.10 or newer.

## Commands

### `load` - build the graph

```console
$ bloodhound-lite load tests/dumps/nested_groups.json
Domain: CORP.LOCAL
Objects: 8
  computer   2
  group      3
  user       3
Edges: 6 (walkable 6, derived 0)
```

`--format json` prints the same counts as a JSON object, plus the warnings.

### `paths` - search attack paths

```console
$ bloodhound-lite paths tests/dumps/nested_groups.json --from alice --to "DOMAIN ADMINS"
Source: ALICE (user)
Max depth: 8
Limit: 10 path(s) per target

Target: DOMAIN ADMINS (group)
  Path 1 of 1 (length 3)
  1. ALICE (user) -[MemberOf]-> HELPDESK (group)
     ALICE is a member of HELPDESK
  2. HELPDESK (group) -[MemberOf]-> TIER2 ADMINS (group)
     HELPDESK is a member of TIER2 ADMINS
  3. TIER2 ADMINS (group) -[MemberOf]-> DOMAIN ADMINS (group)
     TIER2 ADMINS is a member of DOMAIN ADMINS
```

- `--from` accepts an object id (`user:alice`, a SID), a name (`ALICE`) or a
  samAccountName (`alice`, `alice@corp.local`, `CORP\alice`).
- `--to` takes one or more references, comma separated.
- `--max-depth` limits the hops (default 8). The search is breadth first, so
  every reported path is a shortest path.
- All shortest paths are printed, up to `--limit` paths per target (default
  10). When more exist, the output says so.
- `--avoid` leaves objects out of the search, comma separated: trap accounts,
  service accounts you must not touch, or a group that already has a known
  path. A path through an avoided object is not printed.
- `--through` keeps only paths that pass through a given object, comma
  separated: useful to see which attack paths go through an object you already
  control or suspect is compromised.
- `--all-paths` shows every simple path up to `--max-depth`, not only the
  shortest ones: useful to see alternate routes into a target. Cycles are not
  followed twice.
- `--exclude-relations` leaves relation types out of the search, comma
  separated and case-insensitive (for example `MemberOf,GPLink`). It applies to
  paths, `reachable`, `distances`, `entry_points` and `entry_distances`.
  Findings are not affected.
- The JSON output also lists `reachable` (every object id reached within
  `--max-depth`) and `distances` (hops from the source to each), so you can
  spot the closest entry points even when a target is not reached.
- It also lists `entry_points` (every object id that can reach a target within
  `--max-depth`) and `entry_distances` (hops from each to the nearest target),
  so you can choose where to start even before a path is found.
- `--explain-edges` adds one line per hop with the ACE or membership that
  allows it.
- `--format json` prints the same result as JSON (this is the whole output of a
  one hop search):

```json
{
  "source": {
    "id": "user:helpdesk1",
    "name": "HELPDESK1",
    "type": "user"
  },
  "max_depth": 8,
  "limit": 10,
  "avoid": [],
  "through": [],
  "all_paths": false,
  "excluded_relations": [],
  "reachable": [
    "group:domain-admins",
    "group:helpdesk",
    "group:server-admins",
    "ou:admins",
    "user:helpdesk1"
  ],
  "distances": {
    "group:domain-admins": 1,
    "group:helpdesk": 1,
    "group:server-admins": 1,
    "ou:admins": 1,
    "user:helpdesk1": 0
  },
  "entry_points": [
    "group:domain-admins",
    "user:da",
    "user:helpdesk1"
  ],
  "entry_distances": {
    "group:domain-admins": 0,
    "user:da": 1,
    "user:helpdesk1": 1
  },
  "paths": [
    {
      "target": {
        "id": "group:domain-admins",
        "name": "DOMAIN ADMINS",
        "type": "group"
      },
      "length": 1,
      "nodes": [
        "user:helpdesk1",
        "group:domain-admins"
      ],
      "relations": [
        "GenericAll"
      ],
      "hops": [
        {
          "from": {
            "id": "user:helpdesk1",
            "name": "HELPDESK1",
            "type": "user"
          },
          "to": {
            "id": "group:domain-admins",
            "name": "DOMAIN ADMINS",
            "type": "group"
          },
          "relation": "GenericAll",
          "explanation": "HELPDESK1 has GenericAll (full control) on DOMAIN ADMINS (inherited from OU=ADMINS,DC=CORP,DC=LOCAL)",
          "evidence": "ACE GenericAll on OU=ADMINS,DC=CORP,DC=LOCAL, inherited by DOMAIN ADMINS",
          "derived_from": "OU=ADMINS,DC=CORP,DC=LOCAL"
        }
      ]
    }
  ],
  "unreachable": [],
  "truncated": []
}
```

That hop comes from a right on an OU, and the text output says where it came from:

```console
$ bloodhound-lite paths tests/dumps/acl_on_admin_ou.json --from helpdesk1 --to "DOMAIN ADMINS" --explain-edges
Source: HELPDESK1 (user)
Max depth: 8
Limit: 10 path(s) per target

Target: DOMAIN ADMINS (group)
  Path 1 of 1 (length 1)
  1. HELPDESK1 (user) -[GenericAll]-> DOMAIN ADMINS (group)
     HELPDESK1 has GenericAll (full control) on DOMAIN ADMINS (inherited from OU=ADMINS,DC=CORP,DC=LOCAL)
     why: ACE GenericAll on OU=ADMINS,DC=CORP,DC=LOCAL, inherited by DOMAIN ADMINS
```

Avoiding an object and capping the number of paths:

```console
$ bloodhound-lite paths tests/dumps/nested_groups.json --from alice --to "DOMAIN ADMINS" --avoid "TIER2 ADMINS"
Source: ALICE (user)
Max depth: 8
Limit: 10 path(s) per target
Avoiding: group:tier2

No path found from ALICE (user) within depth 8.
  unreachable: DOMAIN ADMINS (group)

$ bloodhound-lite paths tests/dumps/large_enterprise.json --from deepuser --to "DOMAIN ADMINS" --max-depth 12 --limit 1
Source: DEEPUSER (user)
Max depth: 12
Limit: 1 path(s) per target

Target: DOMAIN ADMINS (group)
  Path 1 of 1 (length 11)
  1. DEEPUSER (user) -[MemberOf]-> CHAIN00 (group)
     DEEPUSER is a member of CHAIN00
```

Ignoring membership edges so the search only walks other kinds of hops:

```console
$ bloodhound-lite paths tests/dumps/nested_groups.json --from alice --to "DOMAIN ADMINS" --exclude-relations MemberOf
Source: ALICE (user)
Max depth: 8
Limit: 10 path(s) per target
Excluding relations: MemberOf

No path found from ALICE (user) within depth 8.
  unreachable: DOMAIN ADMINS (group)
```

The 230 object dump answers that search in about 0.1 ms after the JSON is
parsed, and the whole CLI run takes about 65 ms with the Python start
included. `tests/test_paths.py` fails when the search needs 5 s or more.

### `findings` - misconfigurations by category

```console
$ bloodhound-lite findings tests/dumps/acl_on_admin_ou.json
Findings:
  [critical] admin_session_untrusted   Privileged session of DA.ADMIN on the untrusted computer WS01.CORP.LOCAL
  [critical] dangerous_acl             HELPDESK1 has GenericAll on DOMAIN ADMINS
  [high    ] constrained_delegation    SVC-BACKUP can delegate authentication to DC01.CORP.LOCAL
  [high    ] stale_admin_password      DAVE has a password that never expires and local admin on 3 computers
  [high    ] unconstrained_delegation  WEB.ADMIN (user) has unconstrained delegation
  [medium  ] asrep_roastable           SVC-BACKUP does not require Kerberos pre-authentication
  [medium  ] kerberoastable            DAVE (user) has a service principal name
  [medium  ] kerberoastable            SVC-BACKUP (user) has a service principal name

Summary: 2 critical, 3 high, 3 medium, 0 low - 8 finding(s)
```

`--format json` gives the same data with stable field names. This is the
complete output for `findings --format json tests/dumps/nested_groups.json`:

```json
{
  "findings": [
    {
      "category": "admin_session_untrusted",
      "severity": "critical",
      "title": "Privileged session of DA.ADMIN on the untrusted computer WS01.CORP.LOCAL",
      "detail": "DA.ADMIN holds a session on WS01.CORP.LOCAL, which is not a domain controller and is not marked trusted. Credentials of a privileged account can be recovered from the memory of that computer.",
      "objects": ["user:da", "computer:ws01"],
      "extra": {}
    },
    {
      "category": "nested_groups",
      "severity": "critical",
      "title": "HELPDESK reaches DOMAIN ADMINS through nested group membership",
      "detail": "HELPDESK is nested 2 membership step(s) away from DOMAIN ADMINS: every member of HELPDESK is a member of DOMAIN ADMINS.",
      "objects": ["group:helpdesk", "group:domain-admins"],
      "extra": {"hops": "2", "privileged_group": "group:domain-admins"}
    },
    {
      "category": "nested_groups",
      "severity": "critical",
      "title": "TIER2 ADMINS reaches DOMAIN ADMINS through nested group membership",
      "detail": "TIER2 ADMINS is nested 1 membership step(s) away from DOMAIN ADMINS: every member of TIER2 ADMINS is a member of DOMAIN ADMINS.",
      "objects": ["group:tier2", "group:domain-admins"],
      "extra": {"hops": "1", "privileged_group": "group:domain-admins"}
    }
  ],
  "summary": {
    "critical": 3,
    "high": 0,
    "medium": 0,
    "low": 0,
    "total": 3,
    "by_category": {
      "nested_groups": 2,
      "kerberoastable": 0,
      "asrep_roastable": 0,
      "unconstrained_delegation": 0,
      "constrained_delegation": 0,
      "dangerous_acl": 0,
      "admin_session_untrusted": 1,
      "stale_admin_password": 0
    }
  }
}
```

## Findings and severities

| Category | What it reports | Severity | Example dump |
| --- | --- | --- | --- |
| `nested_groups` | A group whose membership chain ends in a privileged group, with the number of hops | `critical` when it reaches a tier-0 group (Domain Admins, Enterprise Admins, Administrators, Domain Controllers, Schema Admins, Key Admins), `high` when it reaches another privileged group | `nested_groups.json` |
| `kerberoastable` | An enabled user or computer account with a service principal name | `critical` for a tier-0 identity, `high` for a privileged one, `medium` otherwise | `acl_on_admin_ou.json` |
| `asrep_roastable` | An enabled user without Kerberos pre-authentication | same rule as above | `acl_on_admin_ou.json` |
| `unconstrained_delegation` | An account or computer trusted for unconstrained delegation | `critical` for a tier-0 identity or a domain controller, `high` otherwise | `acl_on_admin_ou.json` |
| `constrained_delegation` | An `AllowedToDelegate` right over another object | `high` when the target is tier-0, `medium` otherwise | `acl_on_admin_ou.json` |
| `dangerous_acl` | `GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`/`Owns`, `ForceChangePassword`, `AddMember` or `DCSync` on a high value object, inherited OU rights included | `critical` for `DCSync` or a tier-0 target, `high` otherwise | `acl_on_admin_ou.json` |
| `admin_session_untrusted` | A privileged account with a session on a computer that is not a domain controller and is not marked `trusted` | `critical` for a tier-0 account, `high` otherwise | `nested_groups.json` |
| `stale_admin_password` | A user whose password never expires and that is local administrator on 3 or more computers (directly or through a group) | `high` | `acl_on_admin_ou.json` |
| `protocol_delegation` | A computer trusted for protocol transition delegation (`trusted_to_auth_for_delegation`) | `critical` for a domain controller, `high` for any other computer | `delegation_and_admincount.json` |
| `admincount_anomaly` | A user with `admin_count` above 0 that is not a member of any privileged group, directly or through nesting | `medium` | `delegation_and_admincount.json` |
| `rbcd` | An `AllowedToAct` right that lets one account authenticate as any user to a target computer (resource-based constrained delegation) | `high` when the target is tier-0 or a domain controller, `medium` otherwise | `rbcd.json` |
| `circular_groups` | A group that reaches itself through a cycle of `MemberOf` edges | `medium` | `circular_groups.json` |

Two rules keep the output short:

- An ACL is not reported when the principal already reaches a privileged group.
  A Domain Admin with `GenericAll` on the domain is not news.
- A right on an OU is reported on the objects inside the OU, not on the OU.

High value objects are the domain, domain controllers, objects with
`admin_count` above zero, privileged groups and objects with `high_value: true`.

## How to add a new finding

The checks live in `src/bloodhound_lite/findings.py`. The steps below add one
more, with its tests and its documentation. Write the code first, then the
dump, then the test.

1. Add the category name as a constant next to the other `CATEGORY_*` names and
   append it to the `CATEGORIES` tuple. The summary `by_category` and the JSON
   output pick it up automatically.
2. Write the check at the end of the file:

   ```python
   def _trusted_host_findings(graph: Graph) -> list[Finding]:
       findings: list[Finding] = []
       for computer in graph.by_type(COMPUTER):
           if not computer.bool_prop("trusted"):
               continue
           findings.append(
               Finding(
                   category=CATEGORY_TRUSTED_HOST,
                   severity="low",
                   title=f"{computer.name} is marked trusted",
                   detail=(
                       f"{computer.name} is marked trusted, so a privileged session there "
                       "is not reported by the admin session check."
                   ),
                   objects=(computer.id,),
                   extra={"trusted": "true"},
               )
           )
       return findings
   ```

   Use the graph helpers instead of writing your own walk: `graph.by_type()`,
   `graph.groups_of()`, `graph.sessions_on()`, `graph.is_privileged()`,
   `graph.is_tier0()`, `graph.is_high_value()` and `graph.is_domain_controller()`.
   One `Finding` per problem, with the objects that carry the problem.
3. Register it in `collect_findings()` with
   `findings.extend(_trusted_host_findings(graph))`. Sorting and the summary are
   done for you.
4. Pick the severity from `SEVERITIES`. `critical` and `high` make the process
   exit with 1 (`Finding.blocks`). A new `low` check does not change the exit
   code.
5. Add a small dump to `tests/dumps/` that triggers the new check and nothing
   else, for example `tests/dumps/trusted_host.json`.
6. Add a test to `tests/test_findings.py` that compares the exact
   `(category, severity, objects)` triples, and, if the check reads a rare
   field, a second test with a dump where the field is absent.
7. Add the row to the findings table above, with the severity rule and the
   example dump file name.
8. Run the four checks from the Development section. If `ruff format` rewrites
   the file, commit the formatted version.

The existing checks must not change their output when you add a new one. The
exact-triple tests in `tests/test_findings.py` catch that.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings and no path. `load` always returns 0 unless the dump is bad. |
| `1` | At least one `critical`/`high` finding, or at least one path found. |
| `2` | The dump cannot be read or parsed, or the graph is invalid (unknown type, unknown relation, dangling reference in a native dump, unknown object in a query, bad `--max-depth`, bad `--exclude-relations`). |

## Input format

### Native bloodhound-lite dump

```json
{
  "format": "bloodhound-lite",
  "version": 1,
  "domain": "CORP.LOCAL",
  "objects": [
    {
      "id": "user:alice",
      "name": "ALICE",
      "type": "user",
      "properties": {"display_name": "Alice Novak", "enabled": true},
      "relations": [{"relation": "MemberOf", "target": "group:helpdesk"}]
    },
    {"id": "group:helpdesk", "name": "HELPDESK", "type": "group"},
    {"id": "group:tier2", "name": "TIER2 ADMINS", "type": "group"},
    {
      "id": "group:domain-admins",
      "name": "DOMAIN ADMINS",
      "type": "group",
      "properties": {"admin_count": 3}
    },
    {
      "id": "computer:dc01",
      "name": "DC01.CORP.LOCAL",
      "type": "computer",
      "properties": {"is_dc": true}
    }
  ],
  "relations": [
    {"source": "group:helpdesk", "relation": "MemberOf", "target": "group:tier2"},
    {"source": "group:tier2", "relation": "MemberOf", "target": "group:domain-admins"}
  ]
}
```

Top level fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `format` | string, optional | `"bloodhound-lite"`. Without it, a dump with `objects` is read as native. |
| `version` | number, optional | Reserved. Currently ignored. |
| `domain` | string, optional | Domain name, printed by `load`. |
| `objects` | list, required | The directory objects. |
| `relations` | list, optional | Edges between objects. Edges can also sit inside an object (`relations`). |

Object fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string, required | Unique. It is what `--from`, `--to` and relation endpoints use. |
| `name` | string | Display name. Defaults to the part after the colon of the id. |
| `type` | string, required | `user`, `group`, `computer`, `gpo`, `ou` or `domain`. |
| `properties` | object | Free form. Keys are case-insensitive. |
| `relations` | list | Edges that start at this object: `{"relation": ..., "target": ...}`. |

Relation fields: `source`, `relation`, `target`. Every endpoint must be an
object id in the same file. A relation with an unknown name, or one that points
to an object that is not in the dump, is an invalid graph (exit 2). This is on
purpose: a typo would otherwise silently remove an edge.

Relations and their direction:

| Relation | Direction | Meaning |
| --- | --- | --- |
| `MemberOf` | principal -> group | The principal is a member of the group. |
| `AdminTo` | principal -> computer | The principal has local admin rights there. |
| `CanRDP`, `CanPSRemote`, `ExecuteDCOM` | principal -> computer | Remote access rights. |
| `HasSession` | user -> computer | The user has a session on the computer. |
| `AllowedToDelegate` | principal -> target | Constrained delegation over the target. |
| `GenericAll`, `GenericWrite`, `WriteDACL`, `WriteOwner`, `Owns`, `ForceChangePassword`, `AddMember`, `AddSelf`, `DCSync`, `AllExtendedRights`, `ReadLAPSPassword`, `AddKeyCredentialLink` | principal -> object | ACE rights. |
| `GPLink` | gpo -> object | The GPO is linked to that container. |
| `Contains` | ou -> object | Containment. This edge is not a hop; it feeds OU inheritance. |

Properties the checks read (all optional, keys case-insensitive):

| Property | Type | Used by |
| --- | --- | --- |
| `enabled` | bool, default true | Roasting checks skip disabled accounts. |
| `spn` | list of strings, or a string | `kerberoastable`. |
| `has_spn` | bool | `kerberoastable`, for dumps that only carry the flag. |
| `preauth_required` | bool, default true | `asrep_roastable` when false. |
| `unconstrained_delegation` | bool, default false | `unconstrained_delegation`. |
| `trusted_to_auth_for_delegation` | bool, default false | `protocol_delegation`. |
| `admin_count` | number | Privilege and high value detection. |
| `password_never_expires` | bool | `stale_admin_password`. |
| `is_dc` | bool | Domain controllers are tier-0 and trusted hosts. |
| `trusted` | bool | A host where a privileged session is expected. |
| `high_value` | bool | Forces high value on a plain object. |
| `ou` | string id of an OU | Adds containment, which propagates ACEs on the OU. |
| `dn`, `distinguishedname` | string | Used by the BloodHound reader for containment. |

### BloodHound export

A BloodHound JSON export is accepted as it is: `users`, `groups`, `computers`,
`gpos`, `ous` and `domains`. From each object it reads `ObjectIdentifier`,
`Properties` (`name`, `samaccountname`, `admincount`, `enabled`, `hasspn`,
`serviceprincipalnames`, `dontreqpreauth`, `pwdneverexpires`,
`unconstraineddelegation`, `trustedtoauth`, `allowedtodelegate`,
`distinguishedname`, `isdc`),
plus `Members`, `Sessions`, `Aces` (`PrincipalSID`, `RightName`,
`IsInherited`) and `Links` on GPOs.

Conversion rules:

- `Members` becomes `MemberOf`, `Sessions` becomes `HasSession` from the user
  to the computer, `Aces` become rights from the principal to the object.
- Inherited ACEs are skipped, because the parent object carries them.
- Containment comes from `distinguishedname`. A right on an OU is copied down to
  the objects in that OU.
- BloodHound exports are often partial: an edge that points at an object the
  export does not contain is skipped with a warning on stderr. Unknown right
  names are skipped the same way.

## Limits

- No network and no credentials. The tool reads a file and prints; it does not
  validate the dump against a live directory.
- The dump is the truth. Objects that are missing take their edges with them, so
  a partial dump shows fewer paths. In native dumps a dangling reference is an
  error; in BloodHound dumps it is a warning.
- Not modelled: forest and external trusts, SID history, ADCS and certificate
  templates, shadow credentials, gMSA passwords, LAPS reading,
  the full object lifecycle (`Contains` is only used for OU inheritance), logon
  hours or GPO content. `ReadLAPSPassword` and `AllExtendedRights` are walkable
  hops, not findings.
  The `rbcd` finding reports `AllowedToAct` edges; it does not compute the full
  S4U2Self/S4U2Proxy chain or the service account that performs the delegation.
- Sessions and delegation come from the attributes in the dump. A session that
  ended an hour ago and a delegation right that was never used look the same
  here.
- OU inheritance is one ACE -> children rule. An inherited ACE inside a nested
  OU is copied through the containment chain, but deny ACEs and inheritance
  flags such as "this object only" are not modelled.
- Severity is a fixed rule set, not a risk score. The thresholds are in
  `findings.py`: `LOCAL_ADMIN_THRESHOLD = 3`, and the group lists in `model.py`.
- Paths are shortest paths to the requested targets. Every shortest path is
  printed up to `--limit`; the tool does not rank them and does not merge paths
  that share a prefix. A longer path is never printed when a shorter one exists.
- `--avoid` only changes the path search. Findings still report the avoided
  objects, because the risk they describe does not go away when you hide a node
  from a search.
- `--exclude-relations` also only changes the path search; findings still
  report the excluded relations. Only walkable hop relations can be excluded
  (`HasSession` and `Contains` are never hops), and an unknown or non-hop
  relation is an error (exit 2).
- One thread, no cache. A dump of a few thousand objects is fast; a full
  enterprise dump of a million objects is not what this tool is for.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (load, or a command with no findings and no path). |
| 1 | Findings reported, or at least one attack path found. |
| 2 | Unreadable dump, invalid JSON, empty dump, invalid graph, or bad argument. |

## Publishing a version

1. Update the version in `pyproject.toml`, `src/bloodhound_lite/__init__.py`,
   `README.md` and `CHANGELOG.md`.
2. Commit and push to `main`.
3. Create and push a tag `vX.Y.Z`. The `Release` workflow builds the wheel and
   sdist and attaches them to a GitHub release.

## Development

```console
$ python -m pip install -e ".[dev]"
$ python -m ruff check .
$ python -m ruff format --check .
$ python -m mypy src
$ python -m pytest --cov=bloodhound_lite --cov-report=term-missing --cov-fail-under=85
```

CI runs the same commands on Ubuntu 22.04 and 24.04 with Python 3.10, 3.11 and
3.12. `tests/dumps/` holds the corpus:

| Dump | Purpose |
| --- | --- |
| `nested_groups.json` | Small graph with one clear path from a normal user to Domain Admins. |
| `acl_on_admin_ou.json` | `GenericAll` on the OU that holds the admin groups, plus roasting, delegation, sessions and stale admin cases. |
| `large_enterprise.json` | 230 objects and an 11 hop chain, generated by `scripts/make_large_dump.py`. |
| `bloodhound_mini.json` | BloodHound export with `Aces`, `Members`, `Sessions` and GPO links. |
| `delegation_and_admincount.json` | Protocol transition delegation and an `adminCount` without a privileged group. |
| `clean.json` | No findings and no path: exit 0. |
| `broken_json.json` | Invalid JSON: exit 2. |
| `dangling_group.json`, `dangling_native.json` | A reference to a group that is not in the dump. |
| `cross_domain.json` | An edge that joins two domains: exit 2. |
| `duplicate_ids.json` | Two objects with the same id: exit 2. |
| `invalid_sid.json` | A malformed SID: exit 2. |
| `session_unknown_computer.json` | A session that names a computer the dump does not have: warning, exit 0. |

## License

MIT. See [LICENSE](LICENSE).
