"""Generate tests/dumps/large_enterprise.json.

The dump is written to disk and committed, so the tests do not need this script.
Run it again with:  python scripts/make_large_dump.py
"""

from __future__ import annotations

import json
from pathlib import Path

TARGET = Path(__file__).resolve().parent.parent / "tests" / "dumps" / "large_enterprise.json"

USERS = 60
COMPUTERS = 100
TEAMS = 36
CHAIN = 10
OUS = 12
GPOS = 8


def build() -> dict[str, object]:
    objects: list[dict[str, object]] = []
    relations: list[dict[str, str]] = []

    objects.append({"id": "domain:large", "name": "LARGE.EXAMPLE", "type": "domain"})

    for index in range(OUS):
        objects.append(
            {
                "id": f"ou:dept{index:02d}",
                "name": f"OU=DEPT{index:02d},DC=LARGE,DC=EXAMPLE",
                "type": "ou",
            }
        )

    for index in range(TEAMS):
        objects.append(
            {
                "id": f"group:team{index:02d}",
                "name": f"TEAM{index:02d}",
                "type": "group",
                "properties": {"ou": f"ou:dept{index % OUS:02d}"},
            }
        )

    for index in range(CHAIN):
        objects.append(
            {
                "id": f"group:chain{index:02d}",
                "name": f"CHAIN{index:02d}",
                "type": "group",
            }
        )
        if index + 1 < CHAIN:
            relations.append(
                {
                    "source": f"group:chain{index:02d}",
                    "relation": "MemberOf",
                    "target": f"group:chain{index + 1:02d}",
                }
            )

    objects.append(
        {
            "id": "group:domain-admins",
            "name": "DOMAIN ADMINS",
            "type": "group",
            "properties": {"admin_count": 4},
        }
    )
    relations.append(
        {
            "source": f"group:chain{CHAIN - 1:02d}",
            "relation": "MemberOf",
            "target": "group:domain-admins",
        }
    )

    objects.append(
        {
            "id": "user:deepuser",
            "name": "DEEPUSER",
            "type": "user",
            "properties": {"enabled": True},
        }
    )
    relations.append({"source": "user:deepuser", "relation": "MemberOf", "target": "group:chain00"})

    objects.append(
        {
            "id": "user:admin01",
            "name": "ADMIN01",
            "type": "user",
            "properties": {"admin_count": 1},
        }
    )
    relations.append(
        {"source": "user:admin01", "relation": "MemberOf", "target": "group:domain-admins"}
    )

    for index in range(USERS):
        objects.append(
            {
                "id": f"user:user{index:03d}",
                "name": f"USER{index:03d}",
                "type": "user",
                "properties": {"enabled": True},
            }
        )
        relations.append(
            {
                "source": f"user:user{index:03d}",
                "relation": "MemberOf",
                "target": f"group:team{index % TEAMS:02d}",
            }
        )
        if index % 6 == 0:
            relations.append(
                {
                    "source": f"user:user{index:03d}",
                    "relation": "GenericWrite",
                    "target": f"computer:pc{index % COMPUTERS:03d}",
                }
            )

    for index in range(COMPUTERS):
        objects.append(
            {
                "id": f"computer:pc{index:03d}",
                "name": f"PC{index:03d}.LARGE.EXAMPLE",
                "type": "computer",
                "properties": {"ou": f"ou:dept{index % OUS:02d}", "trusted": index == 0},
            }
        )
        if index % 10 == 0:
            relations.append(
                {
                    "source": "user:admin01",
                    "relation": "AdminTo",
                    "target": f"computer:pc{index:03d}",
                }
            )
        if index % 25 == 0:
            relations.append(
                {
                    "source": f"user:user{index % USERS:03d}",
                    "relation": "CanRDP",
                    "target": f"computer:pc{index:03d}",
                }
            )

    relations.append(
        {"source": "user:admin01", "relation": "HasSession", "target": "computer:pc005"}
    )

    for index in range(GPOS):
        objects.append(
            {
                "id": f"gpo:baseline{index}",
                "name": f"Baseline {index}",
                "type": "gpo",
            }
        )
        relations.append(
            {
                "source": f"gpo:baseline{index}",
                "relation": "GPLink",
                "target": f"ou:dept{index % OUS:02d}",
            }
        )

    return {
        "format": "bloodhound-lite",
        "version": 1,
        "domain": "LARGE.EXAMPLE",
        "objects": objects,
        "relations": relations,
    }


def main() -> None:
    data = build()
    TARGET.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    objects = data["objects"]
    relations = data["relations"]
    assert isinstance(objects, list) and isinstance(relations, list)
    print(f"wrote {TARGET} with {len(objects)} objects and {len(relations)} relations")


if __name__ == "__main__":
    main()
