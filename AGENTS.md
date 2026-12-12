# AGENTS.md

Short notes for coding agents that work on bloodhound-lite.

## What it is

A small Python CLI that reads an Active Directory dump (JSON) and reports attack
paths and misconfigurations. Runtime code uses the standard library only.

## Layout

- `src/bloodhound_lite/model.py` - objects, edges, graph and judgement helpers.
- `src/bloodhound_lite/loaders.py` - native dump reader, BloodHound reader, OU inheritance.
- `src/bloodhound_lite/paths.py` - breadth-first path search and hop explanations.
- `src/bloodhound_lite/findings.py` - the checks, their categories and severities.
- `src/bloodhound_lite/render.py` - text and JSON output.
- `src/bloodhound_lite/cli.py` - argument parsing and exit codes.
- `tests/dumps/` - hand written dumps. `large_enterprise.json` comes from
  `scripts/make_large_dump.py`.

## Rules

- Keep the runtime dependency list empty. Development tools are in `[dev]`.
- Every check needs a test that asserts the exact category, severity and objects.
- Path tests assert the exact hops, not just that a path exists.
- Exit codes: 0 clean, 1 findings or paths, 2 unreadable dump or invalid graph.
- Do not add network access. The tool never contacts a domain.

## Commands

```
python -m pip install -e ".[dev]"
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov=bloodhound_lite --cov-fail-under=85
```
