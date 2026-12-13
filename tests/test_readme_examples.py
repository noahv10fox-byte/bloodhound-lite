"""Smoke tests for the commands shown in the README."""

from __future__ import annotations

from pathlib import Path

from bloodhound_lite.cli import main

DUMPS = Path(__file__).resolve().parent / "dumps"
ROOT = Path(__file__).resolve().parent.parent


def test_examples_dir_exists() -> None:
    assert (ROOT / "examples" / "minimal.json").is_file()


def test_readme_load_command(capsys) -> None:
    code = main(["load", str(DUMPS / "nested_groups.json")])
    assert code == 0
    out = capsys.readouterr().out
    assert "Domain: CORP.LOCAL" in out
    assert "Objects: 8" in out


def test_readme_paths_command(capsys) -> None:
    code = main(
        ["paths", str(DUMPS / "nested_groups.json"), "--from", "alice", "--to", "DOMAIN ADMINS"]
    )
    assert code == 1
    out = capsys.readouterr().out
    assert "Path 1 of 1 (length 3)" in out


def test_readme_findings_command(capsys) -> None:
    code = main(["findings", str(DUMPS / "acl_on_admin_ou.json")])
    assert code == 1
    out = capsys.readouterr().out
    assert "dangerous_acl" in out
    assert "8 finding(s)" in out


def test_readme_examples_run(capsys) -> None:
    code = main(["load", str(ROOT / "examples" / "minimal.json")])
    assert code == 0
