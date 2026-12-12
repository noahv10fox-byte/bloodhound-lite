"""CLI tests: exit codes, output formats and error handling."""

from __future__ import annotations

import json
import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from bloodhound_lite import __version__
from bloodhound_lite.cli import main

DUMPS = Path(__file__).resolve().parent / "dumps"
ROOT = Path(__file__).resolve().parent.parent


def test_load_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["load", str(DUMPS / "nested_groups.json")]) == 0
    out = capsys.readouterr().out
    assert "Objects: 8" in out


def test_load_json_format(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["load", str(DUMPS / "clean.json"), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["objects"] == 3


def test_paths_found_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["paths", str(DUMPS / "nested_groups.json"), "--from", "alice", "--to", "DA.ADMIN"])
    assert code == 0  # DA.ADMIN is a user; the path to the group is what exists
    capsys.readouterr()
    code = main(
        ["paths", str(DUMPS / "nested_groups.json"), "--from", "alice", "--to", "DOMAIN ADMINS"]
    )
    assert code == 1
    assert "Path length: 3" in capsys.readouterr().out


def test_paths_without_route_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["paths", str(DUMPS / "clean.json"), "--from", "ws10", "--to", "carol"])
    assert code == 0
    assert "No path found" in capsys.readouterr().out


def test_paths_json_and_max_depth(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "paths",
            str(DUMPS / "nested_groups.json"),
            "--from",
            "alice",
            "--to",
            "DOMAIN ADMINS",
            "--max-depth",
            "3",
            "--format",
            "json",
        ]
    )
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["paths"][0]["length"] == 3
    assert payload["max_depth"] == 3


def test_paths_rejects_a_bad_max_depth(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "paths",
            str(DUMPS / "nested_groups.json"),
            "--from",
            "alice",
            "--to",
            "DOMAIN ADMINS",
            "--max-depth",
            "0",
        ]
    )
    assert code == 2
    assert "--max-depth must be 1 or more" in capsys.readouterr().err


def test_paths_unknown_source_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["paths", str(DUMPS / "nested_groups.json"), "--from", "ghost", "--to", "DA.ADMIN"])
    assert code == 2
    assert "Object not found" in capsys.readouterr().err


def test_findings_exits_one_with_high_severity(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["findings", str(DUMPS / "acl_on_admin_ou.json")]) == 1
    out = capsys.readouterr().out
    assert "dangerous_acl" in out
    assert "8 finding(s)" in out


def test_findings_exits_zero_without_findings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["findings", str(DUMPS / "clean.json")]) == 0
    assert "No findings." in capsys.readouterr().out


def test_findings_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["findings", str(DUMPS / "clean.json"), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 0


def test_broken_json_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["load", str(DUMPS / "broken_json.json")]) == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_missing_dump_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["findings", str(DUMPS / "nope.json")]) == 2
    assert "Cannot read dump" in capsys.readouterr().err


def test_dangling_group_reference_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["load", str(DUMPS / "dangling_native.json")]) == 2
    error = capsys.readouterr().err
    assert "group:missing-owners" in error
    assert "invalid graph" in error


def test_bloodhound_warnings_go_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["load", str(DUMPS / "bloodhound_mini.json")]) == 0
    captured = capsys.readouterr()
    assert "warning:" in captured.err
    assert "WriteSPN" in captured.err
    assert "Warnings: 1" in captured.out


def test_dangling_group_in_a_bloodhound_dump_is_only_a_warning(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["load", str(DUMPS / "dangling_group.json")]) == 0
    captured = capsys.readouterr()
    assert "S-1-5-21-1-9999" in captured.err
    assert "Objects: 2" in captured.out


def test_module_main_is_callable(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["bloodhound-lite", "load", str(DUMPS / "clean.json")])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("bloodhound_lite", run_name="__main__")
    assert excinfo.value.code == 0
    assert "Objects: 3" in capsys.readouterr().out


def test_module_main_reports_a_dump_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "argv", ["bloodhound-lite", "load", str(DUMPS / "broken_json.json")])
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("bloodhound_lite", run_name="__main__")
    assert excinfo.value.code == 2
    assert "not valid JSON" in capsys.readouterr().err


def test_version() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"


def test_module_entry_point() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "bloodhound_lite", "load", str(DUMPS / "clean.json")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "Objects: 3" in completed.stdout


def test_module_entry_point_propagates_exit_codes() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "bloodhound_lite", "findings", str(DUMPS / "nested_groups.json")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 1
    assert "nested_groups" in completed.stdout
