"""`omniosint cases ...` and `omniosint investigate --case`."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.integration.test_cli import cli_env, run_cli
from tests.integration.test_collection_cli import SIMULATED, as_json

pytestmark = pytest.mark.integration


def test_cases_from_the_command_line(tmp_path: Path, clean_database: str) -> None:
    env = cli_env(tmp_path, clean_database, **SIMULATED)
    created = run_cli(
        "cases", "create", "--title", "Command line case", "--tag", "cli",
        "--objective", "Exercise the commands.", "--json", env=env,
    )  # fmt: skip
    assert created.returncode == 0, created.stdout + created.stderr
    case = as_json(created)["investigation"]
    reference = case["case_ref"]  # type: ignore[index]

    listed = as_json(run_cli("cases", "list", "--search", "command line", "--json", env=env))
    assert [item["case_ref"] for item in listed["items"]] == [reference]  # type: ignore[union-attr]

    added = run_cli("cases", "add-indicator", reference, "example.org", env=env)
    assert added.returncode == 0, added.stdout + added.stderr
    again = run_cli("cases", "add-indicator", reference, "example.org", env=env)
    assert again.returncode != 0 and "already an indicator" in again.stderr

    collected = run_cli(
        "investigate", "example.net", "--case", reference, "--run-here", "--json", env=env
    )
    assert collected.returncode == 0, collected.stdout + collected.stderr
    summary = as_json(collected)
    assert summary["request"]["status"] == "completed"  # type: ignore[index]

    shown = as_json(run_cli("cases", "show", reference, "--json", env=env))
    assert shown["investigation"]["status"] == "running"  # type: ignore[index]
    assert shown["counts"]["evidence"] == 3 and shown["counts"]["requests"] == 1  # type: ignore[index]
    assert sorted(row["value"] for row in shown["indicators"]) == ["example.net", "example.org"]  # type: ignore[union-attr]

    assert run_cli("cases", "note", reference, "A note from the shell.", env=env).returncode == 0
    output = tmp_path / "export.json"
    exported = run_cli("cases", "export", reference, "--output", str(output), env=env)
    assert exported.returncode == 0, exported.stdout + exported.stderr
    assert hashlib.sha256(output.read_bytes()).hexdigest() in exported.stdout
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["investigation"]["case_ref"] == reference
    assert [note["body"] for note in document["notes"]] == ["A note from the shell."]

    copy = as_json(run_cli("cases", "duplicate", reference, "--json", env=env))
    compared = as_json(
        run_cli(
            "cases",
            "compare",
            reference,
            copy["investigation"]["case_ref"],
            "--json",
            env=env,  # type: ignore[index]
        )
    )
    assert len(compared["indicators"]["both"]) == 2  # type: ignore[index]

    for command, status in (("archive", "archived"), ("reopen", "running")):
        changed = as_json(run_cli("cases", command, reference, "--json", env=env))
        assert changed["investigation"]["status"] == status  # type: ignore[index]
    actions = [
        item["action"]
        for item in as_json(run_cli("cases", "activity", reference, "--json", env=env))["items"]  # type: ignore[union-attr]
    ]
    assert {"case.created", "case.exported", "case.archived", "case.reopened"} <= set(actions)

    deleted = run_cli("cases", "delete", reference, "--yes", env=env)
    assert deleted.returncode == 0 and "purged after" in deleted.stdout
    assert run_cli("cases", "show", reference, env=env).returncode != 0
    assert run_cli("cases", "restore", reference, env=env).returncode == 0
    assert run_cli("cases", "show", reference, env=env).returncode == 0
