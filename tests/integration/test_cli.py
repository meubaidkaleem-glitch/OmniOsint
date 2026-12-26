"""The command-line interface, run as a real subprocess."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests.helpers import (
    AVAILABLE_IN_CATALOGUE,
    FAST_ARGON2,
    USER_PASSWORD,
    clean_environment,
)

pytestmark = pytest.mark.integration

PLANNED = "Planned — integration not yet implemented"


def cli_env(home: Path, database_url: str | None = None, **extra: str) -> dict[str, str]:
    environment = clean_environment()
    environment["OMNIOSINT_HOME"] = str(home)
    environment["OMNIOSINT_ENVIRONMENT"] = "test"
    environment["PYTHONIOENCODING"] = "utf-8"
    # Commands never reach real services in tests; a test can override this.
    environment["OMNIOSINT_COLLECTION__OFFLINE_MODE"] = "true"
    for key, value in FAST_ARGON2.items():
        environment[f"OMNIOSINT_AUTH__{key.upper()}"] = str(value)
    if database_url:
        environment["OMNIOSINT_DATABASE__URL"] = database_url
    environment.update(extra)
    return environment


def run_cli(
    *arguments: str, env: dict[str, str], stdin: str | None = None, timeout: int = 120
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "omniosint", *arguments],
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        check=False,
    )


def test_version_and_help(tmp_path: Path):
    env = cli_env(tmp_path)
    version = run_cli("--version", env=env)
    assert version.returncode == 0 and version.stdout.startswith("OmniOSINT ")
    help_text = run_cli("--help", env=env)
    for command in ("start", "stop", "status", "doctor", "providers", "backup", "admin"):
        assert command in help_text.stdout


def test_provider_commands_never_pretend(tmp_path: Path):
    env = cli_env(tmp_path)
    listing = run_cli("providers", "list", "--json", env=env)
    assert listing.returncode == 0
    body = json.loads(listing.stdout)
    # "Available" only where an adapter exists; the rest is planned or excluded.
    available = {item["id"] for item in body["providers"] if item["status"] == "available"}
    assert available == AVAILABLE_IN_CATALOGUE
    assert body["counts"]["available"] == len(AVAILABLE_IN_CATALOGUE)
    # A planned provider cannot be tested, and testing nothing is not a success.
    tested = run_cli("providers", "test", "virustotal", "--json", env=env)
    assert tested.returncode == 2
    assert json.loads(tested.stdout)["tested"] == 0


def test_configuration_errors_exit_with_code_3(tmp_path: Path):
    env = cli_env(tmp_path)
    (tmp_path / "config").mkdir(parents=True)
    (tmp_path / "config" / "settings.yaml").write_text("sever: {}\n", encoding="utf-8")
    result = run_cli("config", "validate", env=env)
    assert result.returncode == 3
    assert "sever" in result.stdout
    doctor = run_cli("doctor", "--json", env=env)
    assert doctor.returncode == 1
    checks = {item["name"]: item for item in json.loads(doctor.stdout)["checks"]}
    assert checks["Configuration"]["status"] == "fail"


def test_config_show_masks_secrets(tmp_path: Path):
    env = cli_env(tmp_path, OMNIOSINT_DATABASE__PASSWORD="canary-password-value")
    result = run_cli("config", "show", "--json", env=env)
    assert result.returncode == 0
    assert "canary-password-value" not in result.stdout
    assert json.loads(result.stdout)["database"]["password"] == "**********"


def test_secrets_are_stored_without_echoing_values(tmp_path: Path):
    env = cli_env(tmp_path)
    stored = run_cli("secrets", "set", "database.password", "--stdin", env=env, stdin="s3cr3t-x\n")
    assert stored.returncode == 0 and "s3cr3t-x" not in stored.stdout + stored.stderr
    listing = run_cli("secrets", "list", env=env)
    assert "database.password" in listing.stdout and "s3cr3t-x" not in listing.stdout
    assert "s3cr3t-x" not in (tmp_path / "secrets" / "secrets.json").read_text(encoding="utf-8")
    bad = run_cli("secrets", "set", "Bad Name", "--stdin", env=env, stdin="x\n")
    assert bad.returncode == 2


def test_unreachable_database_exits_with_code_4(tmp_path: Path):
    env = cli_env(
        tmp_path,
        "postgresql://nobody:nothing@127.0.0.1:1/omniosint_test",
        # Windows needs about two seconds to report a refused connection.
        OMNIOSINT_DATABASE__CONNECT_TIMEOUT_SECONDS="5",
    )
    result = run_cli("db", "check", "--json", env=env)
    assert result.returncode == 4
    body = json.loads(result.stdout)
    assert body["ok"] is False and "connection refused" in body["detail"]
    assert "nothing" not in result.stdout


def test_database_and_user_commands(tmp_path: Path, clean_database: str):
    env = cli_env(tmp_path, clean_database)
    check = run_cli("db", "check", "--json", env=env)
    assert check.returncode == 0, check.stdout + check.stderr
    assert json.loads(check.stdout)["schema_revision"] is not None

    token = run_cli("admin", "setup-token", "--json", env=env)
    body = json.loads(token.stdout)
    assert body["setup_required"] is True and "#token=" in body["open_url"]

    created = run_cli(
        "admin", "create-user", "root-admin", "--password-stdin", env=env, stdin=USER_PASSWORD
    )
    assert created.returncode == 0, created.stdout + created.stderr
    weak = run_cli("admin", "create-user", "weakling", "--password-stdin", env=env, stdin="short")
    assert weak.returncode == 1 and "at least 12" in weak.stderr

    users = json.loads(run_cli("admin", "list-users", "--json", env=env).stdout)["users"]
    assert [(user["username"], user["roles"]) for user in users] == [
        ("root-admin", ["administrator"])
    ]
    assert (
        json.loads(run_cli("admin", "setup-token", "--json", env=env).stdout)["setup_required"]
        is False
    )

    reset = run_cli(
        "admin",
        "reset-password",
        "root-admin",
        "--password-stdin",
        env=env,
        stdin="a different passphrase",
    )
    assert reset.returncode == 0
    missing = run_cli(
        "admin", "reset-password", "ghost", "--password-stdin", env=env, stdin=USER_PASSWORD
    )
    assert missing.returncode == 1


def test_doctor_reports_a_healthy_installation(tmp_path: Path, clean_database: str):
    result = run_cli("doctor", "--json", env=cli_env(tmp_path, clean_database))
    body = json.loads(result.stdout)
    checks = {item["name"]: item["status"] for item in body["checks"]}
    assert checks["Database"] == "ok"
    assert checks["Configuration"] == "ok"
    assert checks["Network exposure"] == "ok"
    assert result.returncode == (1 if body["summary"]["fail"] else 0)


def test_workflow_and_analytics_commands(tmp_path: Path, clean_database: str):
    env = cli_env(tmp_path, clean_database)
    assert run_cli("db", "check", env=env).returncode == 0
    created = run_cli(
        "admin", "create-user", "wf-admin", "--password-stdin", env=env, stdin=USER_PASSWORD
    )
    assert created.returncode == 0, created.stdout + created.stderr
    case = run_cli(
        "cases", "create", "--title", "Workflow case", "--owner", "wf-admin", "--json", env=env
    )
    assert case.returncode == 0, case.stdout + case.stderr
    case_id = json.loads(case.stdout)["investigation"]["id"]

    path = tmp_path / "lookup.json"
    path.write_text(
        json.dumps(
            {
                "name": "Look up",
                "definition": {
                    "stages": [
                        {"key": "lookup", "type": "collect"},
                        {"key": "summary", "type": "note", "source": "lookup"},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    saved = run_cli("workflow", "save", str(path), "--as", "wf-admin", "--json", env=env)
    assert saved.returncode == 0, saved.stdout + saved.stderr
    workflow = json.loads(saved.stdout)
    assert workflow["version"] == 1

    # An invalid definition is refused with the field that is wrong.
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"name": "Bad", "definition": {"stages": [{"key": "Up", "type": "x"}]}}),
        encoding="utf-8",
    )
    refused = run_cli("workflow", "save", str(bad), "--as", "wf-admin", env=env)
    assert refused.returncode != 0 and "stages.0" in refused.stdout + refused.stderr

    listed = json.loads(run_cli("workflow", "list", "--json", env=env).stdout)
    assert [(row["name"], row["stages"]) for row in listed] == [("Look up", ["lookup", "summary"])]

    run = run_cli(
        "workflow",
        "run",
        workflow["id"],
        "--case",
        case_id,
        "--as",
        "wf-admin",
        "--input",
        "example.com",
        "--json",
        env=env,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    run_id = json.loads(run.stdout)["id"]
    assert run_cli("workflow", "cancel", run_id, env=env).returncode == 0
    passed = json.loads(run_cli("workflow", "run-pending", "--json", env=env).stdout)
    assert passed["cancelled"] == 1
    shown = json.loads(run_cli("workflow", "show", run_id, "--json", env=env).stdout)
    assert shown["status"] == "cancelled"
    runs = json.loads(run_cli("workflow", "runs", "--json", env=env).stdout)
    assert [row["id"] for row in runs] == [run_id]

    overview = run_cli("analytics", "overview", "--days", "7", "--json", env=env)
    assert overview.returncode == 0, overview.stdout + overview.stderr
    body = json.loads(overview.stdout)
    assert body["providers"] == [] and body["workflow_runs"] == 1


def test_report_commands(tmp_path: Path, clean_database: str):
    env = cli_env(tmp_path, clean_database)
    assert run_cli("db", "check", env=env).returncode == 0
    created = run_cli(
        "admin", "create-user", "rep-admin", "--password-stdin", env=env, stdin=USER_PASSWORD
    )
    assert created.returncode == 0, created.stdout + created.stderr
    case = run_cli(
        "cases", "create", "--title", "Report case", "--owner", "rep-admin", "--json", env=env
    )
    assert case.returncode == 0, case.stdout + case.stderr
    case_id = json.loads(case.stdout)["investigation"]["id"]

    types = json.loads(run_cli("report", "types", "--json", env=env).stdout)
    assert {"summary", "collection"} <= {row["key"] for row in types}

    copy = tmp_path / "summary.html"
    generated = run_cli(
        "report",
        "generate",
        "--case",
        case_id,
        "--as",
        "rep-admin",
        "--type",
        "summary",
        "--format",
        "html",
        "--tlp",
        "amber",
        "-o",
        str(copy),
        "--json",
        env=env,
    )
    assert generated.returncode == 0, generated.stdout + generated.stderr
    report = json.loads(generated.stdout)["report"]
    assert report["parameters"]["tlp"] == "amber" and report["parameters"]["redact"] is True
    assert "TLP:AMBER" in copy.read_text(encoding="utf-8")

    # A format the type does not offer is refused with the reason.
    refused = run_cli(
        "report",
        "generate",
        "--case",
        case_id,
        "--as",
        "rep-admin",
        "--type",
        "collection",
        "--format",
        "stix",
        env=env,
    )
    assert refused.returncode != 0

    listed = json.loads(run_cli("report", "list", "--case", case_id, "--json", env=env).stdout)
    assert [row["id"] for row in listed] == [report["id"]]

    target = tmp_path / "again.html"
    downloaded = run_cli(
        "report",
        "download",
        report["id"],
        "--as",
        "rep-admin",
        "-o",
        str(target),
        "--json",
        env=env,
    )
    assert downloaded.returncode == 0, downloaded.stdout + downloaded.stderr
    assert json.loads(downloaded.stdout)["sha256"] == report["sha256"]
    assert target.read_bytes() == copy.read_bytes()

    assert run_cli("report", "delete", report["id"], "--as", "rep-admin", env=env).returncode == 0
    assert json.loads(run_cli("report", "list", "--json", env=env).stdout) == []
