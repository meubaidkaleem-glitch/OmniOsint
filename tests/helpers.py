"""Helpers shared by the test suites."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import socket
import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import URL, make_url, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from omniosint.core.config import Settings, deep_merge, load_settings
from omniosint.core.paths import AppPaths
from omniosint.providers.registry import BUILTIN_ADAPTERS

TEST_DB_ENV = "OMNIOSINT_TEST_DATABASE_URL"
TEST_REDIS_ENV = "OMNIOSINT_TEST_REDIS_URL"

# Low Argon2 cost keeps the suite fast; production defaults are tested separately.
FAST_ARGON2 = {"argon2_time_cost": 1, "argon2_memory_kib": 8192, "argon2_parallelism": 1}

ADMIN_PASSWORD = "correct horse battery staple"
USER_PASSWORD = "another long passphrase"


def run_sync[T](factory: Callable[[], Coroutine[Any, Any, T]]) -> T:
    """Run a coroutine to completion on a separate thread with its own loop.

    Used from synchronous fixtures and tests so that the event loop pytest-asyncio
    manages on the main thread is never disturbed.
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


def make_settings(
    paths: AppPaths, database_url: str | None = None, **sections: dict[str, Any]
) -> Settings:
    """Hermetic settings: no YAML or .env files, fast hashing, quiet logging."""
    overrides: dict[str, Any] = {
        "environment": "test",
        "auth": dict(FAST_ARGON2),
        "logging": {"file_enabled": False, "access_log": False, "level": "WARNING"},
        "server": {"serve_frontend": False},
        # Tests never reach real services; those that test an adapter give it
        # recorded responses.
        "collection": {"offline_mode": True},
    }
    if database_url is not None:
        overrides["database"] = {"url": database_url, "pool_size": 2, "max_overflow": 2}
    overrides = deep_merge(overrides, sections)
    return load_settings(paths, overrides=overrides, use_files=False)


def async_url(database_url: str) -> URL:
    return make_url(database_url).set(drivername="postgresql+asyncpg")


async def execute_sql(database_url: str, *statements: str) -> None:
    engine = create_async_engine(async_url(database_url), poolclass=NullPool)
    try:
        async with engine.begin() as connection:
            for statement in statements:
                await connection.execute(text(statement))
    finally:
        await engine.dispose()


async def fetch_all(database_url: str, statement: str, **params: Any) -> list[Any]:
    engine = create_async_engine(async_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            return list((await connection.execute(text(statement), params)).all())
    finally:
        await engine.dispose()


CLEAN_STATEMENTS = (
    "SET LOCAL omniosint.audit_purge = 'on'",
    "SET LOCAL omniosint.evidence_purge = 'on'",
    "TRUNCATE users, user_roles, user_sessions, audit_events, service_instances, "
    "investigations, investigation_members, investigation_scopes, indicators, "
    "investigation_evidence, findings, finding_evidence, analyst_notes, evidence_reviews, "
    "evidence, collection_results, collection_job_events, collection_jobs, "
    "collection_requests, entities, raw_objects, scope_rules, scopes, search_history, "
    "saved_searches, provider_usage, relationships, relationship_evidence, "
    "relationship_reviews, entity_candidates, confidence_assessments, graph_snapshots, "
    "ai_sessions, agent_runs, ai_messages, ai_tool_calls, ai_case_consents, watches, "
    "watch_runs, alerts CASCADE",
    "ALTER SEQUENCE investigation_case_number RESTART",
    # Provider rows are seeded, not created by tests; only their health is state.
    "UPDATE providers SET last_health = NULL, last_health_at = NULL",
    "UPDATE evidence_sources SET reliability = 'unassessed'",
    "DELETE FROM system_settings WHERE key <> 'instance'",
)


# Catalogue ids of the real (non-simulated) adapters: the providers that may
# be "available".
REAL_ADAPTERS = frozenset(
    adapter.metadata.id for adapter in BUILTIN_ADAPTERS if not adapter.metadata.simulated
)
# The AI engine's model providers are catalogued too (not collection adapters).
MODEL_PROVIDERS = frozenset({"anthropic", "local"})
# Everything the catalogue may call "available".
AVAILABLE_IN_CATALOGUE = REAL_ADAPTERS | MODEL_PROVIDERS


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def unique_name(prefix: str = "user") -> str:
    return f"{prefix}{uuid.uuid4().hex[:8]}"


@dataclass
class ApiUser:
    """A signed-in API caller using a bearer session."""

    username: str
    token: str
    permissions: list[str] = field(default_factory=list)

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


async def complete_setup(
    client: httpx.AsyncClient,
    paths: AppPaths,
    *,
    username: str = "admin",
    password: str = ADMIN_PASSWORD,
) -> dict[str, Any]:
    status = (await client.get("/api/v1/auth/setup-status")).json()
    assert status["setup_required"] is True
    token = Path(status["token_file"]).read_text(encoding="utf-8").strip()
    response = await client.post(
        "/api/v1/auth/setup",
        json={"setup_token": token, "username": username, "password": password},
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


async def login_cookie(
    client: httpx.AsyncClient, username: str = "admin", password: str = ADMIN_PASSWORD
) -> str:
    """Sign in with a browser-style cookie session. Returns the CSRF token."""
    response = await client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200, response.text
    return str(response.json()["csrf_token"])


async def login_bearer(
    client: httpx.AsyncClient, username: str, password: str, *, client_type: str = "api"
) -> ApiUser:
    response = await client.post(
        "/api/v1/auth/login",
        json={
            "username": username,
            "password": password,
            "session_type": "bearer",
            "client": client_type,
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return ApiUser(username=username, token=body["access_token"], permissions=body["permissions"])


async def create_user(
    client: httpx.AsyncClient,
    admin: ApiUser,
    *,
    username: str | None = None,
    roles: list[str] | None = None,
    password: str = USER_PASSWORD,
    must_change_password: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/admin/users",
        headers=admin.headers,
        json={
            "username": username or unique_name(),
            "password": password,
            "roles": roles or ["analyst"],
            "must_change_password": must_change_password,
            **extra,
        },
    )
    assert response.status_code == 201, response.text
    return dict(response.json())


def clean_environment() -> dict[str, str]:
    """A copy of the environment without OmniOSINT settings from the developer's shell."""
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("OMNIOSINT_") or key.startswith("OMNIOSINT_TEST_")
    }


def stand_in_nmap(directory: Path, *, record_to: Path, outputs: dict[str, Path]) -> Path:
    """A stand-in for the Nmap executable that prints a recorded run, so the
    subprocess plumbing is exercised without scanning anything."""
    return stand_in_tool(directory, "nmap", record_to=record_to, outputs=outputs)


def stand_in_tool(directory: Path, name: str, *, record_to: Path, outputs: dict[str, Path]) -> Path:
    """A stand-in for a local tool (Nmap, Tesseract) that prints recorded output.

    Each call appends its arguments to ``record_to``; the output is the file
    of the first key in ``outputs`` that is one of the arguments, else of the
    ``""`` key. A Python script with a shebang on POSIX, behind a ``.cmd``
    wrapper on Windows (which cannot run a shebang script).
    """
    import json
    import stat
    import sys

    choices = json.dumps({key: str(path) for key, path in outputs.items()})
    script = directory / f"{name}_stand_in.py"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"with open({str(record_to)!r}, 'a', encoding='utf-8') as record:\n"
        "    record.write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"choices = json.loads({choices!r})\n"
        "chosen = next((p for k, p in choices.items() if k and k in sys.argv[1:]), choices[''])\n"
        "with open(chosen, 'rb') as recorded:\n"
        "    sys.stdout.buffer.write(recorded.read())\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        wrapper = directory / f"{name}.cmd"
        wrapper.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
        return wrapper
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script
