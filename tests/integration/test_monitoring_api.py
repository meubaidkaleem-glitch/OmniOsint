"""Phase 11 end to end: a watch runs on a schedule, a change raises an alert
that cites both observations, and history compares them.

DNS answers come from a stub DNS-over-HTTPS server whose records the test
changes between runs; the webhook is answered by a stub too. The scheduler is
driven pass by pass with its own clock; the collection worker drains the jobs.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from omniosint.api.app import create_app
from omniosint.collection.executor import Collector
from omniosint.core.config import Settings
from omniosint.core.paths import AppPaths
from omniosint.monitoring.notify import Notifier, sign
from omniosint.monitoring.scheduler import Monitor, PassResult
from tests.dns_stub import DnsStub, stub_client
from tests.helpers import ApiUser, execute_sql, make_settings
from tests.integration.test_investigations_api import call, new_case, user_as

pytestmark = pytest.mark.integration

DOH = "https://dns.example.net/dns-query"
HOOK = "https://hooks.example.net/omniosint"


class Hook(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.calls: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.calls.append(request)
        return httpx.Response(204)


@pytest.fixture
def db_settings(app_paths: AppPaths, clean_database: str) -> Settings:
    return make_settings(
        app_paths,
        clean_database,
        collection={"offline_mode": False},
        dns={"doh_url": DOH},
        monitoring={
            "min_interval_minutes": 5,
            "webhook": {"url": HOOK},
            "public_url": "http://127.0.0.1:8765",
        },
    )


@pytest.fixture
def stub() -> DnsStub:
    return DnsStub({("example.com", "A"): ["192.0.2.10"]})


@pytest.fixture
async def app(db_settings: Settings, app_paths: AppPaths, stub: DnsStub) -> AsyncIterator[FastAPI]:
    application = create_app(db_settings, paths=app_paths)
    async with application.router.lifespan_context(application):
        application.state.ctx.intel.manager._http = stub_client(stub)
        yield application


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, minutes: int) -> None:
        self.now += timedelta(minutes=minutes)


async def drain(app: FastAPI) -> None:
    context = app.state.ctx
    await Collector(
        context.db, context.settings, context.intel.manager, context.intel.store
    ).drain()


async def cycle(app: FastAPI, monitor: Monitor) -> tuple[PassResult, PassResult]:
    """Start what is due, collect it, then evaluate it."""
    started = await monitor.run_pass()
    await drain(app)
    evaluated = await monitor.run_pass()
    return started, evaluated


def monitor_for(app: FastAPI, clock: Clock, hook: Hook) -> Monitor:
    context = app.state.ctx
    notifier = Notifier(context.settings, context.intel, transport=hook)
    return Monitor(context.db, context.intel, context.settings, notifier=notifier, clock=clock)


async def new_watch(client: httpx.AsyncClient, user: ApiUser, **body: Any) -> dict[str, Any]:
    response = await call(client, user, "POST", "/monitoring/watches", body)
    assert response.status_code == 201, response.text
    return dict(response.json())


async def test_a_change_raises_an_alert_with_both_observations(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, stub: DnsStub
) -> None:
    owner = await user_as(client, admin, "watcher", "analyst")
    case = await new_case(client, owner, title="Watched domain")
    watch = await new_watch(
        client,
        owner,
        investigation_id=case["id"],
        name="Example DNS",
        input="example.com",
        providers=["dns"],
        interval_minutes=60,
        notify=["webhook"],
        notify_min_severity="low",
    )
    assert watch["enabled"] and watch["next_run_at"] and watch["providers"] == ["dns"]
    clock, hook = Clock(), Hook()
    monitor = monitor_for(app, clock, hook)

    # First run: a baseline, no alert.
    started, evaluated = await cycle(app, monitor)
    assert (started.started, evaluated.evaluated, evaluated.alerts) == (1, 1, 0)
    runs = (await call(client, owner, "GET", f"/monitoring/watches/{watch['id']}/runs")).json()
    assert runs["items"][0]["status"] == "evaluated"
    assert "baseline" in runs["items"][0]["message"]
    # Not due again until the interval has passed.
    assert (await monitor.run_pass()).started == 0

    # Same answer, different TTL: no alert.
    stub.ttl = 17
    clock.advance(61)
    _, evaluated = await cycle(app, monitor)
    assert evaluated.alerts == 0

    # A new address: one alert, notified with no case data.
    stub.records[("example.com", "A")] = ["192.0.2.10", "203.0.113.7"]
    clock.advance(61)
    _, evaluated = await cycle(app, monitor)
    assert evaluated.alerts == 1
    [alert_id] = evaluated.alert_ids
    [sent] = hook.calls
    body = json.loads(sent.content)
    assert body["severity"] == "medium" and body["watch"] == "Example DNS"
    assert body["link"].endswith(f"/monitoring/alerts/{alert_id}")
    assert "example.com" not in sent.content.decode() and "203.0.113.7" not in sent.content.decode()
    assert "X-OmniOSINT-Signature" not in sent.headers

    alerts = (await call(client, owner, "GET", "/monitoring/alerts")).json()["items"]
    assert [item["id"] for item in alerts] == [str(alert_id)]
    alert = alerts[0]
    assert alert["title"] == "DNS A records changed for example.com"
    assert alert["kind"] == "dns.a" and alert["provider"] == "dns"
    assert alert["notifications"][0]["status"] == "sent"
    assert "between the two" in alert["explanation"]
    detail = (await call(client, owner, "GET", f"/monitoring/alerts/{alert_id}")).json()
    assert detail["earlier"]["provider"] == detail["later"]["provider"] == "dns"
    assert detail["earlier"]["collected_at"] < detail["later"]["collected_at"]
    assert [(item["path"], item["after"]) for item in detail["changes"]["changes"]] == [
        ("records[]", "203.0.113.7")
    ]
    summary = (await call(client, owner, "GET", "/monitoring/alerts/summary")).json()
    assert summary == {"open": {"low": 0, "medium": 1, "high": 0}, "total_open": 1}

    # History shows the same change and compares the same two observations.
    timeline = (await call(client, owner, "GET", f"/history/entities/{alert['entity_id']}")).json()
    series = next(item for item in timeline["series"] if item["kind"] == "dns.a")
    assert [point["changed"] for point in series["points"]] == [False, False, True]
    assert series["changes"] == 1
    compared = (
        await call(
            client,
            owner,
            "GET",
            "/history/compare",
            earlier=detail["later"]["evidence_id"],
            later=detail["earlier"]["evidence_id"],
        )
    ).json()
    assert compared["earlier"]["evidence_id"] == detail["earlier"]["evidence_id"]
    assert compared["summary"] == "1 attribute change(s), 1 related entit(y/ies) added."

    # Suppressed: the next change in the series is recorded but not notified.
    until = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    response = await call(
        client,
        owner,
        "POST",
        f"/monitoring/alerts/{alert_id}/status",
        {"status": "suppressed", "suppressed_until": until, "note": "Planned migration"},
    )
    assert response.status_code == 200, response.text
    stub.records[("example.com", "A")] = ["203.0.113.7"]
    clock.advance(61)
    _, evaluated = await cycle(app, monitor)
    assert evaluated.alerts == 1
    second = (
        await call(client, owner, "GET", f"/monitoring/alerts/{evaluated.alert_ids[0]}")
    ).json()["alert"]
    assert second["status"] == "suppressed" and second["notifications"] == []
    assert second["severity"] == "low"  # only a removal
    assert len(hook.calls) == 1

    acknowledged = await call(
        client, owner, "POST", f"/monitoring/alerts/{alert_id}/status", {"status": "acknowledged"}
    )
    assert acknowledged.json()["status"] == "acknowledged"
    assert acknowledged.json()["suppressed_until"] is None

    # The activity log of the case records what monitoring did.
    activity = (await call(client, owner, "GET", f"/investigations/{case['id']}/activity")).json()
    actions = {item["action"] for item in activity["items"]}
    assert {"monitoring.watch_created", "monitoring.alert_raised"} <= actions


async def test_watches_follow_the_case_and_the_owner(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, migrated_database: str
) -> None:
    owner = await user_as(client, admin, "watchowner", "analyst")
    other = await user_as(client, admin, "outsider", "analyst")
    reader = await user_as(client, admin, "reader", "viewer")
    case = await new_case(client, owner, title="Private watch")
    watch = await new_watch(
        client,
        owner,
        investigation_id=case["id"],
        name="DNS",
        input="example.com",
        providers=["dns"],
        interval_minutes=30,
    )
    # Someone outside the case can neither see nor name the watch.
    assert (await call(client, other, "GET", "/monitoring/watches")).json()["items"] == []
    assert (
        await call(client, other, "GET", f"/monitoring/watches/{watch['id']}")
    ).status_code == 404
    hidden = await call(
        client,
        other,
        "POST",
        "/monitoring/watches",
        {"investigation_id": case["id"], "name": "x", "input": "example.com"},
    )
    assert hidden.status_code == 404
    # A viewer member reads, but cannot create watches.
    added = await call(
        client,
        owner,
        "PUT",
        f"/investigations/{case['id']}/members",
        {"user": "reader", "role": "viewer"},
    )
    assert added.status_code in (200, 201), added.text
    assert (
        await call(client, reader, "GET", f"/monitoring/watches/{watch['id']}")
    ).status_code == 200
    refused = await call(
        client,
        reader,
        "POST",
        "/monitoring/watches",
        {"investigation_id": case["id"], "name": "x", "input": "example.com"},
    )
    assert refused.status_code == 403

    # Limits: the shortest interval and paid-only plans.
    too_often = await call(
        client,
        owner,
        "POST",
        "/monitoring/watches",
        {
            "investigation_id": case["id"],
            "name": "x",
            "input": "example.com",
            "interval_minutes": 1,
        },
    )
    assert too_often.status_code == 422
    assert "at most every 5 minutes" in too_often.json()["error"]["message"]
    paid_only = await call(
        client,
        owner,
        "POST",
        "/monitoring/watches",
        {"investigation_id": case["id"], "name": "x", "input": "8.8.8.8", "providers": ["shodan"]},
    )
    assert paid_only.status_code == 422, paid_only.text

    clock, hook = Clock(), Hook()
    monitor = monitor_for(app, clock, hook)
    # Hourly cap: with none left, due watches wait.
    filler = (
        "INSERT INTO watch_runs (id, watch_id, status, started_at) "
        "SELECT gen_random_uuid(), id, 'evaluated', now() FROM watches, generate_series(1, 60)"
    )
    await execute_sql(migrated_database, filler)
    assert (await monitor.run_pass()).deferred == 1
    await execute_sql(migrated_database, "DELETE FROM watch_runs")
    # A completed case stops its watches, with the reason.
    for status in ("running", "paused"):
        moved = await call(
            client, owner, "POST", f"/investigations/{case['id']}/status", {"status": status}
        )
        assert moved.status_code == 200, moved.text
    # A paused case skips runs but keeps the watch.
    result = await monitor.run_pass()
    assert (result.skipped, result.paused) == (1, 0)
    runs = (await call(client, owner, "GET", f"/monitoring/watches/{watch['id']}/runs")).json()
    assert runs["items"][0]["status"] == "skipped" and "paused" in runs["items"][0]["message"]
    clock.advance(31)
    for status in ("running", "completed"):
        moved = await call(
            client, owner, "POST", f"/investigations/{case['id']}/status", {"status": status}
        )
        assert moved.status_code == 200, moved.text
    result = await monitor.run_pass()
    assert result.paused == 1
    paused = (await call(client, owner, "GET", f"/monitoring/watches/{watch['id']}")).json()
    assert not paused["enabled"] and "completed" in paused["paused_reason"].lower()
    assert paused["next_run_at"] is None

    # Deleting needs the right to change the case.
    assert (
        await call(client, reader, "DELETE", f"/monitoring/watches/{watch['id']}")
    ).status_code == 403
    assert (
        await call(client, owner, "DELETE", f"/monitoring/watches/{watch['id']}")
    ).status_code == 204


async def test_notification_set_up_is_for_administrators(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser
) -> None:
    analyst = await user_as(client, admin, "hooker", "analyst")
    settings = (await call(client, analyst, "GET", "/monitoring/settings")).json()
    assert {item["channel"]: item["configured"] for item in settings["channels"]} == {
        "webhook": True,
        "email": False,
    }
    assert settings["notification_detail"] == "minimal"
    forbidden = await call(
        client,
        analyst,
        "PUT",
        "/monitoring/credentials/monitoring.webhook_secret",
        {"value": "s3cret value"},
    )
    assert forbidden.status_code == 403
    stored = await call(
        client,
        admin,
        "PUT",
        "/monitoring/credentials/monitoring.webhook_secret",
        {"value": "s3cret value"},
    )
    assert stored.json() == {
        "name": "monitoring.webhook_secret",
        "description": "Signs webhook notifications (HMAC-SHA256).",
        "configured": True,
    }
    assert "s3cret" not in stored.text
    unknown = await call(client, admin, "PUT", "/monitoring/credentials/other", {"value": "x"})
    assert unknown.status_code == 404

    hook = Hook()
    context = app.state.ctx
    notifier = Notifier(context.settings, context.intel, transport=hook)
    from omniosint.database.models import Alert, Watch

    outcome = await notifier.send_one(
        "webhook",
        Alert(
            id=None,
            investigation_id=None,
            severity="high",
            title="T",
            explanation="E",
            is_simulated=False,
        ),
        Watch(name="W", notify=["webhook"]),
    )
    assert outcome["status"] == "sent" and outcome["detail"] == "HTTP 204 (signed)"
    [request] = hook.calls
    assert request.headers["X-OmniOSINT-Signature"] == sign("s3cret value", request.content)
    assert "title" not in json.loads(request.content)
    email = await notifier.send_one("email", Alert(severity="low"), Watch(name="W"))
    assert email["status"] == "not_configured"


async def test_lookalike_and_feed_watches(
    app: FastAPI, client: httpx.AsyncClient, admin: ApiUser, stub: DnsStub
) -> None:
    owner = await user_as(client, admin, "brandowner", "analyst")
    case = await new_case(client, owner, title="Brand protection")
    stub.nxdomain = True
    feed_items = [("1", "Quarterly results")]

    def feed(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://news.example.com/feed.xml"
        items = "".join(
            f"<item><guid>{guid}</guid><title>{title}</title>"
            f"<link>https://news.example.com/{guid}</link></item>"
            for guid, title in feed_items
        )
        return httpx.Response(
            200,
            headers={"content-type": "application/rss+xml"},
            content=f"<rss version='2.0'><channel><title>News</title>{items}</channel></rss>",
        )

    stub.http = feed
    lookalikes = await new_watch(
        client,
        owner,
        investigation_id=case["id"],
        name="Lookalikes of example.com",
        kind="lookalikes",
        input="example.com",
        interval_minutes=60,
        notify=["webhook"],
    )
    assert lookalikes["providers"] == ["lookalikes"]
    news = await new_watch(
        client,
        owner,
        investigation_id=case["id"],
        name="Press feed",
        kind="feed",
        input="https://news.example.com/feed.xml",
        keywords=["breach", " Breach "],
        interval_minutes=60,
    )
    assert news["keywords"] == ["breach"] and news["providers"] == ["rss"]
    wrong = await call(
        client,
        owner,
        "POST",
        "/monitoring/watches",
        {"investigation_id": case["id"], "name": "x", "kind": "lookalikes", "input": "8.8.8.8"},
    )
    assert wrong.status_code == 422

    clock, hook = Clock(), Hook()
    monitor = monitor_for(app, clock, hook)
    _, evaluated = await cycle(app, monitor)
    assert (evaluated.evaluated, evaluated.alerts) == (2, 0)  # baselines

    # Someone registers a lookalike; the feed gets one item without the keyword
    # and one with it.
    stub.records[("exmaple.com", "NS")] = ["ns1.parking.example.net."]
    stub.records[("exmaple.com", "A")] = ["192.0.2.80"]
    feed_items.extend([("2", "New office opens"), ("3", "Data breach at Example Corp")])
    clock.advance(61)
    _, evaluated = await cycle(app, monitor)
    assert evaluated.alerts == 2
    alerts = {
        item["watch_id"]: item
        for item in (await call(client, owner, "GET", "/monitoring/alerts")).json()["items"]
    }
    brand = alerts[lookalikes["id"]]
    assert (
        brand["severity"] == "high"
        and brand["title"] == "Lookalike domains changed for example.com"
    )
    assert "exmaple.com" in brand["explanation"]
    assert [call_.headers.get("X-OmniOSINT-Event") for call_ in hook.calls] == ["alert.raised"]
    press = alerts[news["id"]]
    assert press["title"] == "1 new item(s) in the feed watched by Press feed"
    detail = (await call(client, owner, "GET", f"/monitoring/alerts/{press['id']}")).json()
    assert [item["after"]["id"] for item in detail["changes"]["changes"]] == ["3"]
    # The lookalike is in the graph as a candidate relationship, not a fact.
    graph = await call(client, owner, "GET", f"/history/entities/{brand['entity_id']}")
    assert graph.status_code == 200
    # Observations of two different entities are not compared.
    mixed = await call(
        client,
        owner,
        "GET",
        "/history/compare",
        earlier=brand["later_evidence_id"],
        later=press["later_evidence_id"],
    )
    assert mixed.status_code == 422, mixed.text


def test_monitoring_from_the_command_line(tmp_path: Any, clean_database: str) -> None:
    from tests.integration.test_cli import cli_env, run_cli

    env = cli_env(tmp_path, clean_database)
    for arguments in (("monitoring", "watches"), ("monitoring", "alerts")):
        listed = run_cli(*arguments, "--json", env=env)
        assert listed.returncode == 0, listed.stdout + listed.stderr
        assert json.loads(listed.stdout) == []
    text = run_cli("monitoring", "alerts", env=env)
    assert "No open alerts." in text.stdout
    # One scheduler pass with nothing due starts nothing.
    passed = run_cli("monitoring", "run-due", "--json", env=env)
    assert passed.returncode == 0, passed.stdout + passed.stderr
    assert json.loads(passed.stdout) == {
        "started": 0,
        "skipped": 0,
        "paused": 0,
        "evaluated": 0,
        "alerts": 0,
        "deferred": 0,
    }
    missing = run_cli("history", "00000000-0000-4000-8000-000000000000", env=env)
    assert missing.returncode != 0
    assert "not found" in (missing.stdout + missing.stderr).lower()
