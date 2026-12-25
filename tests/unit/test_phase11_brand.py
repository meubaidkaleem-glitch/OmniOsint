"""Phase 11: lookalike names, feed parsing, alert rules and notifications."""

from __future__ import annotations

import json
import smtplib
from typing import Any

import httpx
import pytest

from omniosint.brand.lookalikes import MAX_LIMIT, TECHNIQUES, candidates
from omniosint.core.config import Settings
from omniosint.database.models import Alert, Watch
from omniosint.history.diff import Change, Comparison, Related, compare
from omniosint.monitoring import severity
from omniosint.monitoring.notify import Notifier, payload
from omniosint.monitoring.scheduler import new_feed_items
from omniosint.net.http import SafeHttpClient
from omniosint.providers.errors import ProviderMalformedResponse
from omniosint.providers.feeds import ITEMS, FeedProvider, parse, plain
from omniosint.providers.lookalikes import LOOKALIKES, LookalikeProvider
from tests.dns_stub import DnsStub
from tests.replay import indicator


# --------------------------------------------------------------------------- lookalikes
def test_lookalikes_are_deterministic_valid_and_cover_every_technique() -> None:
    first, total = candidates("example.com", limit=MAX_LIMIT)
    again, _ = candidates("example.com", limit=MAX_LIMIT)
    assert [item.domain for item in first] == [item.domain for item in again]
    assert "example.com" not in {item.domain for item in first}
    assert len({item.domain for item in first}) == len(first) == total
    assert {item.technique for item in first} == set(TECHNIQUES)
    # A short list still has one of each technique, in a fixed order.
    short, _ = candidates("example.com", limit=len(TECHNIQUES))
    assert [item.technique for item in short] == list(TECHNIQUES)
    by_technique = {item.technique: item for item in first}
    assert by_technique["idn_homograph"].domain.startswith("xn--")
    assert by_technique["idn_homograph"].display != by_technique["idn_homograph"].domain
    for item in first:
        assert all(1 <= len(label) <= 63 for label in item.domain.split("."))
        assert not any(
            label.startswith("-") or label.endswith("-") for label in item.domain.split(".")
        )
    assert {"exmaple.com", "examp1e.com", "example.net", "examples.com"} & {
        item.domain for item in first
    }


def test_lookalikes_use_the_registrable_domain() -> None:
    found, _ = candidates("www.shop.example.co.uk", limit=MAX_LIMIT)
    names = {item.domain for item in found}
    assert "example.com" in names and "exmple.co.uk" in names
    assert not any(name.startswith(("www.", "shop.")) for name in names)
    with pytest.raises(ValueError, match="registrable domain"):
        candidates("localhost")


class _Context:
    def __init__(self, http: SafeHttpClient, capability: Any) -> None:
        self.http = http
        self.capability = capability
        self.options: dict[str, Any] = {}

    def is_cancelled(self) -> bool:
        return False


async def test_the_lookalike_check_reports_only_names_that_exist() -> None:
    stub = DnsStub(
        {
            ("exmaple.com", "NS"): ["ns1.parking.example.net."],
            ("exmaple.com", "A"): ["192.0.2.80"],
            ("example.net", "NS"): ["a.iana-servers.net."],
            ("example.net", "MX"): ["0 ."],
        },
        nxdomain=True,
    )
    provider = LookalikeProvider(doh_url="https://dns.example.net/dns-query", limit=60)
    target = indicator("example.com")
    raw = await provider.collect(target, _Context(SafeHttpClient(transport=stub), LOOKALIKES))
    # Only the names that exist are asked about further.
    assert {name for name, kind in stub.questions if kind != "NS"} == {"exmaple.com", "example.net"}
    [observation] = provider.normalize(target, LOOKALIKES, raw)
    assert observation.kind == "brand.lookalikes" and observation.entity_value == "example.com"
    found = {item["domain"]: item for item in observation.attributes["registered"]}
    assert set(found) == {"exmaple.com", "example.net"}
    assert found["exmaple.com"] == {
        "domain": "exmaple.com",
        "display": "exmaple.com",
        "technique": "transposition",
        "dns": "answered",
        "resolves": True,
        "mail": False,
    }
    assert found["example.net"]["mail"] and not found["example.net"]["resolves"]
    assert observation.attributes["checked"] == 60
    assert "does not say who" in observation.attributes["note"]
    assert {(item.value, item.relation) for item in observation.related} == {
        ("exmaple.com", "lookalike_domain"),
        ("example.net", "lookalike_domain"),
    }
    # Not part of a default plan: it makes many lookups.
    assert LOOKALIKES.when_named


# --------------------------------------------------------------------------- feeds
RSS2 = b"""<?xml version="1.0"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>
<title>Example &amp; Co news</title><link>https://news.example.com/</link>
<item><title>Example launches <b>widget</b></title><link>https://news.example.com/1</link>
<guid>urn:example:1</guid><pubDate>Tue, 22 Dec 2026 10:00:00 +0100</pubDate>
<description>&lt;p&gt;The new   widget&lt;/p&gt; is here.</description></item>
<item><title>Second</title><link>https://news.example.com/2</link><dc:date>2026-12-21T08:00:00Z</dc:date></item>
<item><description>no title or link: dropped</description></item>
</channel></rss>"""
ATOM = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title type="text">Example releases</title>
<link rel="alternate" href="https://example.org/releases"/><link rel="self" href="https://example.org/feed"/>
<entry><id>tag:example.org,2026:1</id><title>v2.0</title>
<link rel="alternate" href="https://example.org/releases/2.0"/>
<updated>2026-12-20T12:00:00+02:00</updated><summary>Big release</summary></entry>
</feed>"""
RSS1 = b"""<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/"
 xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel rdf:about="https://example.net/"><title>RDF site</title><link>https://example.net/</link></channel>
<item rdf:about="https://example.net/a"><title>A</title><link>https://example.net/a</link>
<dc:date>2026-12-01</dc:date></item>
</rdf:RDF>"""


def test_rss_atom_and_rdf_feeds_are_read() -> None:
    rss = parse(RSS2)
    assert (rss["format"], rss["title"], rss["item_count"]) == ("rss2", "Example & Co news", 2)
    first, second = rss["items"]
    assert first == {
        "id": "urn:example:1",
        "title": "Example launches widget",
        "link": "https://news.example.com/1",
        "published": "2026-12-22T09:00:00Z",
        "summary": "The new widget is here.",
    }
    assert second["id"] == "https://news.example.com/2"
    assert second["published"] == "2026-12-21T08:00:00Z"
    atom = parse(ATOM)
    assert atom["format"] == "atom" and atom["link"] == "https://example.org/releases"
    assert atom["items"][0]["link"] == "https://example.org/releases/2.0"
    assert atom["items"][0]["published"] == "2026-12-20T10:00:00Z"
    rdf = parse(RSS1)
    assert rdf["format"] == "rss1" and rdf["items"][0]["id"] == "https://example.net/a"
    assert plain("x" * 400, 10) == "xxxxxxxxx…"


@pytest.mark.parametrize(
    "content",
    [
        b"not xml",
        b"<html><body>a web page</body></html>",
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        b"<rss><channel><title>&e;</title></channel></rss>",
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
        b"<rss><channel><title>&b;</title></channel></rss>",
    ],
)
def test_what_is_not_a_safe_feed_is_refused(content: bytes) -> None:
    with pytest.raises(ProviderMalformedResponse):
        parse(content)


def test_feeds_run_only_when_chosen_and_never_follow_links() -> None:
    assert ITEMS.when_named
    provider = FeedProvider()
    assert provider.not_applicable(indicator("https://example.com/feed.xml"), ITEMS) is None


def test_only_new_feed_items_matching_keywords_raise_alerts() -> None:
    def feed(*items: dict[str, str]) -> dict[str, Any]:
        return {"attributes": {"items": list(items), "item_count": len(items)}}

    old = {"id": "1", "title": "Old news"}
    edited_before = {"id": "2", "title": "Widget recall", "summary": "draft"}
    edited_after = {"id": "2", "title": "Widget recall", "summary": "final"}
    fresh = {"id": "3", "title": "Example Corp breach reported"}
    other = {"id": "4", "title": "Weather"}
    comparison = compare(feed(old, edited_before), feed(old, edited_after, fresh, other))
    assert [change.after["id"] for change in new_feed_items(comparison, []).changes] == ["3", "4"]
    assert [change.after["id"] for change in new_feed_items(comparison, ["BREACH"]).changes] == [
        "3"
    ]
    assert new_feed_items(comparison, ["nothing"]).unchanged


# --------------------------------------------------------------------------- severity
def test_severity_rules_are_fixed_and_explained() -> None:
    added = Comparison(changes=[Change("records[]", "added", after="203.0.113.7")])
    removed = Comparison(changes=[Change("records[]", "removed", before="192.0.2.1")])
    assert severity.assess("dns.ns", added) == severity.Assessment(
        "high", "the domain's name servers changed"
    )
    assert severity.assess("dns.a", added).severity == "medium"
    assert severity.assess("dns.a", removed).severity == "low"
    assert severity.assess("dns.a", removed).reason.endswith("(only removals)")
    assert severity.assess("brand.lookalikes", added).severity == "high"
    assert severity.assess("feed.items", added).severity == "low"
    assert severity.assess("something.else", added).severity == "low"
    assert severity.at_least("high", "medium") and not severity.at_least("low", "medium")
    many = Comparison(
        changes=[
            Change(f"x{index}", "changed", before=index, after=index + 1) for index in range(8)
        ],
        related_added=[Related("ip_address", "203.0.113.7", "resolves_to")],
    )
    lines = severity.describe_changes(many)
    assert lines[0] == "x0: 0 → 1" and lines[-1] == "and 3 more"


# --------------------------------------------------------------------------- notifications
def _alert() -> Alert:
    return Alert(
        id=None,
        investigation_id=None,
        severity="high",
        title="DNS NS records changed for example.com",
        explanation="dns reported a difference: ns1.example.net → ns1.attacker.example.",
        is_simulated=False,
    )


def test_notifications_carry_no_case_data_by_default(settings: Settings) -> None:
    minimal = payload(_alert(), Watch(name="Brand"), settings)
    assert "title" not in minimal and "explanation" not in minimal
    assert "example.com" not in json.dumps(minimal)
    full = payload(
        _alert(),
        Watch(name="Brand"),
        settings.model_copy(
            update={
                "monitoring": settings.monitoring.model_copy(update={"notification_detail": "full"})
            }
        ),
    )
    assert full["title"].endswith("example.com")


async def test_email_goes_through_starttls_and_nothing_is_sent_offline(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[Any] = []

    class FakeSmtp:
        def __init__(self, host: str, port: int, timeout: float) -> None:
            sent.append(("connect", host, port))

        def __enter__(self) -> FakeSmtp:
            return self

        def __exit__(self, *args: object) -> None:
            sent.append(("quit",))

        def ehlo(self) -> None:
            sent.append(("ehlo",))

        def starttls(self, context: Any) -> None:
            sent.append(("starttls",))

        def login(self, user: str, password: str) -> None:
            sent.append(("login", user))

        def send_message(self, message: Any) -> dict[str, Any]:
            sent.append(("message", message["To"], message["Subject"], message.get_content()))
            return {}

    monkeypatch.setattr(smtplib, "SMTP", FakeSmtp)
    email = settings.monitoring.email.model_copy(
        update={
            "smtp_host": "mail.example.net",
            "sender": "omniosint@example.net",
            "recipients": ["soc@example.net"],
        }
    )
    configured = settings.model_copy(
        update={
            "monitoring": settings.monitoring.model_copy(update={"email": email}),
            "collection": settings.collection.model_copy(update={"offline_mode": False}),
        }
    )
    outcome = await Notifier(configured).send_one("email", _alert(), Watch(name="Brand"))
    assert outcome["status"] == "sent", outcome
    kinds = [item[0] for item in sent]
    assert kinds[:4] == ["connect", "ehlo", "starttls", "ehlo"] and "login" not in kinds
    [message] = [item for item in sent if item[0] == "message"]
    assert message[1] == "soc@example.net"
    assert "example.com" not in message[2] + message[3]
    assert "Severity: high" in message[3]

    offline = configured.model_copy(
        update={"collection": configured.collection.model_copy(update={"offline_mode": True})}
    )
    sent.clear()
    skipped = await Notifier(offline).send_one("email", _alert(), Watch(name="Brand"))
    assert skipped["status"] == "skipped" and sent == []


async def test_a_webhook_that_redirects_or_fails_is_reported(settings: Settings) -> None:
    hooked = settings.model_copy(
        update={
            "collection": settings.collection.model_copy(update={"offline_mode": False}),
            "monitoring": settings.monitoring.model_copy(
                update={
                    "webhook": settings.monitoring.webhook.model_copy(
                        update={"url": "https://hooks.example.net/x"}
                    )
                }
            ),
        }
    )

    def answer(status: int, **headers: str) -> httpx.MockTransport:
        return httpx.MockTransport(lambda request: httpx.Response(status, headers=headers))

    failed = await Notifier(hooked, transport=answer(500)).send_one(
        "webhook", _alert(), Watch(name="W")
    )
    assert (failed["status"], failed["detail"]) == ("failed", "The webhook answered HTTP 500.")
    moved = await Notifier(
        hooked, transport=answer(302, location="https://elsewhere.example.net/")
    ).send_one("webhook", _alert(), Watch(name="W"))
    assert moved["status"] == "failed"
