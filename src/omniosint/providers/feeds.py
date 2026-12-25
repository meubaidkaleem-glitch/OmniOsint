"""Public RSS and Atom feeds (Phase 11).

Reads a feed the user names: RSS 2.0, RSS 1.0 (RDF) or Atom (RFC 4287). The
feed is fetched through the guarded HTTP client, so it must be on a public
address, and parsed with ``defusedxml``: entity expansion and external
references are refused. Only the feed document is read; the pages its items
link to are never fetched.

Each item keeps its identifier, title, link, publication time and the start
of its summary as plain text. The newest items are kept, in the feed's order.
"""

from __future__ import annotations

import html
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml import ElementTree

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawPage,
    RawResult,
)
from omniosint.providers.common import compact, fetch
from omniosint.providers.errors import ProviderMalformedResponse

NAME = "The feed"
MAX_ITEMS = 50
SUMMARY_CHARS = 300
ACCEPT = (
    "application/rss+xml, application/atom+xml, application/rdf+xml;q=0.9, "
    "application/xml;q=0.8, text/xml;q=0.8"
)
ATOM = "{http://www.w3.org/2005/Atom}"
RSS1 = "{http://purl.org/rss/1.0/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DC = "{http://purl.org/dc/elements/1.1/}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}"
_TAGS = re.compile(r"<[^>]{0,2000}>")
_SPACE = re.compile(r"\s+")

ITEMS = Capability(
    id="feed.items",
    name="Feed items",
    description="The newest items of an RSS or Atom feed: title, link, time and summary.",
    accepts=frozenset({IndicatorType.URL}),
    cache_ttl_seconds=900,
    timeout_seconds=30.0,
    max_pages=1,
    # Most addresses are not feeds: read only when the feed provider is chosen.
    when_named=True,
)


def _text(element: Element | None) -> str | None:
    if element is None:
        return None
    value = "".join(element.itertext()).strip()
    return value or None


def plain(value: str | None, limit: int = SUMMARY_CHARS) -> str | None:
    """Markup removed, entities decoded, spaces collapsed, cut to ``limit``."""
    if not value:
        return None
    text = _SPACE.sub(" ", html.unescape(_TAGS.sub(" ", value))).strip()
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _when(value: str | None) -> str | None:
    if not value:
        return None
    value = value.strip()
    moment: datetime | None = None
    try:
        moment = parsedate_to_datetime(value)  # RFC 822, as RSS 2.0 uses
    except (TypeError, ValueError, IndexError):
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))  # RFC 3339
        except ValueError:
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _atom_link(entry: Element) -> str | None:
    links = entry.findall(f"{ATOM}link")
    for link in links:
        if link.get("rel", "alternate") == "alternate" and link.get("href"):
            return link.get("href")
    return links[0].get("href") if links and links[0].get("href") else None


def _item(**fields: Any) -> dict[str, Any] | None:
    item = compact(fields)
    if not item.get("title") and not item.get("link"):
        return None
    item.setdefault("id", item.get("link") or item.get("title"))
    return item


def parse(content: bytes) -> dict[str, Any]:
    """The feed's title, link, format and items."""
    try:
        root = ElementTree.fromstring(content, forbid_dtd=True)
    except (ElementTree.ParseError, ValueError) as error:  # defusedxml refusals are ValueErrors
        raise ProviderMalformedResponse(f"{NAME} is not well-formed XML.") from error
    items: list[dict[str, Any]] = []
    if root.tag == f"{ATOM}feed":
        form = "atom"
        title = plain(_text(root.find(f"{ATOM}title")), 200)
        link = _atom_link(root)
        for entry in root.findall(f"{ATOM}entry"):
            item = _item(
                id=_text(entry.find(f"{ATOM}id")),
                title=plain(_text(entry.find(f"{ATOM}title")), 300),
                link=_atom_link(entry),
                published=_when(
                    _text(entry.find(f"{ATOM}published")) or _text(entry.find(f"{ATOM}updated"))
                ),
                summary=plain(
                    _text(entry.find(f"{ATOM}summary")) or _text(entry.find(f"{ATOM}content"))
                ),
            )
            if item:
                items.append(item)
    elif root.tag == "rss":
        form = "rss2"
        channel = root.find("channel")
        if channel is None:
            raise ProviderMalformedResponse(f"{NAME} has no channel.")
        title = plain(_text(channel.find("title")), 200)
        link = _text(channel.find("link"))
        for entry in channel.findall("item"):
            guid = entry.find("guid")
            item = _item(
                id=_text(guid),
                title=plain(_text(entry.find("title")), 300),
                link=_text(entry.find("link")),
                published=_when(_text(entry.find("pubDate")) or _text(entry.find(f"{DC}date"))),
                summary=plain(
                    _text(entry.find("description")) or _text(entry.find(f"{CONTENT}encoded"))
                ),
            )
            if item:
                items.append(item)
    elif root.tag == f"{RDF}RDF":
        form = "rss1"
        channel = root.find(f"{RSS1}channel")
        title = plain(_text(channel.find(f"{RSS1}title")), 200) if channel is not None else None
        link = _text(channel.find(f"{RSS1}link")) if channel is not None else None
        for entry in root.findall(f"{RSS1}item"):
            item = _item(
                id=entry.get(f"{RDF}about"),
                title=plain(_text(entry.find(f"{RSS1}title")), 300),
                link=_text(entry.find(f"{RSS1}link")),
                published=_when(_text(entry.find(f"{DC}date"))),
                summary=plain(_text(entry.find(f"{RSS1}description"))),
            )
            if item:
                items.append(item)
    else:
        raise ProviderMalformedResponse(f"{NAME} is not an RSS or Atom feed.")
    return {
        "format": form,
        "title": title,
        "link": link,
        "item_count": len(items),
        "items": items[:MAX_ITEMS],
    }


class FeedProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="rss",
        name="RSS and Atom feeds",
        category="social_news",
        version="1.0",
        description="Items of a public RSS or Atom feed the user names.",
        capabilities=(ITEMS,),
        rate_limit=RateLimit(requests=1, per_seconds=2.0, burst=2),
        homepage_url="https://www.rfc-editor.org/rfc/rfc4287",
        terms_note=(
            "The feed's server learns that the feed was read. The pages items link to are "
            "not fetched."
        ),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if not indicator.value.lower().startswith(("http://", "https://")):
            return "Feeds are read from http or https addresses."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        page, _response = await fetch(
            context, indicator.value, name=NAME, headers={"Accept": ACCEPT}
        )
        return RawResult(pages=(page,))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page: RawPage = raw.pages[0]
        feed = parse(page.content)
        return [
            Observation(
                kind="feed.items",
                entity_type=EntityType.URL,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        **feed,
                        "note": (
                            "What the feed lists now. Items can be edited or removed by "
                            "the publisher; the linked pages were not read."
                        ),
                    }
                ),
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        return HealthResult(
            status="ok", detail="Nothing to check in advance: each feed is its own server."
        )
