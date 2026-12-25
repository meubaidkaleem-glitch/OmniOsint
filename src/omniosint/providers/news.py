"""News coverage: the GDELT DOC 2.0 API (Phase 9).

``GET https://api.gdeltproject.org/api/v2/doc/doc?query="name"&mode=artlist
&format=json&maxrecords=&sort=datedesc&timespan=`` lists online news articles
whose text contains the phrase (``articles`` with ``url``, ``title``,
``seendate`` as ``YYYYMMDDTHHMMSSZ``, ``domain``, ``language``,
``sourcecountry``). No match answers ``{}``. Errors come back as plain text,
often with status 200 ("The specified phrase is too short."); more than one
request every five seconds answers 429.

The article list's fields come from GDELT's documentation: while this
adapter was written GDELT answered only refusals (429, 503) to this
environment, so it is marked not verified live.

A phrase in an article is a mention, not proof that the article is about the
organisation meant: organisations share names. Only article addresses, titles
and dates are kept; article text is not fetched.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import check_answer, mapping, text_of
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawResult,
    RelatedEntity,
)
from omniosint.providers.common import compact, http_of, page_of
from omniosint.providers.errors import ProviderError, ProviderRejectedInput

GDELT = "GDELT"
GDELT_DOC = "https://api.gdeltproject.org/api/v2/doc/doc"
MAX_ARTICLES = 25
TIMESPAN = "3months"
MENTION_NOTE = (
    "Online news articles whose text contains the name, as indexed by GDELT. A name in an "
    "article is a mention: organisations share names, and the article may be about another."
)

GDELT_MENTIONS = Capability(
    id="gdelt.mentions",
    name="News mentions (GDELT)",
    description=(
        "Recent online news articles that mention an organisation's name: address, title, "
        "outlet, language and when GDELT saw them. Article text is not fetched."
    ),
    accepts=frozenset({IndicatorType.ORGANIZATION, IndicatorType.BUSINESS_NAME}),
    cache_ttl_seconds=12 * 3600,
    timeout_seconds=40.0,
    max_pages=1,
    max_results=MAX_ARTICLES,
)


def _seen(value: Any) -> str | None:
    text = text_of(value, 20)
    if not text:
        return None
    try:
        seen = datetime.strptime(text, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        return seen.isoformat().replace("+00:00", "Z")
    except ValueError:
        return None


def phrase(value: str) -> str:
    """The name as a GDELT phrase query: quotes inside it cannot end the phrase."""
    cleaned = " ".join(value.replace('"', " ").split())
    return f'"{cleaned[:200]}"'


class GdeltProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="gdelt",
        name=GDELT,
        category="social_news",
        version="1.0",
        description="Mentions in online news worldwide, from the GDELT Project's DOC API.",
        capabilities=(GDELT_MENTIONS,),
        rate_limit=RateLimit(requests=1, per_seconds=10.0, burst=1),
        homepage_url="https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/",
        terms_note=(
            "Free and without a key. GDELT allows one request every five seconds; OmniOSINT "
            "waits ten. Only article addresses, titles and dates are kept."
        ),
        source_kind="api",
        verified_live=False,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if len(" ".join(indicator.value.replace('"', " ").split())) < 3:
            return "GDELT needs a name of at least three characters."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        response = await http_of(context).get(
            GDELT_DOC,
            params={
                "query": phrase(indicator.value),
                "mode": "artlist",
                "format": "json",
                "maxrecords": str(MAX_ARTICLES),
                "sort": "datedesc",
                "timespan": TIMESPAN,
            },
        )
        check_answer(response, name=GDELT, authenticated=False)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        try:
            document = json.loads(page.content or b"{}")
        except ValueError:
            # GDELT reports a refused query in plain text, with status 200.
            reason = page.content.decode("utf-8", "replace").strip()[:300] or "no reason given"
            raise ProviderRejectedInput(f"GDELT did not run the query: {reason}") from None
        articles = []
        for item in (
            mapping(entry) for entry in (mapping(document).get("articles") or [])[:MAX_ARTICLES]
        ):
            url = text_of(item.get("url"), 2000)
            if not url or not url.startswith(("https://", "http://")):
                continue
            articles.append(
                compact(
                    {
                        "url": url,
                        "title": text_of(item.get("title"), 500),
                        "outlet": text_of(item.get("domain"), 200),
                        "language": text_of(item.get("language"), 40),
                        "country": text_of(item.get("sourcecountry"), 60),
                        "seen": _seen(item.get("seendate")),
                    }
                )
            )
        return [
            Observation(
                kind="news.mentions",
                entity_type=EntityType.ORGANIZATION,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "source": GDELT,
                        "query": phrase(indicator.value),
                        "period": "last 3 months",
                        "articles": articles,
                        "article_count": len(articles),
                        "no_record": not articles or None,
                        "note": MENTION_NOTE,
                    }
                ),
                related=tuple(
                    RelatedEntity(
                        type=EntityType.URL,
                        value=article["url"],
                        display=article.get("title"),
                        relation="mentioned_in",
                    )
                    for article in articles
                ),
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                GDELT_DOC,
                params={
                    "query": '"open data"',
                    "mode": "artlist",
                    "format": "json",
                    "maxrecords": "1",
                },
            )
            check_answer(response, name=GDELT, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail="GDELT answered.")
