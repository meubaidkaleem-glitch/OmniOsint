"""Lookalike domains (Phase 11): which names that look like a domain exist.

The candidates come from :mod:`omniosint.brand.lookalikes`. Each is asked
about in DNS through the same resolvers or DNS-over-HTTPS service as the DNS
provider: first its name servers (a name that does not exist answers
NXDOMAIN), then, for the ones that exist, its addresses and mail servers.
Nothing is fetched from the candidate sites themselves.

A name that exists says only that someone registered it: not who, when or
why. Many lookalikes are registered by the brand itself, to keep them from
others.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Self

import dns.rcode

from omniosint.brand.lookalikes import DEFAULT_LIMIT, TECHNIQUES, Candidate, candidates
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.indicators.web import domain_facts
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
from omniosint.providers.dns import (
    Answer,
    DnsTransport,
    DohTransport,
    ResolverTransport,
    page_of,
    parse_pages,
)
from omniosint.providers.errors import ProviderError, ProviderUnavailable

if TYPE_CHECKING:
    from omniosint.core.config import Settings

CONCURRENCY = 8
NOTE = (
    "A lookalike that exists in DNS has been registered by someone: this does not say who, "
    "when or why. Brands often register lookalikes themselves to keep them from others. "
    "Only the generated names were checked; others may exist."
)

LOOKALIKES = Capability(
    id="brand.lookalikes",
    name="Lookalike domains",
    description=(
        "Generates names that look like the domain (typing errors, swapped characters, "
        "lookalike letters, other suffixes) and checks which exist in DNS."
    ),
    accepts=frozenset({IndicatorType.DOMAIN}),
    cache_ttl_seconds=6 * 3600,
    timeout_seconds=180.0,
    max_pages=3 * DEFAULT_LIMIT + 4,
    when_named=True,
)


class LookalikeProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="lookalikes",
        name="Lookalike domains",
        category="dns_domain",
        version="1.0",
        description=(
            "Names that look like a domain, checked in DNS: which exist, and which have "
            "addresses or mail servers."
        ),
        capabilities=(LOOKALIKES,),
        rate_limit=RateLimit(requests=2, per_seconds=60.0, burst=2),
        homepage_url="https://www.rfc-editor.org/rfc/rfc1035",
        terms_note=(
            "Up to three DNS queries per generated name go to the resolver in use; the "
            "resolver, not OmniOSINT, contacts the names' own servers."
        ),
        source_kind="api",
        upstream_sources=("dns",),
        verified_live=True,
    )

    def __init__(
        self,
        resolvers: tuple[str, ...] | list[str] = (),
        *,
        doh_url: str | None = None,
        timeout: float = 5.0,
        transport: DnsTransport | None = None,
        limit: int = DEFAULT_LIMIT,
    ) -> None:
        self._transport: DnsTransport = transport or (
            DohTransport(doh_url) if doh_url else ResolverTransport(resolvers, timeout)
        )
        self._limit = limit

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        dns_settings = settings.dns
        return cls(
            dns_settings.resolvers,
            doh_url=dns_settings.doh_url,
            timeout=dns_settings.timeout_seconds,
        )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        facts = domain_facts(indicator.value)
        if facts is None or not facts.registrable:
            return "Lookalikes are made for a registrable domain such as example.com."
        return None

    def _candidates(self, indicator: Indicator) -> tuple[list[Candidate], int]:
        return candidates(indicator.value, limit=self._limit)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        found, _total = self._candidates(indicator)
        limit = asyncio.Semaphore(CONCURRENCY)

        async def one(name: str, rdtype: str) -> Answer:
            async with limit:
                if context.is_cancelled():
                    raise asyncio.CancelledError
                try:
                    return await self._transport.query(name, rdtype, context)
                except ProviderError as error:
                    # One unanswered name does not spoil the others.
                    return Answer(
                        name, rdtype, self._transport.description, "dns", None, error.message
                    )

        first = await asyncio.gather(*(one(item.domain, "NS") for item in found))
        if all(answer.message is None for answer in first):
            reason = next((answer.error for answer in first if answer.error), None)
            raise ProviderUnavailable(
                f"No resolver answered ({self._transport.description})."
                + (f" {reason}" if reason else "")
            )
        existing = [
            answer.name
            for answer in first
            if answer.message is not None and answer.message.rcode() != dns.rcode.NXDOMAIN
        ]
        second = await asyncio.gather(
            *(one(name, rdtype) for name in existing for rdtype in ("A", "MX"))
        )
        return RawResult(pages=tuple(page_of(answer) for answer in (*first, *second)))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        found, total = self._candidates(indicator)
        by_name = {item.domain: item for item in found}
        answers: dict[tuple[str, str], str] = {}
        failed = 0
        for parsed in parse_pages(raw):
            name = parsed.name.rstrip(".").lower()
            answers[(name, parsed.rdtype)] = parsed.status
            if parsed.rdtype == "NS" and parsed.status == "failed":
                failed += 1
        registered = []
        for item in found:
            status = answers.get((item.domain, "NS"))
            if status in (None, "nxdomain", "failed"):
                continue
            registered.append(
                {
                    "domain": item.domain,
                    "display": item.display,
                    "technique": item.technique,
                    # SERVFAIL and the like: the name is delegated but its servers
                    # did not answer, which also means it was registered.
                    "dns": "answered" if status in ("ok", "no_records") else "delegated_no_answer",
                    "resolves": answers.get((item.domain, "A")) == "ok",
                    "mail": answers.get((item.domain, "MX")) == "ok",
                }
            )
        facts = domain_facts(indicator.value)
        registrable = facts.registrable if facts is not None else None
        return [
            Observation(
                kind="brand.lookalikes",
                entity_type=EntityType.DOMAIN,
                entity_value=str(registrable or indicator.value),
                attributes={
                    "checked": len(found),
                    "generated": total,
                    "unanswered": failed,
                    "registered": registered,
                    "techniques": {
                        name: TECHNIQUES[name]
                        for name in dict.fromkeys(item.technique for item in found)
                    },
                    "note": NOTE,
                },
                related=tuple(
                    RelatedEntity(
                        type=EntityType.DOMAIN,
                        value=item["domain"],
                        display=item["display"] if item["display"] != item["domain"] else None,
                        relation="lookalike_domain",
                    )
                    for item in registered
                    if item["domain"] in by_name
                ),
                raw_pointer="/pages",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            answer = await self._transport.query("example.com", "NS", context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        if answer.message is None:
            return HealthResult(status="failed", detail=answer.error or "No answer.")
        return HealthResult(status="ok", detail=f"{self._transport.description} answered.")
