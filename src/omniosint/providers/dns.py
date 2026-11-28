"""DNS: record lookups, reverse DNS and the records that secure email.

Queries go to the system's resolvers, to resolvers named in the settings, or
to a DNS-over-HTTPS endpoint (RFC 8484). Asking a resolver about a name is a
lookup: the resolver, not OmniOSINT, contacts the name's own servers.

Each query is kept as a raw page: a JSON document in the spirit of RFC 8427
whose ``messageOctetsHEX`` member holds the response message byte for byte, so
the normaliser works from exactly what the resolver answered.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename

from omniosint.core.timeutil import utcnow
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
    RawPage,
    RawResult,
    RelatedEntity,
)
from omniosint.providers.common import compact, http_of, public_domain, related_host
from omniosint.providers.errors import (
    ProviderMalformedResponse,
    ProviderRejectedInput,
    ProviderTimeout,
    ProviderUnavailable,
)

if TYPE_CHECKING:
    from typing import Self

    from omniosint.core.config import Settings

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
# Selectors in wide use. DNS cannot list a domain's DKIM selectors, so only the
# ones asked about can be found; finding none proves nothing.
COMMON_DKIM_SELECTORS = (
    "default",
    "dkim",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "mail",
    "mxvault",
)
MAX_DKIM_SELECTORS = 20
_SELECTOR_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
CONTENT_TYPE = "application/dns-json+rfc8427"

RECORDS = Capability(
    id="dns.records",
    name="DNS records",
    description="A, AAAA, CNAME, MX, NS, TXT, SOA and CAA records of a domain or host name.",
    accepts=frozenset({IndicatorType.DOMAIN}),
    cache_ttl_seconds=3600,
    timeout_seconds=30.0,
    max_pages=len(RECORD_TYPES),
)
REVERSE = Capability(
    id="dns.reverse",
    name="Reverse DNS",
    description="The PTR record of a public IP address: the name its operator gave it.",
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cache_ttl_seconds=3600,
    timeout_seconds=20.0,
    max_pages=1,
)
EMAIL_SECURITY = Capability(
    id="dns.email_security",
    name="Email DNS security",
    description=(
        "MX, SPF, DMARC, DKIM (for known selectors), MTA-STS and TLS reporting records "
        "of an email address's domain, or of a domain."
    ),
    accepts=frozenset({IndicatorType.EMAIL, IndicatorType.DOMAIN}),
    cache_ttl_seconds=3600,
    timeout_seconds=40.0,
    max_pages=8 + MAX_DKIM_SELECTORS,
)


@dataclass(frozen=True, slots=True)
class Answer:
    """One query and what came back."""

    name: str
    rdtype: str
    server: str
    transport: str
    message: dns.message.Message | None  # None: the query itself failed
    error: str | None = None


class DnsTransport(Protocol):
    description: str

    async def query(self, name: str, rdtype: str, context: CollectionContext) -> Answer: ...


class ResolverTransport:
    """Resolvers spoken to directly (UDP, with TCP for long answers)."""

    def __init__(self, resolvers: Sequence[str], timeout: float) -> None:
        self._resolvers = list(resolvers)
        self._timeout = timeout
        self.description = (
            "resolvers " + ", ".join(self._resolvers)
            if self._resolvers
            else "the system's resolvers"
        )

    def _resolver(self) -> dns.asyncresolver.Resolver:
        if self._resolvers:
            resolver = dns.asyncresolver.Resolver(configure=False)
            resolver.nameservers = list(self._resolvers)
        else:
            resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = self._timeout
        resolver.cache = None
        return resolver

    async def query(self, name: str, rdtype: str, context: CollectionContext) -> Answer:
        resolver = self._resolver()
        try:
            answer = await resolver.resolve(name, rdtype, raise_on_no_answer=False, search=False)
        except dns.resolver.NXDOMAIN as error:
            responses = error.responses()  # type: ignore[no-untyped-call]
            message = next(iter(responses.values()), None) if responses else None
            return Answer(name, rdtype, self.description, "dns", message, None)
        except dns.resolver.NoNameservers as error:
            return Answer(name, rdtype, self.description, "dns", None, str(error)[:300])
        except dns.resolver.LifetimeTimeout as error:
            raise ProviderTimeout(f"The resolver did not answer for {name} {rdtype}.") from error
        except dns.exception.DNSException as error:
            raise ProviderUnavailable(f"DNS lookup failed: {type(error).__name__}.") from error
        server = getattr(answer, "nameserver", None) or self.description
        return Answer(name, rdtype, str(server), "dns", answer.response)


class DohTransport:
    """DNS over HTTPS (RFC 8484), through the guarded HTTP client."""

    def __init__(self, url: str) -> None:
        self._url = url
        self.description = url

    async def query(self, name: str, rdtype: str, context: CollectionContext) -> Answer:
        request = dns.message.make_query(name, rdtype)
        request.id = 0  # RFC 8484 section 4.1: makes responses cacheable
        response = await http_of(context).request(
            "POST",
            self._url,
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            },
            content=request.to_wire(),
            max_bytes=65_535,
        )
        if response.status_code != 200:
            raise ProviderUnavailable(
                f"The DNS-over-HTTPS service answered HTTP {response.status_code}."
            )
        try:
            message = dns.message.from_wire(response.content)
        except dns.exception.DNSException as error:
            raise ProviderMalformedResponse(
                "The DNS-over-HTTPS service returned an unreadable message."
            ) from error
        return Answer(name, rdtype, self._url, "doh", message)


# ---------------------------------------------------------------- raw pages
def _record(rrset: Any, rdata: Any) -> dict[str, Any]:
    return {
        "NAME": rrset.name.to_text(),
        "TYPE": dns.rdatatype.to_text(rrset.rdtype),
        "TTL": rrset.ttl,
        "RDATA": rdata.to_text(),
    }


def page_of(answer: Answer) -> RawPage:
    message = answer.message
    document: dict[str, Any] = {
        "format": "RFC 8427 subset",
        "queryName": answer.name,
        "queryType": answer.rdtype,
        "server": answer.server,
        "transport": answer.transport,
    }
    if message is None:
        document["error"] = answer.error
    else:
        document.update(
            {
                "RCODE": dns.rcode.to_text(message.rcode()),
                "AA": bool(message.flags & dns.flags.AA),
                "AD": bool(message.flags & dns.flags.AD),
                "TC": bool(message.flags & dns.flags.TC),
                "answerRRs": [_record(rrset, item) for rrset in message.answer for item in rrset],
                "authorityRRs": [
                    _record(rrset, item) for rrset in message.authority for item in rrset
                ],
                "messageOctetsHEX": message.to_wire().hex().upper(),
            }
        )
    return RawPage(
        content=json.dumps(document, sort_keys=True).encode(),
        content_type=CONTENT_TYPE,
        received_at=utcnow(),
        status_code=None,
        source_url=None,
    )


@dataclass(frozen=True, slots=True)
class Parsed:
    """A raw page read back: the query, the status, and the records it found."""

    name: str
    rdtype: str
    server: str
    status: str  # ok, no_records, nxdomain, servfail, refused, failed, ...
    records: tuple[Any, ...]  # rdata objects of the queried type
    ttl: int | None
    cname_chain: tuple[str, ...]
    authenticated: bool
    pointer: int


def parse_pages(raw: RawResult) -> list[Parsed]:
    result: list[Parsed] = []
    for index, page in enumerate(raw.pages):
        try:
            document = json.loads(page.content)
            name = str(document["queryName"])
            rdtype = str(document["queryType"])
            server = str(document.get("server", ""))
        except (ValueError, KeyError, TypeError) as error:
            raise ProviderMalformedResponse("A DNS raw page could not be read.") from error
        if "messageOctetsHEX" not in document:
            result.append(Parsed(name, rdtype, server, "failed", (), None, (), False, index))
            continue
        try:
            message = dns.message.from_wire(bytes.fromhex(document["messageOctetsHEX"]))
        except (ValueError, dns.exception.DNSException) as error:
            raise ProviderMalformedResponse("A DNS message could not be decoded.") from error
        rcode = message.rcode()
        qname = dns.name.from_text(name)
        wanted = dns.rdatatype.from_text(rdtype)
        chain: list[str] = []
        owner = qname
        if rdtype != "CNAME":
            # Follow the alias chain the resolver returned, in order.
            for _ in range(16):
                alias = _find(message, owner, dns.rdatatype.CNAME)
                if alias is None:
                    break
                owner = alias[0].target
                chain.append(owner.to_text().rstrip("."))
        rrset = _find(message, owner, wanted)
        records: tuple[Any, ...] = tuple(rrset) if rrset is not None else ()
        ttl: int | None = rrset.ttl if rrset is not None else None
        if rcode == dns.rcode.NXDOMAIN:
            status = "nxdomain"
        elif rcode != dns.rcode.NOERROR:
            status = dns.rcode.to_text(rcode).lower()
        else:
            status = "ok" if records else "no_records"
        result.append(
            Parsed(
                name.rstrip("."),
                rdtype,
                server,
                status,
                records,
                ttl,
                tuple(chain),
                bool(message.flags & dns.flags.AD),
                index,
            )
        )
    return result


def _find(message: dns.message.Message, owner: dns.name.Name, rdtype: Any) -> Any:
    return next(
        (
            rrset
            for rrset in message.answer
            if rrset.name == owner and rrset.rdtype == rdtype and rrset.rdclass == dns.rdataclass.IN
        ),
        None,
    )


def _txt(rdata: Any) -> str:
    return b"".join(rdata.strings).decode("utf-8", errors="replace")


# ---------------------------------------------------------------- email records
_SPF_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})


def parse_spf(record: str) -> dict[str, Any]:
    """The parts of an SPF record (RFC 7208) that matter when reading it."""
    terms = record.split()[1:]
    # Modifiers are name=value; mechanisms never contain "=".
    modifiers = dict(term.split("=", 1) for term in terms if "=" in term)
    mechanisms = [term for term in terms if "=" not in term]

    def name(term: str) -> str:
        return term.lstrip("+-~?").split(":", 1)[0].split("/", 1)[0].lower()

    final = next((term for term in reversed(mechanisms) if name(term) == "all"), None)
    lookups = sum(1 for term in mechanisms if name(term) in _SPF_LOOKUP_MECHANISMS)
    return compact(
        {
            "mechanisms": mechanisms,
            "all": None if final is None else (final if final[0] in "+-~?" else "+" + final),
            "includes": [
                t.split(":", 1)[1] for t in mechanisms if name(t) == "include" and ":" in t
            ],
            "redirect": modifiers.get("redirect"),
            # RFC 7208 section 4.6.4: more than 10 is a permanent error.
            "dns_lookups": lookups + (1 if "redirect" in modifiers else 0),
        }
    )


def parse_tags(record: str) -> dict[str, str]:
    """``v=DMARC1; p=reject; ...`` and DKIM key records alike."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = value.strip()
    return tags


def dkim_key_bits(tags: dict[str, str]) -> int | None:
    """Size of an RSA DKIM key, read from its public key; ``None`` otherwise."""
    if tags.get("k", "rsa").lower() != "rsa" or not tags.get("p"):
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        key = load_der_public_key(base64.b64decode("".join(tags["p"].split())))
    except (ValueError, TypeError):
        return None
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else None


def _mail_domain(indicator: Indicator) -> str:
    if indicator.type is IndicatorType.EMAIL:
        return indicator.value.rpartition("@")[2]
    return indicator.value


def _selectors(options: Any) -> list[str]:
    given = options.get("dkim_selectors") if hasattr(options, "get") else None
    chosen: list[str] = []
    if isinstance(given, str):
        given = given.replace(";", ",").split(",")
    for item in list(given or []) + list(COMMON_DKIM_SELECTORS):
        selector = str(item).strip().lower()
        if selector and _SELECTOR_RE.fullmatch(selector) and selector not in chosen:
            chosen.append(selector)
    return chosen[:MAX_DKIM_SELECTORS]


# ---------------------------------------------------------------- the provider
class DnsProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="dns",
        name="DNS",
        category="dns_domain",
        version="1.0",
        description=(
            "Standard DNS lookups through the configured resolvers or a DNS-over-HTTPS "
            "service: records of a name, reverse DNS of an address, and the records "
            "that secure email for a domain."
        ),
        capabilities=(RECORDS, REVERSE, EMAIL_SECURITY),
        rate_limit=RateLimit(requests=20, per_seconds=1.0, burst=40),
        homepage_url="https://www.rfc-editor.org/rfc/rfc1035",
        terms_note=(
            "The names looked up are sent to the resolver in use (the system's, the "
            "configured ones, or the DNS-over-HTTPS service)."
        ),
        source_kind="dns",
        verified_live=True,
    )

    def __init__(
        self,
        resolvers: Sequence[str] = (),
        *,
        doh_url: str | None = None,
        timeout: float = 5.0,
        transport: DnsTransport | None = None,
    ) -> None:
        self._transport: DnsTransport = transport or (
            DohTransport(doh_url) if doh_url else ResolverTransport(resolvers, timeout)
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        dns_settings = settings.dns
        return cls(
            dns_settings.resolvers,
            doh_url=dns_settings.doh_url,
            timeout=dns_settings.timeout_seconds,
        )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id == REVERSE.id:
            if not indicator.details.get("public", True):
                return "Not a public address; public DNS has nothing to say about it."
            return None
        return public_domain(_mail_domain(indicator))

    async def _ask(
        self, queries: Iterable[tuple[str, str]], context: CollectionContext
    ) -> RawResult:
        limit = asyncio.Semaphore(4)

        async def one(name: str, rdtype: str) -> Answer:
            async with limit:
                if context.is_cancelled():
                    raise asyncio.CancelledError
                return await self._transport.query(name, rdtype, context)

        answers = await asyncio.gather(*(one(name, rdtype) for name, rdtype in queries))
        if all(answer.message is None for answer in answers):
            reason = next((answer.error for answer in answers if answer.error), None)
            raise ProviderUnavailable(
                f"No resolver answered ({self._transport.description})."
                + (f" {reason}" if reason else "")
            )
        return RawResult(pages=tuple(page_of(answer) for answer in answers))

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        capability = context.capability
        if capability.id == RECORDS.id:
            return await self._ask(((indicator.value, kind) for kind in RECORD_TYPES), context)
        if capability.id == REVERSE.id:
            name = dns.reversename.from_address(indicator.value).to_text()
            return await self._ask([(name, "PTR")], context)
        if capability.id == EMAIL_SECURITY.id:
            domain = _mail_domain(indicator)
            queries = [
                (domain, "MX"),
                (domain, "TXT"),
                (f"_dmarc.{domain}", "TXT"),
                (f"_mta-sts.{domain}", "TXT"),
                (f"_smtp._tls.{domain}", "TXT"),
            ]
            facts = domain_facts(domain)
            if facts is not None and facts.is_subdomain and facts.registrable:
                # RFC 7489 section 6.6.3: the organisational domain's policy applies.
                queries.append((f"_dmarc.{facts.registrable}", "TXT"))
            queries += [
                (f"{selector}._domainkey.{domain}", "TXT")
                for selector in _selectors(context.options)
            ]
            return await self._ask(queries, context)
        raise ProviderRejectedInput(f"DNS has no capability {capability.id}.")

    # ------------------------------------------------------------- normalise
    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        parsed = parse_pages(raw)
        if capability.id == RECORDS.id:
            return self._records(indicator, parsed)
        if capability.id == REVERSE.id:
            return self._reverse(indicator, parsed)
        return self._email(indicator, parsed)

    @staticmethod
    def _subject(name: str) -> tuple[EntityType, str]:
        facts = domain_facts(name)
        if facts is not None and facts.is_subdomain:
            return EntityType.SUBDOMAIN, facts.ascii
        return EntityType.DOMAIN, name

    def _records(self, indicator: Indicator, parsed: list[Parsed]) -> list[Observation]:
        entity_type, entity_value = self._subject(indicator.value)
        if any(item.status == "nxdomain" for item in parsed):
            first = next(item for item in parsed if item.status == "nxdomain")
            return [
                Observation(
                    kind="dns.nxdomain",
                    entity_type=entity_type,
                    entity_value=entity_value,
                    attributes={"name": first.name, "resolver": first.server},
                    raw_pointer=f"/pages/{first.pointer}",
                )
            ]
        observations = []
        for item in parsed:
            records, related = self._describe(item)
            observations.append(
                Observation(
                    kind=f"dns.{item.rdtype.lower()}",
                    entity_type=entity_type,
                    entity_value=entity_value,
                    attributes=compact(
                        {
                            "name": item.name,
                            "type": item.rdtype,
                            "status": item.status,
                            "records": records,
                            "ttl": item.ttl,
                            "cname_chain": list(item.cname_chain),
                            "dnssec_validated": item.authenticated or None,
                            "resolver": item.server,
                        }
                    ),
                    related=tuple(related),
                    raw_pointer=f"/pages/{item.pointer}",
                    original={"records": [record.to_text() for record in item.records]},
                )
            )
        return observations

    @staticmethod
    def _describe(item: Parsed) -> tuple[list[Any], list[RelatedEntity]]:
        related: list[RelatedEntity] = []
        records: list[Any] = []
        for target in item.cname_chain:
            if (link := related_host(target, "alias_of")) is not None:
                related.append(link)
        for rdata in item.records:
            if item.rdtype in ("A", "AAAA"):
                records.append(rdata.address)
                related.append(
                    RelatedEntity(
                        type=EntityType.IP_ADDRESS, value=rdata.address, relation="resolves_to"
                    )
                )
            elif item.rdtype == "MX":
                exchange = rdata.exchange.to_text().rstrip(".")
                records.append({"preference": rdata.preference, "exchange": exchange or "."})
                if exchange and (link := related_host(exchange, "mail_exchanger")):
                    related.append(link)
            elif item.rdtype == "NS":
                host = rdata.target.to_text().rstrip(".")
                records.append(host)
                if (link := related_host(host, "nameserver")) is not None:
                    related.append(link)
            elif item.rdtype == "CNAME":
                host = rdata.target.to_text().rstrip(".")
                records.append(host)
                if (link := related_host(host, "alias_of")) is not None:
                    related.append(link)
            elif item.rdtype == "TXT":
                records.append(_txt(rdata))
            elif item.rdtype == "SOA":
                records.append(
                    {
                        "primary_nameserver": rdata.mname.to_text().rstrip("."),
                        "responsible_mailbox": rdata.rname.to_text().rstrip("."),
                        "serial": rdata.serial,
                        "refresh": rdata.refresh,
                        "retry": rdata.retry,
                        "expire": rdata.expire,
                        "minimum": rdata.minimum,
                    }
                )
            elif item.rdtype == "CAA":
                records.append(
                    {
                        "flags": rdata.flags,
                        "tag": rdata.tag.decode("ascii", "replace"),
                        "value": rdata.value.decode("utf-8", "replace"),
                    }
                )
            elif item.rdtype == "PTR":
                host = rdata.target.to_text().rstrip(".")
                records.append(host)
                if (link := related_host(host, "reverse_dns")) is not None:
                    related.append(link)
            else:
                records.append(rdata.to_text())
        return records, related

    def _reverse(self, indicator: Indicator, parsed: list[Parsed]) -> list[Observation]:
        item = parsed[0]
        records, related = self._describe(item)
        return [
            Observation(
                kind="dns.ptr",
                entity_type=EntityType.IP_ADDRESS,
                entity_value=indicator.value,
                attributes=compact(
                    {
                        "name": item.name,
                        "status": item.status,
                        "names": records,
                        "ttl": item.ttl,
                        "resolver": item.server,
                    }
                ),
                related=tuple(related),
                raw_pointer=f"/pages/{item.pointer}",
                original={"records": [record.to_text() for record in item.records]},
            )
        ]

    def _email(self, indicator: Indicator, parsed: list[Parsed]) -> list[Observation]:
        domain = _mail_domain(indicator)
        entity_type, entity_value = self._subject(domain)
        by_query = {(item.name, item.rdtype): item for item in parsed}
        observations: list[Observation] = []

        def add(
            kind: str,
            item: Parsed,
            attributes: dict[str, Any],
            related: Sequence[RelatedEntity] = (),
        ) -> None:
            observations.append(
                Observation(
                    kind=kind,
                    entity_type=entity_type,
                    entity_value=entity_value,
                    attributes=compact({**attributes, "resolver": item.server}),
                    related=tuple(related),
                    raw_pointer=f"/pages/{item.pointer}",
                    original={"records": [record.to_text() for record in item.records]},
                )
            )

        mx = by_query.get((domain, "MX"))
        if mx is not None:
            records, related = self._describe(mx)
            null_mx = any(isinstance(r, dict) and r.get("exchange") == "." for r in records)
            add(
                "email.mx",
                mx,
                {"status": mx.status, "records": records, "null_mx": null_mx or None},
                related,
            )
        txt = by_query.get((domain, "TXT"))
        if txt is not None:
            spf = [_txt(r) for r in txt.records if _txt(r).lower().startswith("v=spf1")]
            if txt.status not in ("ok", "no_records"):
                status = txt.status
            elif not spf:
                status = "none"
            elif len(spf) > 1:
                status = "multiple"  # RFC 7208 section 4.5: a permanent error
            else:
                status = "found"
            details = parse_spf(spf[0]) if len(spf) == 1 else {}
            related = [
                link
                for name in details.get("includes", [])
                if (link := related_host(name, "spf_include")) is not None
            ]
            add("email.spf", txt, {"status": status, "records": spf, **details}, related)
        dmarc_items = [
            item for item in parsed if item.rdtype == "TXT" and item.name.startswith("_dmarc.")
        ]
        own = next((item for item in dmarc_items if item.name == f"_dmarc.{domain}"), None)
        organisational = next((item for item in dmarc_items if item is not own), None)
        chosen = own
        inherited = False
        if (
            own is not None
            and organisational is not None
            and not self._dmarc_records(own)
            and self._dmarc_records(organisational)
        ):
            chosen, inherited = organisational, True
        if chosen is not None:
            found = self._dmarc_records(chosen)
            tags = parse_tags(found[0]) if len(found) == 1 else {}
            if chosen.status not in ("ok", "no_records", "nxdomain"):
                status = chosen.status
            elif not found:
                status = "none"
            elif len(found) > 1:
                status = "multiple"
            else:
                status = "found"
            add(
                "email.dmarc",
                chosen,
                {
                    "status": status,
                    "records": found,
                    "policy": tags.get("p"),
                    "subdomain_policy": tags.get("sp"),
                    "percent": tags.get("pct"),
                    "aggregate_reports": [
                        v.strip() for v in tags.get("rua", "").split(",") if v.strip()
                    ],
                    "failure_reports": [
                        v.strip() for v in tags.get("ruf", "").split(",") if v.strip()
                    ],
                    "dkim_alignment": tags.get("adkim"),
                    "spf_alignment": tags.get("aspf"),
                    "record_name": chosen.name,
                    "inherited_from_organisational_domain": inherited or None,
                },
            )
        checked: list[str] = []
        found_selectors: list[str] = []
        revoked_selectors: list[str] = []
        first_dkim: Parsed | None = None
        for item in parsed:
            if "._domainkey." not in item.name:
                continue
            selector = item.name.split("._domainkey.", 1)[0]
            checked.append(selector)
            first_dkim = first_dkim or item
            keys = [_txt(r) for r in item.records if "p=" in _txt(r)]
            if not keys:
                continue
            tags = parse_tags(keys[0])
            # RFC 6376 section 3.6.1: an empty p= means the key has been revoked.
            revoked = not tags.get("p")
            (revoked_selectors if revoked else found_selectors).append(selector)
            add(
                "email.dkim",
                item,
                {
                    "selector": selector,
                    "status": "revoked" if revoked else "found",
                    "key_type": tags.get("k", "rsa"),
                    "key_bits": dkim_key_bits(tags),
                    "record": keys[0],
                },
            )
        if first_dkim is not None:
            add(
                "email.dkim_selectors",
                first_dkim,
                {
                    "checked": checked,
                    "found": found_selectors,
                    "revoked": revoked_selectors,
                    "note": (
                        "DNS cannot list a domain's DKIM selectors; only the selectors "
                        "checked are known. Finding none does not mean DKIM is unused."
                    ),
                },
            )
        for prefix, kind, version in (
            ("_mta-sts.", "email.mta_sts", "v=stsv1"),
            ("_smtp._tls.", "email.tls_rpt", "v=tlsrptv1"),
        ):
            policy = by_query.get((f"{prefix}{domain}", "TXT"))
            if policy is None:
                continue
            found = [
                _txt(r)
                for r in policy.records
                if _txt(r).lower().replace(" ", "").startswith(version)
            ]
            add(kind, policy, {"status": "found" if found else "none", "records": found})
        return observations

    @staticmethod
    def _dmarc_records(item: Parsed) -> list[str]:
        return [
            _txt(r) for r in item.records if _txt(r).replace(" ", "").lower().startswith("v=dmarc1")
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        answer = await self._transport.query("example.com", "A", context)
        if answer.message is None or answer.message.rcode() != dns.rcode.NOERROR:
            return HealthResult(
                status="failed",
                detail=(
                    f"The resolver did not answer a test lookup ({self._transport.description})."
                ),
            )
        return HealthResult(status="ok", detail=f"Resolving through {self._transport.description}.")
