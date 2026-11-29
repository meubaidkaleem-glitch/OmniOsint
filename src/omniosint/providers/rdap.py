"""RDAP: what registries publish about domains, IP networks and autonomous systems.

The server for each query is found through IANA's RDAP bootstrap registry
(RFC 9224). For domains, when the registry points to the registrar's own RDAP
service (thin registries such as .com do), that answer is fetched as well.

Registration data can name people. Only organisations, countries, dates,
statuses and role addresses (such as an abuse mailbox) are lifted into the
observation; an individual's name, email or telephone number stays in the raw
response and is never copied into attributes or turned into an entity.
"""

from __future__ import annotations

import ipaddress
import time
from typing import Any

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
from omniosint.providers.common import (
    compact,
    fetch,
    http_of,
    json_of,
    public_domain,
    related_host,
)
from omniosint.providers.errors import (
    ProviderError,
    ProviderMalformedResponse,
    ProviderRejectedInput,
)

BOOTSTRAP_URL = "https://data.iana.org/rdap/{kind}.json"
BOOTSTRAP_TTL = 24 * 3600
ACCEPT = {"Accept": "application/rdap+json, application/json;q=0.8"}
NAME = "The RDAP service"

DOMAIN = Capability(
    id="rdap.domain",
    name="Domain registration (RDAP)",
    description=(
        "Registrar, status, registration and expiry dates, nameservers and DNSSEC "
        "delegation of a registered domain, from its registry (and registrar)."
    ),
    accepts=frozenset({IndicatorType.DOMAIN}),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=45.0,
    max_pages=2,
)
NETWORK = Capability(
    id="rdap.ip",
    name="IP network registration (RDAP)",
    description=(
        "The registered network that contains a public IP address: its range, name, "
        "holder organisation, country and abuse contact, from the regional registry."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=45.0,
    max_pages=1,
)
AUTNUM = Capability(
    id="rdap.asn",
    name="Autonomous system registration (RDAP)",
    description="The registered holder, name and country of an autonomous system number.",
    accepts=frozenset({IndicatorType.ASN}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=45.0,
    max_pages=1,
)


# ---------------------------------------------------------------- vCards
def vcard(entity: dict[str, Any]) -> dict[str, Any]:
    """The properties of a jCard (RFC 7095) that are read here."""
    result: dict[str, Any] = {}
    array = entity.get("vcardArray")
    if not isinstance(array, list) or len(array) < 2 or not isinstance(array[1], list):
        return result
    for item in array[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        name, params, _kind, value = item[0], item[1], item[2], item[3]
        if name == "adr":
            country = params.get("cc") if isinstance(params, dict) else None
            if not country and isinstance(value, list) and value and isinstance(value[-1], str):
                country = value[-1] or None
            if country:
                result["country"] = country
        elif name in ("fn", "org", "kind", "email", "tel", "contact-uri") and value:
            text = value[0] if isinstance(value, list) and value else value
            if isinstance(text, str) and text.strip():
                result.setdefault(name, text.strip())
    return result


def walk(entities: Any) -> list[dict[str, Any]]:
    """Every entity, nested ones included (registrars nest their abuse contact)."""
    found: list[dict[str, Any]] = []
    for entity in entities if isinstance(entities, list) else []:
        if isinstance(entity, dict):
            found.append(entity)
            found.extend(walk(entity.get("entities")))
    return found


def with_role(document: dict[str, Any], role: str) -> list[dict[str, Any]]:
    return [
        entity for entity in walk(document.get("entities")) if role in (entity.get("roles") or [])
    ]


def organisation_of(entity: dict[str, Any]) -> str | None:
    """An organisation's name; never an individual's."""
    card = vcard(entity)
    if card.get("org"):
        return str(card["org"])
    if card.get("kind") == "org" and card.get("fn"):
        return str(card["fn"])
    return None


def registrant_organisation(document: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    """The first registrant that is an organisation, and its entity.

    Registries list maintainer and person objects as registrants too (RIPE does),
    so the first registrant is not necessarily the holder.
    """
    registrants = with_role(document, "registrant")
    for entity in registrants:
        name = organisation_of(entity)
        if name:
            return name, entity
    return None, (registrants[0] if registrants else None)


def abuse_contact(document: dict[str, Any]) -> dict[str, Any]:
    for entity in with_role(document, "abuse"):
        card = vcard(entity)
        contact = compact({"email": card.get("email"), "phone": card.get("tel")})
        if contact:
            return contact
    return {}


def events_of(document: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for event in document.get("events") or []:
        if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate"):
            key = str(event["eventAction"]).replace(" ", "_")
            result.setdefault(key, str(event["eventDate"]))
    return result


def redactions(document: dict[str, Any]) -> list[str]:
    """Names of the fields the server says it redacted (RFC 9537)."""
    names = []
    for item in document.get("redacted") or []:
        if isinstance(item, dict):
            name = item.get("name") or {}
            text = name.get("type") or name.get("description")
            if text:
                names.append(str(text))
    return names


# ---------------------------------------------------------------- bootstrap
class Bootstrap:
    """IANA's RDAP bootstrap files, kept for a day."""

    def __init__(self) -> None:
        self._files: dict[str, tuple[float, dict[str, Any]]] = {}

    async def file(self, kind: str, context: CollectionContext) -> dict[str, Any]:
        cached = self._files.get(kind)
        if cached is not None and time.monotonic() - cached[0] < BOOTSTRAP_TTL:
            return cached[1]
        page, _response = await fetch(
            context, BOOTSTRAP_URL.format(kind=kind), name="IANA's RDAP bootstrap registry"
        )
        document = json_of(page, name="IANA's RDAP bootstrap registry")
        if not isinstance(document, dict) or not isinstance(document.get("services"), list):
            raise ProviderMalformedResponse("IANA's RDAP bootstrap file has no services.")
        self._files[kind] = (time.monotonic(), document)
        return document

    async def for_domain(self, domain: str, context: CollectionContext) -> tuple[str, str]:
        document = await self.file("dns", context)
        labels = domain.split(".")
        best: tuple[int, str] | None = None
        for entries, urls in self._services(document):
            for entry in entries:
                suffix = entry.lower().split(".")
                if labels[-len(suffix) :] == suffix and (best is None or len(suffix) > best[0]):
                    best = (len(suffix), urls[0])
        if best is None:
            raise ProviderRejectedInput(
                f"The .{labels[-1]} registry publishes no RDAP service (IANA bootstrap)."
            )
        return best[1], str(document.get("publication", ""))

    async def for_address(self, address: str, context: CollectionContext) -> tuple[str, str]:
        ip = ipaddress.ip_address(address)
        document = await self.file("ipv4" if ip.version == 4 else "ipv6", context)
        best: tuple[int, str] | None = None
        for entries, urls in self._services(document):
            for entry in entries:
                try:
                    network = ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    continue
                if ip in network and (best is None or network.prefixlen > best[0]):
                    best = (network.prefixlen, urls[0])
        if best is None:
            raise ProviderRejectedInput(f"No regional registry serves {address} over RDAP.")
        return best[1], str(document.get("publication", ""))

    async def for_asn(self, number: int, context: CollectionContext) -> tuple[str, str]:
        document = await self.file("asn", context)
        for entries, urls in self._services(document):
            for entry in entries:
                low, _sep, high = str(entry).partition("-")
                try:
                    if int(low) <= number <= int(high or low):
                        return urls[0], str(document.get("publication", ""))
                except ValueError:
                    continue
        raise ProviderRejectedInput(f"No registry serves AS{number} over RDAP.")

    @staticmethod
    def _services(document: dict[str, Any]) -> list[tuple[list[str], list[str]]]:
        services = []
        for service in document.get("services") or []:
            if (
                isinstance(service, list)
                and len(service) == 2
                and isinstance(service[0], list)
                and isinstance(service[1], list)
            ):
                urls = [url for url in service[1] if isinstance(url, str)]
                # Prefer https; the bootstrap lists both for some registries.
                urls.sort(key=lambda url: not url.startswith("https://"))
                if urls:
                    services.append(([str(entry) for entry in service[0]], urls))
        return services


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path


# ---------------------------------------------------------------- the provider
class RdapProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="rdap",
        name="RDAP and WHOIS",
        category="dns_domain",
        version="1.0",
        description=(
            "Registration data from domain registries and registrars, and from the "
            "regional internet registries for IP networks and autonomous systems, "
            "through the Registration Data Access Protocol."
        ),
        capabilities=(DOMAIN, NETWORK, AUTNUM),
        rate_limit=RateLimit(requests=4, per_seconds=1.0, burst=8),
        homepage_url="https://about.rdap.org/",
        terms_note=(
            "Registries rate-limit and many redact registrant data. Results are what "
            "the registry publishes."
        ),
        source_kind="api",
        verified_live=True,
    )

    def __init__(self) -> None:
        self._bootstrap = Bootstrap()

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if capability.id == DOMAIN.id:
            return public_domain(indicator.value)
        if capability.id == NETWORK.id and not indicator.details.get("public", True):
            return "Not a public address; no registry holds it."
        return None

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        capability = context.capability
        if capability.id == DOMAIN.id:
            facts = domain_facts(indicator.value)
            domain = facts.registrable if facts and facts.registrable else indicator.value
            base, _publication = await self._bootstrap.for_domain(domain, context)
            first = await self._get(_join(base, f"domain/{domain}"), context)
            pages = [first]
            truncated, reason = False, None
            related = self._registrar_link(first)
            if related is not None:
                try:
                    pages.append(await self._get(related, context))
                except ProviderError as error:
                    truncated = True
                    reason = f"The registrar's RDAP service did not answer: {error.message}"
            return RawResult(pages=tuple(pages), truncated=truncated, truncation_reason=reason)
        if capability.id == NETWORK.id:
            base, _publication = await self._bootstrap.for_address(indicator.value, context)
            return RawResult(
                pages=(await self._get(_join(base, f"ip/{indicator.value}"), context),)
            )
        if capability.id == AUTNUM.id:
            number = int(indicator.value.upper().removeprefix("AS"))
            base, _publication = await self._bootstrap.for_asn(number, context)
            return RawResult(pages=(await self._get(_join(base, f"autnum/{number}"), context),))
        raise ProviderRejectedInput(f"RDAP has no capability {capability.id}.")

    @staticmethod
    async def _get(url: str, context: CollectionContext) -> RawPage:
        page, _response = await fetch(context, url, name=NAME, headers=ACCEPT, allow=(404,))
        return page

    @staticmethod
    def _registrar_link(page: RawPage) -> str | None:
        if page.status_code != 200:
            return None
        try:
            document = json_of(page, name=NAME)
        except ProviderMalformedResponse:
            return None
        for link in document.get("links") or [] if isinstance(document, dict) else []:
            if (
                isinstance(link, dict)
                and link.get("rel") == "related"
                and "rdap" in str(link.get("type", ""))
                and str(link.get("href", "")).startswith("https://")
                and link.get("href") != (page.source_url or "")
            ):
                return str(link["href"])
        return None

    # ------------------------------------------------------------- normalise
    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        first = raw.pages[0]
        if first.status_code == 404:
            return [self._not_found(indicator, capability, first)]
        document = json_of(first, name=NAME)
        if not isinstance(document, dict):
            raise ProviderMalformedResponse("The RDAP answer is not an object.")
        if capability.id == DOMAIN.id:
            registrar_document = None
            if len(raw.pages) > 1 and raw.pages[1].status_code == 200:
                candidate = json_of(raw.pages[1], name=NAME)
                registrar_document = candidate if isinstance(candidate, dict) else None
            return [self._domain(indicator, document, registrar_document, raw)]
        if capability.id == NETWORK.id:
            return [self._network(indicator, document, first)]
        return [self._autnum(indicator, document, first)]

    @staticmethod
    def _not_found(indicator: Indicator, capability: Capability, page: RawPage) -> Observation:
        if capability.id == DOMAIN.id:
            facts = domain_facts(indicator.value)
            value = facts.registrable if facts and facts.registrable else indicator.value
            entity_type = EntityType.DOMAIN
            meaning = "The registry has no record of this domain: it is probably not registered."
        elif capability.id == NETWORK.id:
            value, entity_type = indicator.value, EntityType.IP_ADDRESS
            meaning = "The registry has no network record for this address."
        else:
            value, entity_type = indicator.value, EntityType.ASN
            meaning = "The registry has no record of this autonomous system."
        return Observation(
            kind="rdap.not_found",
            entity_type=entity_type,
            entity_value=value,
            attributes={"server": page.source_url, "meaning": meaning},
            source_url=page.source_url,
            raw_pointer="/pages/0",
        )

    def _domain(
        self,
        indicator: Indicator,
        registry: dict[str, Any],
        registrar_document: dict[str, Any] | None,
        raw: RawResult,
    ) -> Observation:
        name = str(registry.get("ldhName") or indicator.value).lower().rstrip(".")
        richer = registrar_document or registry
        registrar_entity = next(iter(with_role(registry, "registrar")), None) or next(
            iter(with_role(richer, "registrar")), None
        )
        registrar: dict[str, Any] = {}
        related: list[RelatedEntity] = []
        if registrar_entity is not None:
            card = vcard(registrar_entity)
            iana_id = next(
                (
                    item.get("identifier")
                    for item in registrar_entity.get("publicIds") or []
                    if isinstance(item, dict) and "IANA" in str(item.get("type", ""))
                ),
                None,
            )
            registrar = compact(
                {
                    "name": card.get("fn") or card.get("org"),
                    "iana_id": iana_id or registrar_entity.get("handle"),
                    "url": card.get("contact-uri"),
                    "abuse": abuse_contact(richer) or abuse_contact(registry),
                }
            )
            if registrar.get("name"):
                related.append(
                    RelatedEntity(
                        type=EntityType.ORGANIZATION,
                        value=str(registrar["name"]),
                        relation="registrar",
                    )
                )
        registrant_entity = next(iter(with_role(richer, "registrant")), None)
        registrant: dict[str, Any] = {}
        if registrant_entity is not None:
            organisation = organisation_of(registrant_entity)
            card = vcard(registrant_entity)
            registrant = compact(
                {
                    "organization": organisation,
                    "country": card.get("country"),
                    "published": True,
                    "personal_details": (
                        "not copied" if card.get("fn") and not organisation else None
                    ),
                }
            )
            if organisation:
                related.append(
                    RelatedEntity(
                        type=EntityType.ORGANIZATION, value=organisation, relation="registrant"
                    )
                )
        nameservers = [
            str(item.get("ldhName", "")).lower().rstrip(".")
            for item in registry.get("nameservers") or []
            if isinstance(item, dict) and item.get("ldhName")
        ]
        related += [
            link for host in nameservers if (link := related_host(host, "nameserver")) is not None
        ]
        events = {**events_of(registry)}
        for key, value in events_of(richer).items():
            events.setdefault(key, value)
        secure = registry.get("secureDNS") if isinstance(registry.get("secureDNS"), dict) else {}
        attributes = compact(
            {
                "domain": name,
                "handle": registry.get("handle"),
                "status": registry.get("status"),
                "registered": events.get("registration"),
                "expires": events.get("expiration"),
                "last_changed": events.get("last_changed"),
                "registrar": registrar,
                "registrant": registrant,
                "nameservers": nameservers,
                "dnssec_signed": secure.get("delegationSigned") if secure else None,
                "redacted": redactions(richer),
                "registry_server": raw.pages[0].source_url,
                "registrar_server": raw.pages[1].source_url if len(raw.pages) > 1 else None,
            }
        )
        return Observation(
            kind="rdap.domain",
            entity_type=EntityType.DOMAIN,
            entity_value=name,
            attributes=attributes,
            related=tuple(related),
            source_url=raw.pages[0].source_url,
            provider_object_id=str(registry.get("handle") or "")[:256] or None,
            raw_pointer="/pages/0",
            original={
                key: registry.get(key)
                for key in ("handle", "ldhName", "status", "events", "secureDNS")
                if key in registry
            },
        )

    def _network(
        self, indicator: Indicator, document: dict[str, Any], page: RawPage
    ) -> Observation:
        if document.get("objectClassName") not in (None, "ip network"):
            raise ProviderMalformedResponse("The RDAP answer is not an IP network.")
        cidrs: list[str] = []
        for item in document.get("cidr0_cidrs") or []:
            if isinstance(item, dict):
                prefix = item.get("v4prefix") or item.get("v6prefix")
                if prefix and item.get("length") is not None:
                    cidrs.append(f"{prefix}/{item['length']}")
        if not cidrs and document.get("startAddress") and document.get("endAddress"):
            try:
                start = ipaddress.ip_address(document["startAddress"])
                end = ipaddress.ip_address(document["endAddress"])
                cidrs = [str(net) for net in ipaddress.summarize_address_range(start, end)][:8]
            except (ValueError, TypeError):
                cidrs = []
        holder, holder_entity = registrant_organisation(document)
        origins = [
            int(number)
            for number in document.get("arin_originas0_originautnums") or []
            if isinstance(number, int | str) and str(number).isdigit()
        ]
        related: list[RelatedEntity] = [
            RelatedEntity(type=EntityType.NETWORK_PREFIX, value=cidr, relation="within_network")
            for cidr in cidrs
        ]
        if holder:
            related.append(
                RelatedEntity(type=EntityType.ORGANIZATION, value=holder, relation="network_holder")
            )
        related += [
            RelatedEntity(type=EntityType.ASN, value=f"AS{number}", relation="origin_as")
            for number in origins
        ]
        events = events_of(document)
        return Observation(
            kind="rdap.ip_network",
            entity_type=EntityType.IP_ADDRESS,
            entity_value=indicator.value,
            attributes=compact(
                {
                    "handle": document.get("handle"),
                    "name": document.get("name"),
                    "type": document.get("type"),
                    "range": compact(
                        {"start": document.get("startAddress"), "end": document.get("endAddress")}
                    ),
                    "cidrs": cidrs,
                    "country": document.get("country")
                    or (vcard(holder_entity).get("country") if holder_entity else None),
                    "holder": holder,
                    "parent_handle": document.get("parentHandle"),
                    "status": document.get("status"),
                    "origin_asns": [f"AS{number}" for number in origins],
                    "abuse": abuse_contact(document),
                    "registered": events.get("registration"),
                    "last_changed": events.get("last_changed"),
                    "server": page.source_url,
                }
            ),
            related=tuple(related),
            source_url=page.source_url,
            provider_object_id=str(document.get("handle") or "")[:256] or None,
            raw_pointer="/pages/0",
            original={
                key: document.get(key)
                for key in ("handle", "name", "type", "startAddress", "endAddress", "country")
                if key in document
            },
        )

    def _autnum(self, indicator: Indicator, document: dict[str, Any], page: RawPage) -> Observation:
        holder, holder_entity = registrant_organisation(document)
        events = events_of(document)
        related = (
            (RelatedEntity(type=EntityType.ORGANIZATION, value=holder, relation="as_holder"),)
            if holder
            else ()
        )
        return Observation(
            kind="rdap.autnum",
            entity_type=EntityType.ASN,
            entity_value=indicator.value,
            attributes=compact(
                {
                    "handle": document.get("handle"),
                    "name": document.get("name"),
                    "range": compact(
                        {"start": document.get("startAutnum"), "end": document.get("endAutnum")}
                    ),
                    "country": document.get("country")
                    or (vcard(holder_entity).get("country") if holder_entity else None),
                    "holder": holder,
                    "status": document.get("status"),
                    "abuse": abuse_contact(document),
                    "registered": events.get("registration"),
                    "last_changed": events.get("last_changed"),
                    "server": page.source_url,
                }
            ),
            related=related,
            source_url=page.source_url,
            provider_object_id=str(document.get("handle") or "")[:256] or None,
            raw_pointer="/pages/0",
            original={
                key: document.get(key)
                for key in ("handle", "name", "startAutnum", "endAutnum", "country")
                if key in document
            },
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            await self._bootstrap.file("dns", context)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        http_of(context)
        return HealthResult(status="ok", detail="IANA's RDAP bootstrap registry answered.")
