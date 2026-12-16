"""The internet exposure profile (Phase 5): what asset providers recorded.

For an address: the ports and services each provider saw, compared port by
port, with the network each provider reports, the names and certificates it
links to the address, the vulnerability identifiers it reported, and the
history it keeps. For a domain: the hosts and services providers found under
it, and the subdomains Shodan has seen.

Every statement cites its evidence. Agreement between providers is counted by
independent source: a provider that draws on another one's data (Shodan
InternetDB on Shodan) does not confirm it. Each provider's current view is its
newest collection per capability; older records are history.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.database.models import Entity, Evidence
from omniosint.indicators.types import EntityType
from omniosint.intelligence.profile import (
    Fact,
    Loaded,
    Section,
    Table,
    attrs,
    capability_of,
    ids,
    mentions,
)
from omniosint.providers.assets import EVENT, HOST, SEARCH, SERVICE, SUBDOMAINS
from omniosint.providers.catalog import load_catalogue

MAX_ROWS = 500


# ---------------------------------------------------------------- helpers
def source_group(provider_id: str | None) -> str:
    """The independent source a provider's data comes from (itself, or the
    upstream it derives from, as the catalogue records)."""
    if provider_id is None:
        return "unknown"
    entry = load_catalogue().get(provider_id)
    if entry is not None and entry.upstream:
        return entry.upstream[0]
    return provider_id


def provider_name(item: Evidence) -> str:
    return str(attrs(item).get("provider") or item.provider_id or "unknown")


def current(items: Iterable[Evidence]) -> list[Evidence]:
    """Each provider's present view: the newest collection of every capability,
    without the banners it marks as history."""
    newest: dict[tuple[str | None, str | None], uuid.UUID | None] = {}
    chosen: list[Evidence] = []
    for item in items:  # newest first
        key = (item.provider_id, capability_of(item))
        if key not in newest:
            newest[key] = item.job_id
        if newest[key] == item.job_id and not attrs(item).get("historical"):
            chosen.append(item)
    return chosen


def day(value: Any) -> str | None:
    return str(value)[:10] if value else None


def software(values: dict[str, Any]) -> str | None:
    parts = [values.get("vendor"), values.get("product"), values.get("version")]
    text = " ".join(str(part) for part in parts if part)
    if values.get("vendor") and values.get("product") and values["vendor"] == values["product"]:
        text = " ".join(str(part) for part in parts[1:] if part)
    return text or None


def joined(values: Iterable[Any]) -> str:
    return ", ".join(sorted({str(value) for value in values if value}))


# ---------------------------------------------------------------- an address
async def address_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    hosts_now = current(loaded.kind(HOST))
    services_now = current(loaded.kind(SERVICE))
    recorded = [item for item in hosts_now if not attrs(item).get("no_record")]
    absent = [item for item in hosts_now if attrs(item).get("no_record")]

    # Port -> what each provider says about it.
    by_port: dict[int, list[Evidence]] = defaultdict(list)
    for item in services_now:
        by_port[int(attrs(item)["port"])].append(item)
    listed: dict[int, list[Evidence]] = defaultdict(list)  # ports in host summaries only
    for item in recorded:
        for port in attrs(item).get("ports") or []:
            if not any(service.provider_id == item.provider_id for service in by_port[port]):
                listed[int(port)].append(item)

    summary = Section(
        "summary",
        "At a glance",
        "From the newest record of each provider. Nothing here was sent to the host.",
    )
    ports = sorted(set(by_port) | set(listed))
    every = list(recorded) + list(services_now)
    if ports:
        summary.facts.append(
            Fact(
                "Open ports reported",
                ", ".join(str(port) for port in ports),
                ids(*every),
                derived="The union of the ports in each provider's newest record.",
            )
        )
    if recorded or services_now:
        summary.facts.append(
            Fact(
                "Providers with a record",
                joined(provider_name(item) for item in every),
                ids(*every),
            )
        )
    if absent:
        summary.facts.append(
            Fact(
                "Providers with no record",
                joined(provider_name(item) for item in absent),
                ids(*absent),
            )
        )
    if ports:
        confirmed = [
            port
            for port in ports
            if len({source_group(item.provider_id) for item in by_port[port] + listed[port]}) > 1
        ]
        summary.facts.append(
            Fact(
                "Ports seen by more than one independent source",
                ", ".join(str(port) for port in confirmed) if confirmed else "none",
                ids(*every),
                derived="Providers drawing on another provider's data count as that provider.",
                tone=None if confirmed else "warn",
            )
        )

    comparison = Section(
        "comparison",
        "Ports by provider",
        "Each port, which providers recorded it and when. A port one source reports alone "
        "is less certain; one that only appears in a summary has no service details.",
    )
    rows = []
    for port in ports:
        items = by_port[port] + listed[port]
        values = [attrs(item) for item in by_port[port]]
        groups = {source_group(item.provider_id) for item in items}
        seen = [str(value["seen_at"]) for value in values if value.get("seen_at")]
        products = {text for text in (software(value) for value in values) if text}
        rows.append(
            (
                {
                    "port": port,
                    "transport": joined(value.get("transport") for value in values) or "-",
                    "service": joined(value.get("service") for value in values) or "-",
                    "software": " / ".join(sorted(products)) if products else "-",
                    "providers": ", ".join(
                        sorted(
                            f"{provider_name(item)}"
                            + (
                                f" ({day(attrs(item).get('seen_at'))})"
                                if attrs(item).get("seen_at")
                                else ""
                            )
                            for item in items
                        )
                    ),
                    "independent_sources": len(groups),
                    "last_seen": day(max(seen)) if seen else "-",
                    "agreement": (
                        "providers report different software" if len(products) > 1 else "-"
                    ),
                },
                ids(*items),
            )
        )
    if rows:
        comparison.table = Table(
            [
                ("port", "Port"),
                ("transport", "Transport"),
                ("service", "Service"),
                ("software", "Software"),
                ("providers", "Seen by"),
                ("independent_sources", "Independent sources"),
                ("last_seen", "Last seen"),
                ("agreement", "Disagreement"),
            ],
            rows,
        )

    services = Section(
        "services",
        "Services as each provider saw them",
        "One row per provider record. Software is what the provider identified.",
    )
    service_rows = [
        (
            {
                "provider": provider_name(item),
                "port": attrs(item).get("port"),
                "transport": attrs(item).get("transport") or "-",
                "service": attrs(item).get("service") or "-",
                "software": software(attrs(item)) or "-",
                "title": attrs(item).get("title") or "-",
                "certificate": (attrs(item).get("certificate_sha256") or "")[:16] or "-",
                "seen_at": day(attrs(item).get("seen_at")) or "-",
            },
            ids(item),
        )
        for item in sorted(
            services_now, key=lambda item: (attrs(item).get("port", 0), provider_name(item))
        )[:MAX_ROWS]
    ]
    if service_rows:
        services.table = Table(
            [
                ("port", "Port"),
                ("provider", "Provider"),
                ("transport", "Transport"),
                ("service", "Service"),
                ("software", "Software"),
                ("title", "Title"),
                ("certificate", "Certificate (SHA-256)"),
                ("seen_at", "Seen"),
            ],
            service_rows,
        )

    network = Section(
        "network",
        "Network and location, per provider",
        "As each provider reports it. Location is an estimate of where the address is "
        "used, never where a person or device is.",
    )
    network_rows = [
        (
            {
                "provider": provider_name(item),
                "organization": attrs(item).get("organization") or "-",
                "asn": attrs(item).get("asn") or "-",
                "country": attrs(item).get("country") or "-",
                "city": attrs(item).get("city") or "-",
                "updated": day(attrs(item).get("updated_at")) or day(item.collected_at) or "-",
            },
            ids(item),
        )
        for item in recorded
        if any(attrs(item).get(key) for key in ("organization", "asn", "country", "city"))
    ]
    if network_rows:
        network.table = Table(
            [
                ("provider", "Provider"),
                ("organization", "Organisation"),
                ("asn", "AS"),
                ("country", "Country"),
                ("city", "City"),
                ("updated", "Updated"),
            ],
            network_rows,
        )

    names_section = Section(
        "names",
        "Names linked to the address",
        "Names a provider associates with the address (certificates, DNS, HTTP). Candidate "
        "links: a name here does not show who controls the address.",
    )
    by_name: dict[str, list[Evidence]] = defaultdict(list)
    for item in recorded + services_now:
        named = attrs(item)
        for name in [*(named.get("hostnames") or []), *(named.get("domains") or [])]:
            by_name[str(name)].append(item)
    if by_name:
        names_section.table = Table(
            [("name", "Name"), ("providers", "Named by")],
            [
                (
                    {"name": name, "providers": joined(provider_name(item) for item in items)},
                    ids(*items),
                )
                for name, items in sorted(by_name.items())[:MAX_ROWS]
            ],
        )

    certificates = Section(
        "certificates",
        "Certificates presented",
        "SHA-256 fingerprints of the certificates providers saw on the address's services.",
    )
    by_cert: dict[str, list[Evidence]] = defaultdict(list)
    for item in services_now:
        fingerprint = attrs(item).get("certificate_sha256")
        if fingerprint:
            by_cert[str(fingerprint)].append(item)
    if by_cert:
        certificates.table = Table(
            [("sha256", "SHA-256"), ("ports", "Ports"), ("providers", "Seen by")],
            [
                (
                    {
                        "sha256": fingerprint,
                        "ports": joined(attrs(item).get("port") for item in items),
                        "providers": joined(provider_name(item) for item in items),
                    },
                    ids(*items),
                )
                for fingerprint, items in sorted(by_cert.items())
            ],
        )

    vulnerabilities = Section(
        "reported_vulnerabilities",
        "Vulnerability identifiers reported by providers",
        None,
        note=(
            "Each provider inferred these from the software versions it identified. They are "
            "not verified: a version string does not show that the host is vulnerable."
        ),
    )
    reported: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
    for item in recorded + services_now:
        for identifier in attrs(item).get("reported_vulnerabilities") or []:
            reported[(str(identifier), provider_name(item))].append(item)
    if reported:
        vulnerabilities.table = Table(
            [("identifier", "Identifier"), ("provider", "Reported by"), ("ports", "Ports")],
            [
                (
                    {
                        "identifier": identifier,
                        "provider": provider,
                        "ports": joined(attrs(item).get("port") for item in items) or "-",
                    },
                    ids(*items),
                )
                for (identifier, provider), items in sorted(reported.items())[:MAX_ROWS]
            ],
        )

    history = Section(
        "history",
        "History",
        "Older records providers keep: earlier banners and recorded events.",
    )
    past = [item for item in loaded.kind(SERVICE) if attrs(item).get("historical")]
    closed = sorted({int(attrs(item)["port"]) for item in past} - set(ports))
    if closed:
        history.facts.append(
            Fact(
                "Ports seen before, not in the newest records",
                ", ".join(str(port) for port in closed),
                ids(*[item for item in past if int(attrs(item)["port"]) in closed]),
                derived="Ports in earlier banners that no provider's newest record lists.",
            )
        )
    history_rows = [
        (
            {
                "when": day(attrs(item).get("seen_at")) or "-",
                "provider": provider_name(item),
                "what": f"port {attrs(item).get('port')}"
                + (f": {software(attrs(item))}" if software(attrs(item)) else ""),
            },
            ids(item),
        )
        for item in past
    ] + [
        (
            {
                "when": day(attrs(item).get("event_time")) or "-",
                "provider": provider_name(item),
                "what": ", ".join(
                    str(kind).replace("_", " ") for kind in attrs(item).get("events") or []
                )
                or attrs(item).get("note")
                or "-",
            },
            ids(item),
        )
        for item in loaded.kind(EVENT)
    ]
    if history_rows:
        history.table = Table(
            [("when", "When"), ("provider", "Provider"), ("what", "What")],
            sorted(history_rows, key=lambda row: str(row[0]["when"]), reverse=True)[:MAX_ROWS],
        )
    return [
        summary,
        comparison,
        services,
        network,
        names_section,
        certificates,
        vulnerabilities,
        history,
    ]


# ---------------------------------------------------------------- a domain
async def domain_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    found = [
        item
        for item in await mentions(session, entity.id, visibility, [SERVICE])
        if not attrs(item).get("historical")
    ]
    hosts = Section(
        "hosts",
        "Hosts found under the domain",
        "Addresses providers found when searching the domain, with their ports. Each "
        "provider's search finds what its own scans saw.",
    )
    by_address: dict[str, list[Evidence]] = defaultdict(list)
    for item in found:
        subject = (item.normalized or {}).get("entity") or {}
        by_address[str(subject.get("value") or "")].append(item)
    rows = []
    for address, items in sorted(by_address.items()):
        rows.append(
            (
                {
                    "address": address or "-",
                    "names": joined(
                        name for item in items for name in attrs(item).get("hostnames") or []
                    )
                    or "-",
                    "ports": joined(attrs(item).get("port") for item in items),
                    "providers": joined(provider_name(item) for item in items),
                    "last_seen": day(
                        max((attrs(item).get("seen_at") or "" for item in items), default="")
                    )
                    or "-",
                },
                ids(*items),
            )
        )
    if rows:
        hosts.table = Table(
            [
                ("address", "Address"),
                ("names", "Names"),
                ("ports", "Ports"),
                ("providers", "Found by"),
                ("last_seen", "Last seen"),
            ],
            rows[:MAX_ROWS],
        )
    nothing = [item for item in loaded.kind(SEARCH) if attrs(item).get("no_record")]
    if nothing:
        hosts.facts.append(
            Fact(
                "Providers that found nothing",
                joined(provider_name(item) for item in nothing),
                ids(*nothing),
            )
        )

    subdomains = Section(
        "subdomains",
        "Subdomains and DNS records (Shodan)",
        "DNS data Shodan has seen for the domain, with when each record was last seen.",
    )
    latest = loaded.latest(SUBDOMAINS)
    if latest is not None:
        values = attrs(latest)
        if values.get("no_record"):
            subdomains.note = values.get("note")
        records = values.get("records") or []
        if records:
            subdomains.table = Table(
                [
                    ("name", "Name"),
                    ("type", "Type"),
                    ("value", "Value"),
                    ("last_seen", "Last seen"),
                ],
                [
                    (
                        {
                            "name": f"{record['subdomain']}.{entity.canonical_key}"
                            if record.get("subdomain")
                            else entity.canonical_key,
                            "type": record.get("type") or "-",
                            "value": record.get("value") or "-",
                            "last_seen": day(record.get("last_seen")) or "-",
                        },
                        ids(latest),
                    )
                    for record in records[:MAX_ROWS]
                ],
            )
        if values.get("truncated"):
            subdomains.note = "Shodan has more records than were collected."
    return [hosts, subdomains]


async def exposure_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    if EntityType(entity.type) is EntityType.IP_ADDRESS:
        return await address_sections(session, entity, loaded, visibility)
    return await domain_sections(session, entity, loaded, visibility)
