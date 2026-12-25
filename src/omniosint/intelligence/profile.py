"""Entity profiles: what the evidence says about one entity, module by module.

A profile is computed on request from stored evidence; it is never stored
itself. It uses the newest observation of each kind, cites the evidence behind
every statement, and labels as derived anything worked out from the evidence
rather than stated by a source. Simulated evidence is left out and counted.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import cast, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.models import Entity, Evidence
from omniosint.evidence.entities import canonical_value
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.indicators.web import domain_facts
from omniosint.intelligence import inference
from omniosint.intelligence.modules import Module, module_for_evidence
from omniosint.providers.registry import ProviderRegistry

MAX_EVIDENCE = 3000
MAX_MENTIONS = 300
MAX_HOSTING_ADDRESSES = 8


# ---------------------------------------------------------------- the shape
@dataclass(slots=True)
class Fact:
    label: str
    value: Any
    evidence: list[uuid.UUID] = field(default_factory=list)
    derived: str | None = None  # how it was worked out, when no source states it
    tone: str | None = None  # good, warn, bad: for display only


@dataclass(slots=True)
class Table:
    columns: list[tuple[str, str]]
    rows: list[tuple[dict[str, Any], list[uuid.UUID]]]


@dataclass(slots=True)
class Section:
    key: str
    title: str
    description: str | None = None
    facts: list[Fact] = field(default_factory=list)
    table: Table | None = None
    note: str | None = None

    @property
    def empty(self) -> bool:
        return not self.facts and (self.table is None or not self.table.rows)


@dataclass(slots=True)
class Coverage:
    provider_id: str
    provider_name: str
    capability_id: str
    capability_name: str
    status: str  # collected, not_collected, unavailable
    message: str
    last_collected_at: datetime | None = None


@dataclass(slots=True)
class Profile:
    entity: Entity
    module: Module
    sections: list[Section]
    caveats: list[str]
    coverage: list[Coverage]
    simulated_left_out: int
    generated_at: datetime


# ---------------------------------------------------------------- evidence
@dataclass(slots=True)
class Loaded:
    """Visible, real evidence about one entity, newest first."""

    items: list[Evidence]

    def kind(self, kind: str) -> list[Evidence]:
        return [item for item in self.items if item.observation_kind == kind]

    def latest(self, kind: str) -> Evidence | None:
        return next((item for item in self.items if item.observation_kind == kind), None)

    def latest_run(self, kind: str) -> list[Evidence]:
        """Every observation of ``kind`` from the newest collection of each provider."""
        newest: dict[str | None, uuid.UUID | None] = {}
        for item in self.items:
            if item.observation_kind == kind and item.provider_id not in newest:
                newest[item.provider_id] = item.job_id
        return [
            item
            for item in self.items
            if item.observation_kind == kind and newest.get(item.provider_id) == item.job_id
        ]


def attrs(item: Evidence | None) -> dict[str, Any]:
    if item is None:
        return {}
    value = (item.normalized or {}).get("attributes")
    return value if isinstance(value, dict) else {}


def ids(*items: Evidence | None) -> list[uuid.UUID]:
    return [item.id for item in items if item is not None]


async def load(
    session: AsyncSession, entity_ids: Sequence[uuid.UUID], visibility: Visibility
) -> tuple[Loaded, int]:
    rows = (
        await session.execute(
            select(Evidence)
            .where(Evidence.entity_id.in_(entity_ids), visibility.evidence())
            .order_by(Evidence.collected_at.desc(), Evidence.id.desc())
            .limit(MAX_EVIDENCE)
        )
    ).scalars()
    real, simulated = [], 0
    for item in rows:
        if item.is_simulated:
            simulated += 1
        else:
            real.append(item)
    return Loaded(real), simulated


async def mentions(
    session: AsyncSession, entity_id: uuid.UUID, visibility: Visibility, kinds: Iterable[str]
) -> list[Evidence]:
    """Visible, real evidence about other entities that names this one."""
    contains = cast([{"entity_id": str(entity_id)}], JSONB)
    rows = await session.execute(
        select(Evidence)
        .where(
            Evidence.observation_kind.in_(list(kinds)),
            Evidence.normalized["related"].contains(contains),
            Evidence.is_simulated.is_(False),
            visibility.evidence(),
        )
        .order_by(Evidence.collected_at.desc())
        .limit(MAX_MENTIONS)
    )
    return list(rows.scalars())


async def entity_by_key(
    session: AsyncSession, entity_type: EntityType, value: str
) -> Entity | None:
    try:
        key, _display = canonical_value(entity_type, value)
    except ValueError:
        return None
    return (
        await session.execute(
            select(Entity).where(Entity.type == entity_type.value, Entity.canonical_key == key)
        )
    ).scalar_one_or_none()


async def domain_entity(session: AsyncSession, name: str) -> Entity | None:
    facts = domain_facts(name)
    if facts is None:
        return None
    entity_type = EntityType.SUBDOMAIN if facts.is_subdomain else EntityType.DOMAIN
    return await entity_by_key(session, entity_type, facts.ascii)


# ---------------------------------------------------------------- shared sections
def _text(values: Any) -> str:
    if isinstance(values, list):
        return ", ".join(str(value) for value in values)
    return str(values)


def dns_section(loaded: Loaded) -> Section:
    section = Section(
        "dns",
        "DNS records",
        "As answered by the resolver at collection time.",
    )
    nx = loaded.latest("dns.nxdomain")
    newest_records = loaded.latest("dns.a")
    if nx is not None and (
        newest_records is None or nx.collected_at >= newest_records.collected_at
    ):
        section.facts.append(Fact("Name", "Does not exist (NXDOMAIN)", ids(nx), tone="warn"))
        return section
    rows: list[tuple[dict[str, Any], list[uuid.UUID]]] = []
    for record_type in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
        item = loaded.latest(f"dns.{record_type.lower()}")
        if item is None:
            continue
        values = attrs(item)
        records = values.get("records") or []
        shown: list[str] = []
        for record in records:
            if isinstance(record, dict) and record_type == "MX":
                shown.append(f"{record.get('preference')} {record.get('exchange')}")
            elif isinstance(record, dict) and record_type == "SOA":
                shown.append(
                    f"{record.get('primary_nameserver')} ({record.get('responsible_mailbox')}), "
                    f"serial {record.get('serial')}"
                )
            elif isinstance(record, dict) and record_type == "CAA":
                shown.append(f"{record.get('tag')} {record.get('value')}")
            else:
                shown.append(str(record))
        status = values.get("status")
        rows.append(
            (
                {
                    "type": record_type,
                    "records": shown or (["(none)"] if status == "no_records" else [str(status)]),
                    "ttl": values.get("ttl"),
                    "via": " → ".join(values.get("cname_chain") or []) or None,
                    "collected_at": isoformat(item.collected_at),
                },
                ids(item),
            )
        )
    if rows:
        section.table = Table(
            [
                ("type", "Type"),
                ("records", "Records"),
                ("ttl", "TTL (s)"),
                ("via", "Through alias"),
                ("collected_at", "Collected"),
            ],
            rows,
        )
    return section


def email_security_section(loaded: Loaded, *, title: str = "Email security") -> Section:
    section = Section(
        "email_security",
        title,
        "How the domain receives mail and protects it against spoofing.",
    )
    mx = loaded.latest("email.mx")
    if mx is not None:
        values = attrs(mx)
        hosts = [
            str(r.get("exchange"))
            for r in values.get("records") or []
            if isinstance(r, dict) and r.get("exchange") not in (None, ".")
        ]
        if values.get("null_mx"):
            section.facts.append(
                Fact("Mail exchangers", "Null MX: the domain accepts no mail", ids(mx), tone="warn")
            )
        elif hosts:
            section.facts.append(Fact("Mail exchangers", ", ".join(hosts), ids(mx)))
            providers = inference.providers_of(hosts, inference.MAIL_PROVIDERS)
            if providers:
                section.facts.append(
                    Fact(
                        "Mail provider",
                        ", ".join(providers),
                        ids(mx),
                        derived="Inferred from the mail exchanger host names.",
                    )
                )
        else:
            section.facts.append(Fact("Mail exchangers", "None published", ids(mx), tone="warn"))
    spf = loaded.latest("email.spf")
    if spf is not None:
        values = attrs(spf)
        status = values.get("status")
        if status == "found":
            policy = values.get("all")
            meaning = {
                "-all": "fail: other senders are rejected",
                "~all": "soft fail: other senders are marked",
                "?all": "neutral: no statement about other senders",
                "+all": "pass: any sender is allowed",
            }.get(
                str(policy),
                "ends without an all mechanism"
                if not values.get("redirect")
                else f"redirects to {values.get('redirect')}",
            )
            tone = "good" if policy == "-all" else "bad" if policy == "+all" else None
            section.facts.append(Fact("SPF", (values.get("records") or [""])[0], ids(spf)))
            section.facts.append(
                Fact(
                    "SPF policy for other senders",
                    meaning,
                    ids(spf),
                    derived="Read from the SPF record.",
                    tone=tone,
                )
            )
            lookups = values.get("dns_lookups")
            if isinstance(lookups, int) and lookups > 10:
                section.facts.append(
                    Fact(
                        "SPF lookups",
                        f"{lookups} DNS lookups: more than the 10 RFC 7208 allows",
                        ids(spf),
                        derived="Counted from the SPF record's own mechanisms.",
                        tone="bad",
                    )
                )
        elif status == "multiple":
            section.facts.append(
                Fact(
                    "SPF",
                    "Several SPF records: receivers treat this as an error",
                    ids(spf),
                    tone="bad",
                )
            )
        else:
            section.facts.append(Fact("SPF", "No SPF record", ids(spf), tone="warn"))
    dmarc = loaded.latest("email.dmarc")
    if dmarc is not None:
        values = attrs(dmarc)
        if values.get("status") == "found":
            policy = values.get("policy")
            tone = "good" if policy in ("reject", "quarantine") else "warn"
            label = f"p={policy}" + (
                f", sp={values.get('subdomain_policy')}" if values.get("subdomain_policy") else ""
            )
            if values.get("inherited_from_organisational_domain"):
                label += f" (from {values.get('record_name')})"
            section.facts.append(Fact("DMARC policy", label, ids(dmarc), tone=tone))
            if values.get("aggregate_reports"):
                section.facts.append(
                    Fact("DMARC reports to", _text(values["aggregate_reports"]), ids(dmarc))
                )
        elif values.get("status") == "multiple":
            section.facts.append(
                Fact(
                    "DMARC", "Several DMARC records: receivers ignore them", ids(dmarc), tone="bad"
                )
            )
        else:
            section.facts.append(Fact("DMARC", "No DMARC record", ids(dmarc), tone="warn"))
    selectors = loaded.latest("email.dkim_selectors")
    if selectors is not None:
        values = attrs(selectors)
        found = values.get("found") or []
        revoked = values.get("revoked") or []
        keys = [
            item for item in loaded.latest_run("email.dkim") if attrs(item).get("status") == "found"
        ]
        if found:
            details = []
            for item in keys:
                key_values = attrs(item)
                bits = key_values.get("key_bits")
                size = f", {bits} bits" if bits else ""
                details.append(f"{key_values.get('selector')} ({key_values.get('key_type')}{size})")
            section.facts.append(
                Fact("DKIM keys found", ", ".join(details) or _text(found), ids(selectors, *keys))
            )
        if revoked:
            section.facts.append(Fact("DKIM revoked keys", _text(revoked), ids(selectors)))
        section.facts.append(
            Fact(
                "DKIM selectors checked",
                f"{len(values.get('checked') or [])} common selectors"
                + ("" if found else ": none has a key, which does not mean DKIM is unused"),
                ids(selectors),
            )
        )
    for kind, label in (("email.mta_sts", "MTA-STS"), ("email.tls_rpt", "TLS reporting")):
        policy = loaded.latest(kind)
        if policy is not None:
            values = attrs(policy)
            section.facts.append(
                Fact(
                    label,
                    (values.get("records") or ["Not published"])[0]
                    if values.get("status") == "found"
                    else "Not published",
                    ids(policy),
                )
            )
    return section


# ---------------------------------------------------------------- modules
async def domain_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    sections = [dns_section(loaded)]
    registration = Section("registration", "Registration", "From the registry's RDAP service.")
    rdap = loaded.latest("rdap.domain")
    missing = loaded.latest("rdap.not_found")
    if missing is not None and (rdap is None or missing.collected_at > rdap.collected_at):
        registration.facts.append(
            Fact(
                "Registry record",
                "None: the domain is probably not registered",
                ids(missing),
                tone="warn",
            )
        )
    elif rdap is not None:
        values = attrs(rdap)
        registrar = values.get("registrar") or {}
        registrant = values.get("registrant") or {}
        for label, value in (
            ("Domain", values.get("domain")),
            ("Registrar", registrar.get("name")),
            ("Registered", values.get("registered")),
            ("Expires", values.get("expires")),
            ("Last changed", values.get("last_changed")),
            ("Status", _text(values.get("status") or [])),
            ("Registrant organisation", registrant.get("organization")),
            ("Registrant country", registrant.get("country")),
            (
                "DNSSEC",
                None
                if values.get("dnssec_signed") is None
                else ("signed" if values.get("dnssec_signed") else "not signed"),
            ),
            ("Nameservers", _text(values.get("nameservers") or [])),
            ("Redacted by the registry", _text(values.get("redacted") or [])),
        ):
            if value not in (None, ""):
                registration.facts.append(Fact(label, value, ids(rdap)))
        if values.get("registrant", {}).get("personal_details"):
            registration.note = (
                "The registrant is a person or does not name an organisation; their details "
                "are not copied into the profile."
            )
    sections.append(registration)

    hosting = Section(
        "hosting",
        "Hosting and DNS service",
        "Who operates the addresses and nameservers, as far as public records show.",
    )
    ns_item = loaded.latest("dns.ns")
    nameservers = [str(name) for name in attrs(ns_item).get("records") or []]
    if not nameservers and rdap is not None:
        nameservers = list(attrs(rdap).get("nameservers") or [])
    dns_providers = inference.providers_of(nameservers, inference.DNS_PROVIDERS)
    if dns_providers:
        hosting.facts.append(
            Fact(
                "DNS hosted by",
                ", ".join(dns_providers),
                ids(ns_item or rdap),
                derived="Inferred from the nameserver host names.",
            )
        )
    addresses: list[tuple[str, Evidence]] = []
    for kind in ("dns.a", "dns.aaaa"):
        item = loaded.latest(kind)
        for address in attrs(item).get("records") or []:
            if item is not None:
                addresses.append((str(address), item))
    for address, source in addresses[:MAX_HOSTING_ADDRESSES]:
        ip_entity = await entity_by_key(session, EntityType.IP_ADDRESS, address)
        ip_loaded = (
            (await load(session, [ip_entity.id], visibility))[0] if ip_entity else Loaded([])
        )
        network = ip_loaded.latest("rdap.ip_network")
        routing = ip_loaded.latest("routing.prefix")
        holder = attrs(network).get("holder")
        origins = attrs(routing).get("origin_asns") or []
        origin_text = ", ".join(
            f"{origin.get('asn')}" + (f" ({origin.get('holder')})" if origin.get("holder") else "")
            for origin in origins
            if isinstance(origin, dict)
        )
        if holder or origin_text:
            value = " · ".join(part for part in (holder, origin_text) if part)
            hosting.facts.append(
                Fact(
                    f"{address}",
                    value,
                    ids(source, network, routing),
                    derived="From the evidence collected about this address.",
                )
            )
        else:
            hosting.facts.append(
                Fact(
                    f"{address}",
                    "Not looked up yet: collect the address to see its network.",
                    ids(source),
                )
            )
    sections.append(hosting)
    sections.append(email_security_section(loaded))

    certificates = Section(
        "certificates",
        "Certificates and names",
        "Names found on certificates in public certificate transparency logs.",
    )
    summaries = loaded.latest_run("ct.names")
    names: dict[str, dict[str, Any]] = {}
    sources: dict[str, list[uuid.UUID]] = {}
    for item in summaries:
        values = attrs(item)
        certificates.facts.append(
            Fact(
                f"Certificates ({values.get('source')})",
                f"{values.get('certificates', 0)} certificates, "
                f"{values.get('names_total', 0)} names",
                ids(item),
            )
        )
        for entry in values.get("names") or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"])
            merged = names.setdefault(
                name,
                {
                    "name": name,
                    "first_seen": entry.get("first_seen"),
                    "last_seen": entry.get("last_seen"),
                    "sources": [],
                },
            )
            if entry.get("first_seen") and (
                not merged["first_seen"] or entry["first_seen"] < merged["first_seen"]
            ):
                merged["first_seen"] = entry["first_seen"]
            if entry.get("last_seen") and (
                not merged["last_seen"] or entry["last_seen"] > merged["last_seen"]
            ):
                merged["last_seen"] = entry["last_seen"]
            merged["sources"].append(values.get("source"))
            sources.setdefault(name, []).append(item.id)
    if names:
        certificates.table = Table(
            [
                ("name", "Name"),
                ("first_seen", "First valid from"),
                ("last_seen", "Last valid until"),
                ("sources", "Found by"),
            ],
            [
                (
                    {**entry, "sources": ", ".join(sorted(set(filter(None, entry["sources"]))))},
                    sources[name],
                )
                for name, entry in sorted(names.items())
            ],
        )
    sections.append(certificates)

    archive = Section(
        "archive", "Web archive", "Captures of the site in the Internet Archive's Wayback Machine."
    )
    captured = loaded.latest("web.archive")
    if captured is not None:
        values = attrs(captured)
        if not values.get("archived"):
            archive.facts.append(Fact("Captures", "None found", ids(captured)))
        for key, label in (("earliest", "Earliest capture"), ("latest", "Latest capture")):
            snapshot = values.get(key)
            if isinstance(snapshot, dict):
                archive.facts.append(
                    Fact(
                        label,
                        {"text": snapshot.get("captured_at"), "url": snapshot.get("url")},
                        ids(captured),
                    )
                )
    sections.append(archive)
    return sections


async def ip_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    network = Section(
        "network", "Registered network", "From the regional internet registry's RDAP service."
    )
    rdap = loaded.latest("rdap.ip_network")
    if rdap is not None:
        values = attrs(rdap)
        abuse = values.get("abuse") or {}
        for label, value in (
            ("Network name", values.get("name")),
            ("Holder", values.get("holder")),
            ("Range", _text(values.get("cidrs") or []) or None),
            ("Type", values.get("type")),
            ("Country (as registered)", values.get("country")),
            ("Abuse contact", abuse.get("email")),
            ("Registered", values.get("registered")),
            ("Handle", values.get("handle")),
        ):
            if value not in (None, ""):
                network.facts.append(Fact(label, value, ids(rdap)))
    routing_section = Section(
        "routing", "Routing", "How the address is announced on the Internet, from RIPEstat."
    )
    routing = loaded.latest("routing.prefix")
    if routing is not None:
        values = attrs(routing)
        routing_section.facts.append(
            Fact("Announced", "yes" if values.get("announced") else "no", ids(routing))
        )
        if values.get("prefix"):
            routing_section.facts.append(Fact("Announced prefix", values["prefix"], ids(routing)))
        for origin in values.get("origin_asns") or []:
            if isinstance(origin, dict):
                routing_section.facts.append(
                    Fact(
                        "Origin AS",
                        f"{origin.get('asn')}"
                        + (f" · {origin.get('holder')}" if origin.get("holder") else ""),
                        ids(routing),
                    )
                )
        block = values.get("allocation_block") or {}
        if block.get("description"):
            routing_section.facts.append(
                Fact(
                    "Allocation", f"{block.get('range')}: {block.get('description')}", ids(routing)
                )
            )
    reverse = Section(
        "reverse_dns", "Reverse DNS", "The name the address's operator gave it (PTR record)."
    )
    ptr = loaded.latest("dns.ptr")
    if ptr is not None:
        values = attrs(ptr)
        reverse.facts.append(
            Fact("PTR", _text(values.get("names") or []) or "None published", ids(ptr))
        )
    location = Section(
        "location",
        "Approximate location",
        "Where location data places the network. Never the location of a person or a device.",
    )
    geo = loaded.latest("geo.estimate")
    if geo is not None:
        values = attrs(geo)
        if values.get("located"):
            location.facts.append(Fact("Country", values.get("country"), ids(geo)))
            if values.get("city"):
                location.facts.append(Fact("City", values.get("city"), ids(geo)))
            location.facts.append(
                Fact(
                    "Precision",
                    values.get("precision"),
                    ids(geo),
                    tone="warn" if values.get("precision") == "country" else None,
                )
            )
            location.facts.append(Fact("Source", values.get("source"), ids(geo)))
            location.note = values.get("note")
        else:
            location.facts.append(Fact("Location", "No estimate", ids(geo)))
    pointing = Section(
        "domains",
        "Names pointing here",
        "Names whose collected DNS records resolve to this address.",
    )
    seen: dict[str, list[uuid.UUID]] = {}
    when: dict[str, datetime] = {}
    for item in await mentions(session, entity.id, visibility, ("dns.a", "dns.aaaa")):
        name = str(attrs(item).get("name") or "")
        if name:
            seen.setdefault(name, []).append(item.id)
            when.setdefault(name, item.collected_at)
    if seen:
        pointing.table = Table(
            [("name", "Name"), ("seen_at", "Seen")],
            [
                ({"name": name, "seen_at": isoformat(when[name])}, evidence)
                for name, evidence in sorted(seen.items())
            ],
        )
    return [
        network,
        routing_section,
        reverse,
        location,
        pointing,
        cloud_section(loaded),
        discovery_section(loaded),
    ]


def _matches_text(match: dict[str, Any]) -> str:
    details = [
        f"{key.replace('_', ' ')}: {_text(value) if isinstance(value, list) else value}"
        for key, value in match.items()
        if key != "prefix" and value not in (None, "", [])
    ]
    return "; ".join(details)


def cloud_section(loaded: Loaded) -> Section:
    """Whether cloud and CDN operators list the address in their published ranges."""
    section = Section(
        "cloud",
        "Cloud and CDN ranges",
        "Matched against the address ranges each operator publishes, downloaded from its site.",
    )
    latest: dict[str, Evidence] = {}
    for item in loaded.kind("cloud.range"):
        latest.setdefault(str(item.provider_id), item)
    rows: list[tuple[dict[str, Any], list[uuid.UUID]]] = []
    listed = False
    for item in sorted(latest.values(), key=lambda entry: str(attrs(entry).get("operator"))):
        values = attrs(item)
        matches = [m for m in values.get("matches") or [] if isinstance(m, dict)]
        listed = listed or bool(values.get("listed"))
        rows.append(
            (
                {
                    "operator": values.get("operator"),
                    "listed": "yes" if values.get("listed") else "no",
                    "range": matches[0].get("prefix") if matches else None,
                    "details": _matches_text(matches[0]) if matches else None,
                    "published": values.get("published"),
                    "checked_at": isoformat(item.collected_at),
                },
                ids(item),
            )
        )
    if rows:
        section.table = Table(
            [
                ("operator", "Operator"),
                ("listed", "Listed"),
                ("range", "Range"),
                ("details", "Service and region"),
                ("published", "List published"),
                ("checked_at", "Checked"),
            ],
            rows,
        )
        section.note = (
            "A listed address is part of the operator's platform; that does not show which "
            "customer uses it. An address that is not listed may still be on the platform: "
            "lists lag, and customers can bring their own addresses."
            if listed
            else "No operator checked lists this address. That does not show it is outside "
            "their platforms."
        )
    return section


def discovery_section(loaded: Loaded) -> Section:
    """What authorised discovery recorded about an address inside a scope's network."""
    section = Section(
        "discovery",
        "Network discovery",
        "From scans run inside an approved scope, or scan files imported into it.",
    )
    host = loaded.latest("network.host")
    if host is None:
        return section
    values = attrs(host)
    when = isoformat(host.observed_at or host.collected_at)
    section.facts.append(Fact("Answered", f"yes, {when}", ids(host)))
    if values.get("mac"):
        vendor = f" ({values['mac_vendor']})" if values.get("mac_vendor") else ""
        section.facts.append(Fact("MAC address", f"{values['mac']}{vendor}", ids(host)))
    ports = [item for item in values.get("ports") or [] if isinstance(item, dict)]
    if ports:
        section.table = Table(
            [
                ("port", "Port"),
                ("state", "State"),
                ("service", "Service"),
                ("service_basis", "Service from"),
                ("product", "Product"),
                ("version", "Version"),
            ],
            [
                (
                    {
                        "port": f"{item.get('port')}/{item.get('protocol', 'tcp')}",
                        "state": item.get("state"),
                        "service": item.get("service"),
                        "service_basis": item.get("service_basis"),
                        "product": item.get("product"),
                        "version": item.get("version"),
                    },
                    ids(host),
                )
                for item in ports
            ],
        )
    section.note = values.get("note") or (
        "The ports of the latest scan, at the time shown. A port not listed was not scanned "
        "or did not answer."
    )
    return section


async def asn_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    registration = Section(
        "registration", "Registration", "From the regional internet registry's RDAP service."
    )
    rdap = loaded.latest("rdap.autnum")
    if rdap is not None:
        values = attrs(rdap)
        for label, value in (
            ("Name", values.get("name")),
            ("Holder", values.get("holder")),
            ("Country (as registered)", values.get("country")),
            ("Abuse contact", (values.get("abuse") or {}).get("email")),
            ("Registered", values.get("registered")),
        ):
            if value:
                registration.facts.append(Fact(label, value, ids(rdap)))
    routing = Section("routing", "Routing", "From RIPEstat.")
    overview = loaded.latest("routing.asn")
    if overview is not None:
        values = attrs(overview)
        for label, value in (
            ("Holder (routing data)", values.get("holder")),
            ("Announced", "yes" if values.get("announced") else "no"),
            ("IPv4 prefixes announced", values.get("ipv4_prefixes")),
            ("IPv6 prefixes announced", values.get("ipv6_prefixes")),
        ):
            if value is not None:
                routing.facts.append(Fact(label, value, ids(overview)))
        prefixes = values.get("prefixes") or []
        if prefixes:
            routing.table = Table(
                [("prefix", "Announced prefix")],
                [({"prefix": prefix}, ids(overview)) for prefix in prefixes],
            )
    return [registration, routing]


async def email_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    local, _sep, domain = entity.canonical_key.rpartition("@")
    facts = domain_facts(domain)
    address = Section("address", "Address", None)
    address.facts.append(Fact("Domain", domain, derived="From the address itself."))
    if facts is not None and facts.registrable and facts.registrable != domain:
        address.facts.append(
            Fact(
                "Registered domain",
                facts.registrable,
                derived="From the address itself and the Public Suffix List.",
            )
        )
    address.facts.append(Fact("Local part", local, derived="From the address itself."))
    domain_item = await domain_entity(session, domain)
    domain_loaded = (
        (await load(session, [domain_item.id], visibility))[0] if domain_item else Loaded([])
    )
    security = email_security_section(domain_loaded, title=f"Email security of {domain}")
    if security.empty:
        security.note = "Not collected yet: run the email checks for this address or its domain."
    return [address, security]


async def phone_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    number = Section("number", "Number", "From libphonenumber's offline data. No subscriber data.")
    item = loaded.latest("phone.metadata")
    if item is not None:
        values = attrs(item)
        for label, key in (
            ("International format", "international"),
            ("National format", "national"),
            ("Country calling code", "country_code"),
            ("Region", "region"),
            ("Number type", "number_type"),
            ("Range area", "range_area"),
            ("Range carrier (original allocation)", "range_carrier"),
            ("Time zones", "time_zones"),
        ):
            value = values.get(key)
            if value not in (None, "", []):
                number.facts.append(
                    Fact(label, _text(value) if isinstance(value, list) else value, ids(item))
                )
        number.facts.insert(
            0,
            Fact(
                "Valid",
                "yes" if values.get("valid") else "no",
                ids(item),
                tone=None if values.get("valid") else "warn",
            ),
        )
        if values.get("validity_note"):
            number.note = values["validity_note"]
    return [number]


async def username_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    accounts = Section(
        "accounts",
        "Platforms checked",
        "Accounts with this name, as each platform's official API answered. Candidates only.",
    )
    latest: dict[str, Evidence] = {}
    for item in loaded.items:
        if item.observation_kind in ("profile.account", "profile.absent"):
            platform = str(attrs(item).get("platform") or item.provider_id)
            latest.setdefault(platform, item)
    rows = []
    for platform, item in sorted(
        latest.items(), key=lambda pair: (pair[1].observation_kind != "profile.account", pair[0])
    ):
        values = attrs(item)
        found = item.observation_kind == "profile.account"
        rows.append(
            (
                {
                    "platform": platform,
                    "result": "Account found" if found else "Not found",
                    "username": values.get("username"),
                    "display_name": values.get("display_name")
                    or (
                        "details withheld at the holder's request"
                        if values.get("details_withheld")
                        else None
                    ),
                    "created_at": values.get("created_at"),
                    "profile_url": values.get("profile_url") if found else None,
                    "checked_at": isoformat(item.collected_at),
                },
                ids(item),
            )
        )
    if rows:
        accounts.table = Table(
            [
                ("platform", "Platform"),
                ("result", "Result"),
                ("username", "Name on platform"),
                ("display_name", "Display name"),
                ("created_at", "Created"),
                ("profile_url", "Profile"),
                ("checked_at", "Checked"),
            ],
            rows,
        )
    proofs = Section(
        "signed_proofs",
        "Accounts claimed by the holder",
        "Accounts a Keybase user signed as their own. Claims by the account holder, "
        "checked by Keybase when made: stronger than a matching name, still not proof "
        "of identity.",
    )
    for platform, item in latest.items():
        for proof in attrs(item).get("signed_proofs") or []:
            if isinstance(proof, dict):
                proofs.facts.append(
                    Fact(
                        f"{platform}: {proof.get('service')}",
                        {"text": proof.get("name"), "url": proof.get("account_url")},
                        ids(item),
                    )
                )
    return [accounts, proofs]


BUILDERS: dict[str, Any] = {
    "domain": domain_sections,
    "ip": ip_sections,
    "asn": asn_sections,
    "email": email_sections,
    "phone": phone_sections,
    "username": username_sections,
}


# ---------------------------------------------------------------- coverage
def capability_of(item: Evidence) -> str | None:
    """The capability that produced ``item``, from its transformation history."""
    for step in item.transformation_history or []:
        if isinstance(step, dict) and step.get("capability"):
            return str(step["capability"])
    return None


def coverage_for(
    module: Module, loaded: Loaded, registry: ProviderRegistry | None
) -> list[Coverage]:
    if registry is None:
        return []
    last: dict[str, datetime] = {}
    for item in loaded.items:
        capability_id = capability_of(item)
        if capability_id and capability_id not in last:
            last[capability_id] = item.collected_at
    result: list[Coverage] = []
    seen: set[tuple[str, str]] = set()
    for indicator_type in module.indicator_types:
        for option in registry.options_for(IndicatorType(indicator_type)):
            state, capability = option.provider, option.capability
            if state.simulated or (state.id, capability.id) in seen:
                continue
            if state.metadata is not None and not module.uses(state.metadata.category):
                continue
            seen.add((state.id, capability.id))
            if capability.id in last:
                status, message = "collected", "Collected."
            elif state.runnable:
                status, message = "not_collected", "Not collected yet."
            else:
                status, message = "unavailable", state.message
            result.append(
                Coverage(
                    provider_id=state.id,
                    provider_name=state.name,
                    capability_id=capability.id,
                    capability_name=capability.name,
                    status=status,
                    message=message,
                    last_collected_at=last.get(capability.id),
                )
            )
    return result


async def build_profile(
    session: AsyncSession,
    entity: Entity,
    *,
    visibility: Visibility,
    registry: ProviderRegistry | None = None,
    module: Module | None = None,
) -> Profile | None:
    """The profile of ``entity`` in ``module`` (its main module by default), or
    ``None`` when the module does not cover its type."""
    loaded, simulated = await load(session, [entity.id], visibility)
    module = module or module_for_evidence(
        EntityType(entity.type), {item.observation_kind for item in loaded.items}
    )
    if module is None or EntityType(entity.type) not in module.entity_types:
        return None
    sections = await BUILDERS[module.key](session, entity, loaded, visibility)
    covered = loaded
    if module.key == "email":
        # The email checks are about the address's domain, and stored there.
        domain_item = await domain_entity(session, entity.canonical_key.rpartition("@")[2])
        if domain_item is not None:
            covered = Loaded(
                loaded.items + (await load(session, [domain_item.id], visibility))[0].items
            )
    return Profile(
        entity=entity,
        module=module,
        sections=sections,
        caveats=list(module.caveats),
        coverage=coverage_for(module, covered, registry),
        simulated_left_out=simulated,
        generated_at=utcnow(),
    )


def as_dict(profile: Profile) -> dict[str, Any]:
    """The profile as plain data, in the same shape as the API's."""
    entity = profile.entity
    return {
        "entity": {
            "id": str(entity.id),
            "type": entity.type,
            "canonical_key": entity.canonical_key,
            "display_name": entity.display_name,
        },
        "module": {
            "key": profile.module.key,
            "title": profile.module.title,
            "section": profile.module.section,
        },
        "sections": [
            {
                "key": section.key,
                "title": section.title,
                "description": section.description,
                "facts": [
                    {
                        "label": fact.label,
                        "value": fact.value,
                        "evidence_ids": [str(item) for item in fact.evidence],
                        "derived": fact.derived,
                        "tone": fact.tone,
                    }
                    for fact in section.facts
                ],
                "table": None
                if section.table is None
                else {
                    "columns": [
                        {"key": key, "label": label} for key, label in section.table.columns
                    ],
                    "rows": [
                        {"cells": cells, "evidence_ids": [str(item) for item in evidence]}
                        for cells, evidence in section.table.rows
                    ],
                },
                "note": section.note,
            }
            for section in profile.sections
        ],
        "caveats": profile.caveats,
        "coverage": [
            {
                "provider_id": item.provider_id,
                "capability_id": item.capability_id,
                "status": item.status,
                "message": item.message,
                "last_collected_at": isoformat(item.last_collected_at)
                if item.last_collected_at
                else None,
            }
            for item in profile.coverage
        ],
        "simulated_left_out": profile.simulated_left_out,
        "generated_at": isoformat(profile.generated_at),
    }


def _register_builders() -> None:
    # Imported last: these builders use this module's building blocks.
    from omniosint.intelligence.exposure import exposure_sections
    from omniosint.intelligence.files import file_sections
    from omniosint.intelligence.geo import geo_sections
    from omniosint.intelligence.organisations import organization_sections, research_sections
    from omniosint.intelligence.software import software_sections
    from omniosint.intelligence.threat import threat_sections
    from omniosint.intelligence.vulnerability import vulnerability_sections

    BUILDERS["exposure"] = exposure_sections
    BUILDERS["threat"] = threat_sections
    BUILDERS["vulnerability"] = vulnerability_sections
    BUILDERS["software"] = software_sections
    BUILDERS["file"] = file_sections
    BUILDERS["geospatial"] = geo_sections
    BUILDERS["organization"] = organization_sections
    BUILDERS["news"] = organization_sections
    BUILDERS["research"] = research_sections


_register_builders()
