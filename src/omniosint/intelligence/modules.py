"""The intelligence modules and what each one serves."""

from __future__ import annotations

from dataclasses import dataclass, field

from omniosint.indicators.types import EntityType, IndicatorType


@dataclass(frozen=True, slots=True)
class Module:
    key: str
    title: str
    # The interface section that shows it (a feature registry key).
    section: str
    entity_types: tuple[EntityType, ...]
    indicator_types: tuple[IndicatorType, ...]
    summary: str
    caveats: tuple[str, ...] = ()
    # Which providers feed the module, by catalogue category. Two modules can
    # serve the same entity type (an IP address's registration, and its exposure
    # as internet asset providers saw it); each draws on its own sources.
    provider_categories: frozenset[str] | None = None
    excluded_categories: frozenset[str] = field(default_factory=frozenset)
    # Kinds of evidence that make this the entity's main module, when several
    # serve its type (an SBOM document, an analysed Word file).
    evidence_kinds: frozenset[str] = field(default_factory=frozenset)

    def uses(self, category: str) -> bool:
        """Whether a provider of ``category`` is one of this module's sources."""
        if category in self.excluded_categories:
            return False
        return self.provider_categories is None or category in self.provider_categories


# Catalogue categories that have their own modules.
INTERNET_ASSETS = "internet_assets"  # Shodan, Censys, ...
THREAT_SOURCES = "threat"  # VirusTotal, AbuseIPDB, ...
VULNERABILITY_SOURCES = "vulnerability"  # NVD, OSV, ...

DOMAIN = Module(
    key="domain",
    title="Domain",
    section="infrastructure",
    entity_types=(EntityType.DOMAIN, EntityType.SUBDOMAIN),
    indicator_types=(IndicatorType.DOMAIN,),
    summary=(
        "DNS records, registration, email security, certificates and the names on them, "
        "web archive captures, and where the domain is hosted."
    ),
    caveats=(
        "Certificate names show that a certificate was issued for a name, not that the "
        "host exists or answers today.",
        "Hosting and mail providers are inferred from public records and labelled as such.",
    ),
    excluded_categories=frozenset({INTERNET_ASSETS, THREAT_SOURCES}),
)
IP = Module(
    key="ip",
    title="IP address",
    section="infrastructure",
    entity_types=(EntityType.IP_ADDRESS,),
    indicator_types=(IndicatorType.IPV4, IndicatorType.IPV6),
    summary="Registered network, routing, reverse DNS and approximate location of an address.",
    caveats=(
        "Geolocation is an estimate of where a network is used, often only to the country. "
        "It is never the location of a person or a device.",
        "Only public addresses are looked up; private and reserved ones are not sent anywhere.",
    ),
    excluded_categories=frozenset({INTERNET_ASSETS, THREAT_SOURCES}),
)
ASN = Module(
    key="asn",
    title="Autonomous system",
    section="infrastructure",
    entity_types=(EntityType.ASN,),
    indicator_types=(IndicatorType.ASN,),
    summary="Registered holder, registry block and announced prefixes of an autonomous system.",
)
EMAIL = Module(
    key="email",
    title="Email address",
    section="identity",
    entity_types=(EntityType.EMAIL,),
    indicator_types=(IndicatorType.EMAIL,),
    summary=(
        "The address's domain and how it receives and protects mail: MX, SPF, DMARC, DKIM, "
        "MTA-STS and TLS reporting."
    ),
    caveats=(
        "Whether the mailbox exists is not checked: OmniOSINT never contacts mail servers "
        "or attempts to sign in.",
        "Breach exposure and email reputation need keyed services (Phase 11).",
    ),
)
PHONE = Module(
    key="phone",
    title="Phone number",
    section="identity",
    entity_types=(EntityType.PHONE,),
    indicator_types=(IndicatorType.PHONE,),
    summary="Validity, number type and the metadata of the number range, computed offline.",
    caveats=(
        "Nothing here identifies the subscriber; no subscriber records are consulted, and "
        "no phone is tracked.",
        "Carrier and area describe the number range as originally allocated; numbers move "
        "between carriers.",
    ),
)
USERNAME = Module(
    key="username",
    title="Username",
    section="identity",
    entity_types=(EntityType.USERNAME,),
    indicator_types=(IndicatorType.USERNAME,),
    summary="Accounts with this name on platforms with official public APIs.",
    caveats=(
        "Matching usernames are candidate associations, not proof that one person holds "
        "the accounts.",
        "Only the platforms listed were checked; an account elsewhere would not show here.",
    ),
)

EXPOSURE = Module(
    key="exposure",
    title="Internet exposure",
    section="internet_assets",
    entity_types=(EntityType.IP_ADDRESS, EntityType.DOMAIN, EntityType.SUBDOMAIN),
    indicator_types=(IndicatorType.IPV4, IndicatorType.IPV6, IndicatorType.DOMAIN),
    summary=(
        "Open ports, services, software and certificates that internet asset providers "
        "have recorded for a host or under a domain, compared provider by provider."
    ),
    caveats=(
        "These are the providers' own scan records, each from the time shown. Nothing is "
        "sent to the host itself, and a service may have closed or changed since.",
        "Software versions and vulnerability identifiers are what a provider inferred from "
        "what it saw. They are not verified: a version string does not prove a "
        "vulnerability.",
        "Providers that share a source (Shodan and Shodan InternetDB) do not confirm each other.",
    ),
    provider_categories=frozenset({INTERNET_ASSETS}),
)

THREAT = Module(
    key="threat",
    title="Threat intelligence",
    section="threat",
    entity_types=(
        EntityType.IP_ADDRESS,
        EntityType.DOMAIN,
        EntityType.SUBDOMAIN,
        EntityType.URL,
        EntityType.FILE_HASH,
    ),
    indicator_types=(
        IndicatorType.IPV4,
        IndicatorType.IPV6,
        IndicatorType.DOMAIN,
        IndicatorType.URL,
        IndicatorType.FILE_HASH,
    ),
    summary=(
        "What threat intelligence services say about an address, domain, URL or file hash: "
        "each service's verdict in its own terms, with the reports behind it."
    ),
    caveats=(
        "Each verdict is that service's opinion from its own data. Services disagree, lists "
        "contain false positives, and shared hosting puts innocent sites on listed addresses.",
        "Absence from a list is not evidence that an indicator is safe; it may simply not "
        "have been reported.",
        "Community pulses and reports include benign infrastructure; a mention is context, "
        "not a verdict. Nothing is submitted, uploaded, downloaded or executed.",
    ),
    provider_categories=frozenset({THREAT_SOURCES}),
)
VULNERABILITY = Module(
    key="vulnerability",
    title="Vulnerability",
    section="vulnerability",
    entity_types=(EntityType.VULNERABILITY,),
    indicator_types=(IndicatorType.CVE,),
    summary=(
        "A CVE's description, scores by source, weaknesses, exploitation status, affected "
        "products and packages, and where it appears in collected evidence."
    ),
    caveats=(
        "Scores are given with the organisation that assigned them; NVD and the vendor may "
        "differ. EPSS is a model's probability estimate, not a severity.",
        "A product or package listed as affected is what the database records. A host or "
        "SBOM component that matches is a product observed, not a vulnerability verified: "
        "only an analyst's reviewed finding can record that.",
    ),
    provider_categories=frozenset({VULNERABILITY_SOURCES}),
)
SOFTWARE = Module(
    key="software",
    title="Software and supply chain",
    section="software_supply_chain",
    entity_types=(EntityType.PACKAGE, EntityType.DOCUMENT),
    indicator_types=(IndicatorType.PACKAGE, IndicatorType.DOCUMENT),
    summary=(
        "Packages and imported SBOMs: components, dependencies, and the open source "
        "vulnerabilities OSV records for their versions."
    ),
    caveats=(
        "An SBOM is what its author listed; it may be incomplete or out of date.",
        "A component whose version is in an affected range is affected according to OSV. "
        "Whether the vulnerable code is present or reachable is not verified.",
    ),
    provider_categories=frozenset({VULNERABILITY_SOURCES}),
    evidence_kinds=frozenset({"software.sbom", "software.sbom_check"}),
)
FILES = Module(
    key="file",
    title="Image or document",
    section="image_document",
    entity_types=(EntityType.IMAGE, EntityType.DOCUMENT),
    indicator_types=(IndicatorType.IMAGE, IndicatorType.DOCUMENT, IndicatorType.FILE),
    summary=(
        "What a submitted image or document contains: metadata, text, the identifiers it "
        "mentions, links, any location written into it, and similar images."
    ),
    caveats=(
        "Metadata (authors, dates, cameras, locations) is what the file says about itself. "
        "Anyone can edit it, so it identifies no one.",
        "Similar images are a lead to check, not proof that they show the same person, "
        "place or thing.",
        "Files are read in a separate process with limits; nothing in them is run, "
        "rendered or fetched.",
    ),
    provider_categories=frozenset(),
    evidence_kinds=frozenset({"file.analysis"}),
)

GEOSPATIAL = Module(
    key="geospatial",
    title="Location",
    section="geospatial",
    entity_types=(EntityType.GEOGRAPHIC_LOCATION,),
    indicator_types=(IndicatorType.COORDINATES,),
    summary=(
        "What is at a pair of coordinates (OpenStreetMap), and the submitted files that "
        "state this location."
    ),
    caveats=(
        "A place name says what is at a point, not who was there or when.",
        "Coordinates in a file are the file's own claim: they can be edited or wrong, and "
        "are not proof that anyone was there.",
        "Nothing is tracked live: locations come from evidence already collected.",
    ),
    provider_categories=frozenset({"geospatial"}),
    evidence_kinds=frozenset({"geo.place", "location.embedded"}),
)

ORGANIZATION = Module(
    key="organization",
    title="Organisation",
    section="social_media",
    entity_types=(EntityType.ORGANIZATION,),
    indicator_types=(IndicatorType.LEI, IndicatorType.ORGANIZATION, IndicatorType.BUSINESS_NAME),
    summary=(
        "Legal entities in public registries: the GLEIF LEI index (with the parents entities "
        "report) and, with a key, the UK companies register."
    ),
    caveats=(
        "A name search lists registered entities with matching names: candidates, not the "
        "organisation you mean.",
        "Parents are as each entity reported them to GLEIF, at the corroboration level shown.",
        "People (company officers, owners) are not looked up; sole proprietors' addresses "
        "are not kept.",
    ),
    provider_categories=frozenset({"corporate"}),
    evidence_kinds=frozenset(
        {"organization.lei_record", "organization.name_search", "organization.company_search"}
    ),
)

NEWS = Module(
    key="news",
    title="News mentions",
    section="social_media",
    entity_types=(EntityType.ORGANIZATION,),
    indicator_types=(IndicatorType.ORGANIZATION, IndicatorType.BUSINESS_NAME),
    summary="Recent online news articles that mention an organisation's name (GDELT).",
    caveats=(
        "A name in an article is a mention: organisations share names, and an article may "
        "be about another.",
        "Only article addresses, titles and dates are kept; the articles are not fetched.",
    ),
    provider_categories=frozenset({"social_news"}),
    evidence_kinds=frozenset({"news.mentions"}),
)

RESEARCH = Module(
    key="research",
    title="Published research",
    section="social_media",
    entity_types=(EntityType.DOCUMENT, EntityType.PERSON_REFERENCE),
    indicator_types=(IndicatorType.DOI, IndicatorType.ORCID),
    summary=(
        "Scholarly works by DOI (Crossref, OpenAlex) and researchers by ORCID iD (their "
        "public ORCID record, and OpenAlex's author record)."
    ),
    caveats=(
        "Authors are named as each source lists them; only authors with an ORCID iD are "
        "linked, never by name alone.",
        "OpenAlex groups works under authors automatically and can merge different people; "
        "the ORCID record is the researcher's own.",
    ),
    provider_categories=frozenset({"research"}),
    evidence_kinds=frozenset(
        {"research.work", "research.work_record", "research.orcid_record", "research.author_record"}
    ),
)

# The first module serving an entity type is its main one; EXPOSURE and THREAT
# come after DOMAIN and IP so their profiles stay the default.
MODULES: tuple[Module, ...] = (
    DOMAIN,
    IP,
    ASN,
    EMAIL,
    PHONE,
    USERNAME,
    EXPOSURE,
    THREAT,
    VULNERABILITY,
    SOFTWARE,
    FILES,
    GEOSPATIAL,
    ORGANIZATION,
    NEWS,
    RESEARCH,
)


def module_for(entity_type: EntityType) -> Module | None:
    """The main module of an entity type (the first that serves it)."""
    return next((module for module in MODULES if entity_type in module.entity_types), None)


def module_for_evidence(entity_type: EntityType, kinds: set[str]) -> Module | None:
    """The main module of an entity with evidence of ``kinds``: the first that
    claims one of them, else the type's main module."""
    serving = modules_for(entity_type)
    claimed = next((module for module in serving if module.evidence_kinds & kinds), None)
    return claimed or (serving[0] if serving else None)


def modules_for(entity_type: EntityType) -> list[Module]:
    """Every module that serves an entity type, the main one first."""
    return [module for module in MODULES if entity_type in module.entity_types]


def module_named(key: str) -> Module | None:
    return next((module for module in MODULES if module.key == key), None)


def modules_in(section: str) -> list[Module]:
    return [module for module in MODULES if module.section == section]
