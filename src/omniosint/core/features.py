"""Feature registry: the single statement of what exists and what is planned.

The web interface, the dashboard and the CLI read this registry to decide what
to present as available. A section is marked ``available`` or ``partial`` only
when its backend exists and is tested; everything else is ``planned`` and is
shown as "Planned - integration not yet implemented".
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class FeatureStatus(StrEnum):
    AVAILABLE = "available"
    PARTIAL = "partial"
    PLANNED = "planned"


PHASES: dict[int, str] = {
    0: "Requirements and architecture",
    1: "Project foundation",
    2: "Core intelligence foundation",
    3: "Investigation management",
    4: "First intelligence modules",
    5: "Internet asset providers",
    6: "Threat, vulnerability and software intelligence",
    7: "Universal graph engine",
    8: "Network topology and cloud infrastructure",
    9: "Social, organisation, image, document, geospatial, news and research",
    10: "AI investigation engine",
    11: "Historical intelligence, monitoring and brand protection",
    12: "Advanced analytics and workflow builder",
    13: "Reporting and enterprise capabilities",
    14: "Hardening and release",
}

CURRENT_PHASE = 14


@dataclass(frozen=True, slots=True)
class Feature:
    key: str
    title: str
    group: str | None
    phase: int
    status: FeatureStatus
    summary: str
    capabilities: tuple[str, ...]
    limitations: str | None = None

    @property
    def phase_title(self) -> str:
        return PHASES[self.phase]


_P = FeatureStatus.PLANNED

FEATURES: tuple[Feature, ...] = (
    Feature(
        key="dashboard",
        title="Dashboard",
        group=None,
        phase=1,
        status=FeatureStatus.PARTIAL,
        summary="System health, platform status and recent activity.",
        capabilities=(
            "System and service health",
            "Module availability by phase",
            "Recent activity from the audit trail",
        ),
        limitations=(
            "Investigation, finding, alert and provider-usage metrics appear when "
            "those modules are built (Phases 3, 5 and 11)."
        ),
    ),
    Feature(
        key="universal_search",
        title="Universal Search",
        group=None,
        phase=2,
        status=FeatureStatus.PARTIAL,
        summary="One input for every indicator type, with automatic classification.",
        capabilities=(
            "Classification of 24 input types with validation and normalisation",
            "Ambiguous input shown as candidate classifications",
            "Collection plan preview with provider selection and approval",
            "Collection history: requests, jobs, failures and evidence",
            "Search history and saved searches",
        ),
        limitations=(
            "Collects from the providers integrated so far (Phases 4 to 6); the others in the "
            "catalogue are listed in plans as planned until their phase. Files are classified "
            "from the command line; uploads arrive in Phase 9. Questions are answered from "
            "Phase 10."
        ),
    ),
    Feature(
        key="investigations",
        title="Investigations",
        group=None,
        phase=3,
        status=FeatureStatus.PARTIAL,
        summary="Case management: every investigation is an independent case.",
        capabilities=(
            "Create, search, filter, duplicate, archive, reopen, compare, export and delete cases",
            "Members with owner, editor and viewer roles; assigned analyst; scopes per case",
            "Indicators, collection history, attached evidence with verification reviews",
            "Findings citing evidence, notes, activity log, timeline, entities and results",
        ),
        limitations=(
            "Reports are fixed types generated from the Reports tab (Phase 13). Results have "
            "table, card and graph views; locations are mapped in the Geospatial section."
        ),
    ),
    Feature(
        key="identity",
        title="Identity Intelligence",
        group="Intelligence",
        phase=4,
        status=FeatureStatus.PARTIAL,
        summary="Email, phone number and username intelligence from public sources.",
        capabilities=(
            "Email: the domain's mail security (MX, SPF, DMARC, DKIM for common selectors, "
            "MTA-STS, TLS reporting) and the mail provider inferred from it",
            "Phone: validation, number type, range area, original range carrier and time "
            "zones, computed offline",
            "Username: accounts on GitHub, GitLab, Codeberg, Hacker News, Keybase, Bluesky and "
            "mastodon.social through their official APIs, as candidate associations",
            "No mailbox access, subscriber records, tracking or private-account access",
        ),
        limitations=(
            "Breach exposure, email reputation and a number's current carrier need keyed or "
            "paid services (Phase 11 for breach and reputation, Phase 9 for carriers). Usernames "
            "are checked on seven platforms with "
            "official APIs; a matching name is a candidate, never proof of identity."
        ),
    ),
    Feature(
        key="infrastructure",
        title="Infrastructure Intelligence",
        group="Intelligence",
        phase=4,
        status=FeatureStatus.PARTIAL,
        summary="Domain, IP address and autonomous system intelligence.",
        capabilities=(
            "DNS records, reverse DNS and email security records, through the configured "
            "resolvers or DNS over HTTPS",
            "Registration of domains, IP networks and autonomous systems (RDAP)",
            "Certificate transparency (crt.sh, Cert Spotter) and the names on certificates",
            "Routing, announced prefixes and approximate network location (RIPEstat)",
            "Web archive captures (Wayback Machine)",
        ),
        limitations=(
            "What internet asset providers recorded about a domain's hosts (titles, servers, "
            "certificates) is in Internet Asset Intelligence. Fetching the site itself is "
            "active and comes with scoped discovery (Phase 8), with technology fingerprinting "
            "services; passive DNS and registration history come in Phase 11, with lookalike "
            "and typosquatting detection. Location is an estimate, often only the country."
        ),
    ),
    Feature(
        key="internet_assets",
        title="Internet Asset Intelligence",
        group="Intelligence",
        phase=5,
        status=FeatureStatus.PARTIAL,
        summary="Internet-exposed hosts and services from asset intelligence providers.",
        capabilities=(
            "Shodan (host, history, domain DNS), Shodan InternetDB (keyless), Censys "
            "(host, event history), FOFA, ZoomEye, Netlas and ONYPHE through official APIs",
            "Ports, services, software, titles and certificates in one shape for every provider",
            "Port-by-port comparison of providers, counting independent sources only",
            "Names, certificates and provider-reported vulnerability identifiers, as candidates",
            "History where providers keep it, and the hosts found under a domain",
            "Provider keys stored from the interface; quota from each provider's account",
        ),
        limitations=(
            "The six keyed providers were built from their documentation and are not yet "
            "verified against the live services; Shodan InternetDB is. Lookups are by address "
            "and domain, not free-form searches. Vulnerability identifiers shown are the "
            "providers' unverified inferences; looking one up in Vulnerability Intelligence "
            "shows its record and lists the host as a product observed."
        ),
    ),
    Feature(
        key="network_topology",
        title="Network Topology",
        group="Intelligence",
        phase=8,
        status=FeatureStatus.PARTIAL,
        summary="Public infrastructure maps, cloud attribution and authorised internal discovery.",
        capabilities=(
            "Topology of an internal network or a case, grouped into the public Internet, each "
            "internal network, and private addresses that name no network",
            "Nmap host discovery and TCP connect scans (Nmap installed by you), and read-only "
            "SNMPv2c device reads, inside an approved discovery scope, after approval, on the "
            "ports the scope permits",
            "Import of lldpd JSON, Nmap XML and Cisco CDP/LLDP neighbour text as evidence",
            "Inventory of devices, hosts and segments; LLDP, CDP and ARP neighbours",
            "Cloud attribution from ranges published by AWS, Google Cloud, Oracle Cloud, "
            "Cloudflare, Fastly and DigitalOcean",
            "Edges drawn only where evidence reports them (observed, supported or verified)",
        ),
        limitations=(
            "Internal addresses and devices are tied to the scope they were found in; the same "
            "private address in two scopes is two entities until an analyst merges them. "
            "SNMPv3 is not supported. Cisco text formats follow Cisco's documented layout and "
            "are not checked against a live device. Azure service tags, traceroute, ARP scans "
            "and packet captures (tshark, Zeek) are planned for Phase 12. A cloud range match "
            "says the address is part of the operator's platform, not which customer uses it."
        ),
    ),
    Feature(
        key="threat",
        title="Threat Intelligence",
        group="Intelligence",
        phase=6,
        status=FeatureStatus.PARTIAL,
        summary="Reputation and indicator enrichment for IPs, domains, URLs and file hashes.",
        capabilities=(
            "VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, URLhaus, ThreatFox and "
            "MalwareBazaar through their official APIs",
            "Each service's verdict in its own terms, with the reports behind it; no combined "
            "score, and absence from a list never read as safe",
            "Earlier verdicts kept, so a change in a service's view is visible",
            "Lookups only: nothing is submitted, uploaded, downloaded or executed",
        ),
        limitations=(
            "OTX is verified against the live service; the six keyed services were built from "
            "their documentation and are not yet verified live. Observations and findings are "
            "exported as STIX 2.1 through Reports (Phase 13); MITRE ATT&CK mapping, MISP, "
            "OpenCTI and Spamhaus are not built (after the first release)."
        ),
    ),
    Feature(
        key="social_media",
        title="Social and Media Intelligence",
        group="Intelligence",
        phase=9,
        status=FeatureStatus.PARTIAL,
        summary="Public profiles, organisations, news and published research.",
        capabilities=(
            "Organisations from the GLEIF LEI index, with the parents each entity reports, and "
            "name searches that list candidates; UK companies from Companies House with a key",
            "Recent news articles naming an organisation (GDELT), kept as mentions only",
            "Scholarly works by DOI (Crossref, OpenAlex) and researchers by ORCID iD (their "
            "public ORCID record and OpenAlex's author record, compared)",
            "Public developer profiles on DEV alongside the other username platforms",
            "Nothing behind a login or privacy setting is collected; company officers and owners "
            "are never looked up; contact details in ORCID records are not kept",
        ),
        limitations=(
            "Companies House and GDELT were built from their documentation and are not yet "
            "verified against the live services. RSS feeds arrive with monitoring (Phase 11); "
            "SEC EDGAR needs a declared contact address and waits for a setting (Phase 12). "
            "Sherlock and Maigret are excluded: they fetch profile pages instead of APIs. A name "
            "match, a news mention or an OpenAlex author grouping is never the same entity."
        ),
    ),
    Feature(
        key="image_document",
        title="Image and Document Intelligence",
        group="Intelligence",
        phase=9,
        status=FeatureStatus.PARTIAL,
        summary="Metadata, hashes and text from images and documents you supply.",
        capabilities=(
            "Images (JPEG, PNG, GIF, WebP, TIFF, BMP), PDF, Office (DOCX, XLSX, PPTX), text and "
            "e-mail (.eml) files, parsed in a separate process with time, memory and size limits",
            "EXIF and document metadata, the SHA-256 of the file, and perceptual hashes",
            "Text extraction, and OCR with Tesseract if you have installed it (never installed "
            "by OmniOSINT)",
            "URLs, e-mail addresses, domains and other indicators found in the text, as "
            "candidates to look up; similar images listed by perceptual distance",
            "Files kept encrypted as evidence; embedded GPS positions shown on the map",
        ),
        limitations=(
            "Similarity is never proof of identity or origin. Names in metadata (authors, "
            "camera owners) are shown but never become entities. Legacy Office (.doc, .xls), "
            "HEIF and AVIF images, archives and video are not read. Macros and scripts are "
            "never run."
        ),
    ),
    Feature(
        key="geospatial",
        title="Geospatial Intelligence",
        group="Intelligence",
        phase=9,
        status=FeatureStatus.PARTIAL,
        summary="Map-based exploration of location evidence.",
        capabilities=(
            "Map of location evidence in layers (stated in files, IP estimates, places looked "
            "up), clustered, filtered by time and case",
            "Every point linked to its evidence, with its accuracy and a caveat",
            "Place names through OpenStreetMap Nominatim, on request, cached and audited",
            "Map tiles only from a tile server an administrator sets; off by default",
            "No live tracking, and no locating of people or devices",
        ),
        limitations=(
            "An IP address's location is a provider's estimate of the network, not of a person. "
            "A position embedded in a file says where the device thought it was, if the value "
            "was not edited. The public Nominatim instance allows a low request rate."
        ),
    ),
    Feature(
        key="software_supply_chain",
        title="Software and Supply Chain",
        group="Intelligence",
        phase=6,
        status=FeatureStatus.PARTIAL,
        summary="Packages, dependencies and SBOMs.",
        capabilities=(
            "SBOM import: CycloneDX 1.2-1.6 and SPDX 2.2/2.3 in JSON, kept encrypted as evidence",
            "Component and dependency mapping, direct and transitive",
            "Known vulnerabilities of a package version and of every SBOM component (OSV)",
            "Affected components labelled as affected according to OSV, never as verified",
        ),
        limitations=(
            "Repository and registry metadata, licence and release history, and secret detection "
            "on authorised material arrive in Phase 12. SBOMs in XML or tag-value form are not "
            "read yet."
        ),
    ),
    Feature(
        key="vulnerability",
        title="Vulnerability Intelligence",
        group="Intelligence",
        phase=6,
        status=FeatureStatus.PARTIAL,
        summary="CVE, CVSS, CWE, KEV and EPSS with source links.",
        capabilities=(
            "NVD, CISA KEV, FIRST EPSS, MITRE CWE and OSV, each statement citing its source",
            "Scores by the organisation that assigned them; EPSS shown as a model's estimate",
            "Affected products (NVD CPE) and packages with fixed versions (OSV)",
            "Where a vulnerability appears in collected evidence, as a product observed",
            "Findings that say whether a product was observed or the vulnerability verified",
        ),
        limitations=(
            "No combined risk score yet: prioritisation across scores arrives with analytics "
            "(Phase 12). A vulnerability is recorded as verified only by an analyst's finding "
            "citing evidence reviewed as verified; OmniOSINT never tests systems to confirm one."
        ),
    ),
    Feature(
        key="relationship_graph",
        title="Relationship Graph",
        group="Analysis",
        phase=7,
        status=FeatureStatus.PARTIAL,
        summary="One entity and relationship graph shared by every module.",
        capabilities=(
            "Email, phone, IP, domain, organisation and every other entity type in one graph",
            "Every relationship linked to its evidence and sources; candidates, observed, "
            "supported and verified relationships drawn differently",
            "Status derived from the evidence you may see, counting independent sources only",
            "Analyst assertions, decisions (verified, conflicting, rejected, needs review) and "
            "confidence in six dimensions, each with its reason and no blended score",
            "Entity resolution: candidates from identifier rules and analysts, merged only by "
            "an analyst with evidence, and undone without loss",
            "Filters, shortest paths, snapshots, a table view, and exports to PNG, SVG, JSON, "
            "GraphML and CSV",
        ),
        limitations=(
            "Relationships come from what providers report; providers added in later phases "
            "add theirs. Layouts are automatic and not kept except in snapshots. Graphs are "
            "drawn up to 1,000 entities at a time."
        ),
    ),
    Feature(
        key="analytics",
        title="Analytics",
        group="Analysis",
        phase=12,
        status=FeatureStatus.PARTIAL,
        summary="Figures and graph measures computed from what was collected.",
        capabilities=(
            "Lookups, failures, evidence, alerts and workflow runs per day",
            "Each provider's lookups, failure rate, median duration and evidence",
            "Evidence by kind of observation and entity type; cases by status",
            "Entities observed in more than one investigation",
            "A case graph's structure: components, density, degree and betweenness centrality",
        ),
        limitations=(
            "Every figure is a count over records you may see; nothing is estimated or "
            "forecast. Centrality describes the collected data, not an entity's importance. "
            "Betweenness is computed for graphs up to 1,500 entities."
        ),
    ),
    Feature(
        key="historical",
        title="Historical Intelligence",
        group="Analysis",
        phase=11,
        status=FeatureStatus.PARTIAL,
        summary="How entities changed over time, from OmniOSINT's own collections.",
        capabilities=(
            "Timeline of every observation of an entity, grouped by source and kind",
            "Comparison of an earlier observation with a newer one: what was added, removed "
            "or changed, with both sources and collection times",
            "Volatile values (TTLs, resolver, timings) shown as context, never as changes",
            "Website snapshots (Wayback) and certificate history (crt.sh, Cert Spotter) as sources",
        ),
        limitations=(
            "History starts with the first collection: OmniOSINT does not buy historical DNS "
            "or WHOIS data (SecurityTrails, WhoisXML API are not yet integrated). A change "
            "happened at some time between two collections; the exact moment is not known."
        ),
    ),
    Feature(
        key="ai_investigation",
        title="AI Investigation Center",
        group="Analysis",
        phase=10,
        status=FeatureStatus.PARTIAL,
        summary="Tool-based AI assistance with approval gates and evidence citations.",
        capabilities=(
            "A lead agent plans; the plan runs only once an analyst approves it",
            "Specialist agents (evidence analysis, passive collection) with their own tools",
            "Every tool call permission-checked as the user, recorded, and approved where it "
            "changes anything",
            "Findings checked against the evidence the session read; unsupported claims are "
            "flagged, never presented as findings",
            "Local models (OpenAI-compatible server on this computer or network) and Claude "
            "through the Anthropic API; local-only mode on by default",
            "Per-case consent before any case data goes to a cloud model; withdrawing it stops "
            "running sessions",
            "Token usage and cost estimates per session and step",
        ),
        limitations=(
            "Verification is deterministic code: it checks that every finding cites evidence "
            "the session retrieved, not that the evidence means what the finding says. An "
            "analyst reviews each promoted finding. Models can be wrong or decline a step; the "
            "transcript shows what they said. Promoted findings appear in the case's reports."
        ),
    ),
    Feature(
        key="monitoring",
        title="Monitoring and Alerts",
        group="Operations",
        phase=11,
        status=FeatureStatus.PARTIAL,
        summary=(
            "Scheduled checks on watched indicators, lookalike domains and feeds, with "
            "change alerts."
        ),
        capabilities=(
            "Watches for any indicator, run as passive collections on a schedule within "
            "provider quotas, rate limits and an hourly cap",
            "Lookalike domains: generated names checked in DNS for registration",
            "RSS and Atom feeds, filtered by keyword",
            "Change alerts with severity, explanation and the two observations compared",
            "Acknowledgement and suppression with a note and an end date",
            "Webhook (signed) and e-mail notifications, carrying no case data by default",
            "Opt-in system notifications from the browser when open alerts rise, with counts only",
        ),
        limitations=(
            "Severity comes from fixed rules by kind of data, not from analysis of what "
            "changed. System notifications appear only while the interface is open in a "
            "browser on that computer. A watch notices a change only at its next run."
        ),
    ),
    Feature(
        key="workflows",
        title="Workflows",
        group="Operations",
        phase=12,
        status=FeatureStatus.PARTIAL,
        summary="Saved, versioned pipelines that collect, extract, filter, watch and note.",
        capabilities=(
            "A builder with a diagram of the stages and a form for each",
            "Five fixed stage types: collect, extract related entities, filter, set up "
            "watches, write a note; no scripts",
            "Versions: saving a change adds a version, and runs keep theirs",
            "Runs in a case on behalf of the user who starts them, in the worker",
            "Every stage attempt recorded with its input, output and error",
            "Retries with a growing wait for errors that may pass, never repeating work "
            "already started; retry by hand and cancellation",
        ),
        limitations=(
            "Stages run one after another; branches join only by reading an earlier stage. "
            "Collection is passive and leaves out steps that need approval. Runs are started "
            "by hand; scheduled runs are a watch's job."
        ),
    ),
    Feature(
        key="reports_evidence",
        title="Reports and Evidence",
        group="Operations",
        phase=13,
        status=FeatureStatus.PARTIAL,
        summary="Evidence explorer and professional report generation.",
        capabilities=(
            "Evidence explorer with raw and normalised views (Phase 3)",
            "Five report types: case summary, findings, evidence register, entities, "
            "collection log",
            "HTML, PDF, JSON, CSV and STIX 2.1 export, every statement citing its evidence",
            "Supported findings kept apart from candidates; simulated evidence labelled",
            "Redaction by default, TLP marking, stored reports with their SHA-256",
        ),
        limitations=(
            "Report types are fixed in code: there is no template editor. The PDF uses the "
            "standard PDF fonts, so characters outside Western European scripts appear as ?; "
            "the HTML and JSON forms keep them. STIX output describes observations and "
            "findings, never indicators."
        ),
    ),
    Feature(
        key="integrations",
        title="Integrations",
        group="Platform",
        phase=5,
        status=FeatureStatus.PARTIAL,
        summary="Provider control centre.",
        capabilities=(
            "Catalogue of data sources and tools, with access terms and phase",
            "Installed adapters with status, circuit breaker state and daily usage",
            "Adapter health checks",
            "Provider keys stored and removed by administrators, never shown again",
            "Quota from each provider's account endpoint, where the provider documents one",
        ),
        limitations=(
            "Quota is read where the provider documents it (Shodan, Censys, ZoomEye); FOFA, "
            "Netlas and ONYPHE report only whether the key works. The rest of the catalogue "
            "arrives with Phases 6 to 9 and 11."
        ),
    ),
    Feature(
        key="administration",
        title="Administration and Settings",
        group="Platform",
        phase=1,
        status=FeatureStatus.AVAILABLE,
        summary="Users, roles, audit trail, system status and your account.",
        capabilities=(
            "User accounts and role assignment",
            "Scopes of written authorisation for active operations",
            "Audit trail viewer",
            "System and service status",
            "Password, sessions and theme for your own account",
        ),
    ),
)

_BY_KEY = {feature.key: feature for feature in FEATURES}


def get_feature(key: str) -> Feature:
    return _BY_KEY[key]


def feature_counts() -> dict[str, int]:
    counts = {status.value: 0 for status in FeatureStatus}
    for feature in FEATURES:
        counts[feature.status.value] += 1
    return counts


@dataclass(frozen=True, slots=True)
class PlannedMetric:
    """A dashboard metric whose backing module does not exist yet."""

    key: str
    label: str
    phase: int


# Dashboard metrics named in the brief (section 13.3) that have no data source
# until their module is built. They are reported as unavailable, never as zero.
PLANNED_DASHBOARD_METRICS: tuple[PlannedMetric, ...] = ()
