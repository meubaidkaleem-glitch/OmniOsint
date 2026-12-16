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

    def uses(self, category: str) -> bool:
        """Whether a provider of ``category`` is one of this module's sources."""
        if category in self.excluded_categories:
            return False
        return self.provider_categories is None or category in self.provider_categories


# Catalogue category of the internet asset providers (Shodan, Censys, ...).
INTERNET_ASSETS = "internet_assets"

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
    excluded_categories=frozenset({INTERNET_ASSETS}),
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
    excluded_categories=frozenset({INTERNET_ASSETS}),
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
        "Breach exposure and reputation need keyed services (Phase 5 onward).",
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

# The first module serving an entity type is its main one; EXPOSURE comes after
# DOMAIN and IP so their profiles stay the default.
MODULES: tuple[Module, ...] = (DOMAIN, IP, ASN, EMAIL, PHONE, USERNAME, EXPOSURE)


def module_for(entity_type: EntityType) -> Module | None:
    """The main module of an entity type (the first that serves it)."""
    return next((module for module in MODULES if entity_type in module.entity_types), None)


def modules_for(entity_type: EntityType) -> list[Module]:
    """Every module that serves an entity type, the main one first."""
    return [module for module in MODULES if entity_type in module.entity_types]


def module_named(key: str) -> Module | None:
    return next((module for module in MODULES if module.key == key), None)


def modules_in(section: str) -> list[Module]:
    return [module for module in MODULES if module.section == section]
