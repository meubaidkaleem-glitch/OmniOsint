"""The intelligence modules and what each one serves."""

from __future__ import annotations

from dataclasses import dataclass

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

MODULES: tuple[Module, ...] = (DOMAIN, IP, ASN, EMAIL, PHONE, USERNAME)


def module_for(entity_type: EntityType) -> Module | None:
    return next((module for module in MODULES if entity_type in module.entity_types), None)


def module_named(key: str) -> Module | None:
    return next((module for module in MODULES if module.key == key), None)


def modules_in(section: str) -> list[Module]:
    return [module for module in MODULES if module.section == section]
