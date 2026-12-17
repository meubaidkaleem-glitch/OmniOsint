"""The common shape of internet asset observations (Phase 5).

Shodan, Censys, FOFA, ZoomEye, Netlas, ONYPHE and Shodan InternetDB each
describe hosts and services in their own vocabulary. Their adapters translate
into two observation kinds, so the exposure profile can compare providers
without knowing any of them:

* ``asset.host``: what one provider says about an address as a whole
  (organisation, autonomous system, location, names, open ports).
* ``asset.service``: one port and transport on an address, as one provider saw
  it at one time (protocol, software, title, certificate, names).

The provider's own record stays in ``original`` and the raw response. Software
versions and vulnerability identifiers are what the provider inferred from
what it saw; they are recorded as reported, never as verified.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from omniosint.indicators.types import EntityType
from omniosint.net.http import HttpResponse
from omniosint.providers.base import Observation, RawPage, RelatedEntity
from omniosint.providers.common import compact, page_of, related_host
from omniosint.providers.errors import (
    ProviderAuthFailed,
    ProviderQuotaExceeded,
    ProviderRateLimited,
    ProviderRejectedInput,
    ProviderUnavailable,
)

HOST = "asset.host"
SERVICE = "asset.service"
EVENT = "asset.event"
SUBDOMAINS = "asset.subdomains"
# A domain searched and nothing found.
SEARCH = "asset.search"

TRANSPORTS = {"tcp", "udp", "sctp", "quic"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_TEXT = 300
MAX_ITEMS = 100

VULNERABILITY_NOTE = (
    "Reported by {provider} from the software it identified. Not verified: a version "
    "string does not prove that the host is vulnerable."
)


def redacted_page(response: HttpResponse, secret_params: Iterable[str]) -> RawPage:
    """The response as a raw page, with credential query parameters removed from
    its recorded URL (Shodan and FOFA take the key in the query string)."""
    page = page_of(response)
    hidden = {name.lower() for name in secret_params}
    if not page.source_url or not hidden:
        return page
    parts = urlsplit(page.source_url)
    query = [
        (key, "REDACTED" if key.lower() in hidden else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    url = urlunsplit(parts._replace(query=urlencode(query)))
    return RawPage(
        content=page.content,
        content_type=page.content_type,
        received_at=page.received_at,
        status_code=page.status_code,
        source_url=url,
    )


def ip_of(value: Any) -> str | None:
    """A public IP address in canonical text form, or ``None``."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(address)


def port_of(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def transport_of(value: Any) -> str | None:
    """``tcp``, ``udp``...; ``None`` when the provider does not say (never guessed)."""
    text = str(value or "").strip().lower()
    return text if text in TRANSPORTS else None


def mapping(value: Any) -> dict[str, Any]:
    """``value`` when it is an object, else an empty one."""
    return value if isinstance(value, dict) else {}


def dig(record: Any, path: str) -> Any:
    """``record[path]`` for a flat dotted key (``"fingerprint.sha256"``), else the
    nested value along the path; ``None`` when absent. Providers differ in which
    of the two shapes they return."""
    if not isinstance(record, Mapping):
        return None
    if path in record:
        return record[path]
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return None
        value = value[part]
    return value


def host_name_of(value: Any) -> str | None:
    """The host name in a provider's ``host`` value ("https://www.example.com:8443",
    "www.example.com:443"); ``None`` for addresses and anything unparsable."""
    text = str(value or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = f"//{text}"
    try:
        name = urlsplit(text).hostname
    except ValueError:
        return None
    if not name or ip_of(name):
        return None
    return name.rstrip(".").lower()


def text_of(value: Any, limit: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        value = next((item for item in value if item), None)
        if value is None:
            return None
    text = " ".join(str(value).split())
    return text[:limit] or None


def texts(values: Any) -> list[str]:
    """Distinct non-empty strings from a value that may be a string or a list."""
    if values is None:
        return []
    items = values if isinstance(values, list | tuple | set) else [values]
    result: list[str] = []
    for item in items:
        text = text_of(item)
        if text and text not in result:
            result.append(text)
    return result[:MAX_ITEMS]


def cves(values: Any) -> list[str]:
    """CVE identifiers among ``values`` (a list, or the keys of a mapping)."""
    if isinstance(values, Mapping):
        values = list(values)
    return sorted({item.upper() for item in texts(values) if _CVE.match(item)})


def when(value: Any) -> datetime | None:
    """A provider timestamp as an aware datetime (UTC when no zone is given)."""
    if value is None or value == "":
        return None
    if isinstance(value, int | float):
        try:
            return datetime.fromtimestamp(float(value), tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip().replace("Z", "+00:00")
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def asn_of(value: Any) -> str | None:
    text = str(value or "").strip().upper().removeprefix("ASN").removeprefix("AS").strip()
    return f"AS{int(text)}" if text.isdigit() and 0 < int(text) < 2**32 else None


def _names(related: list[RelatedEntity], names: Iterable[str], relation: str) -> None:
    for name in names:
        item = related_host(name, relation)
        if item is not None and item not in related:
            related.append(item)


def host_observation(
    *,
    provider: str,
    ip: str,
    organization: Any = None,
    isp: Any = None,
    asn: Any = None,
    country: Any = None,
    city: Any = None,
    hostnames: Any = None,
    domains: Any = None,
    ports: Any = None,
    os: Any = None,
    tags: Any = None,
    vulnerabilities: Any = None,
    updated_at: Any = None,
    source_url: str | None = None,
    raw_pointer: str | None = None,
    page: int = 1,
    original: Mapping[str, Any] | None = None,
    extra: Mapping[str, Any] | None = None,
) -> Observation:
    names, owned = texts(hostnames), texts(domains)
    reported = cves(vulnerabilities)
    seen = when(updated_at)
    number = asn_of(asn)
    open_ports = sorted({port for port in (port_of(item) for item in ports or []) if port})
    attributes = compact(
        {
            "provider": provider,
            "organization": text_of(organization),
            "isp": text_of(isp),
            "asn": number,
            "country": text_of(country),
            "city": text_of(city),
            "hostnames": names,
            "domains": owned,
            "ports": open_ports,
            "os": text_of(os),
            "tags": texts(tags),
            "reported_vulnerabilities": reported,
            "updated_at": seen.isoformat() if seen else None,
            **(extra or {}),
        }
    )
    if reported:
        attributes["vulnerability_note"] = VULNERABILITY_NOTE.format(provider=provider)
    if attributes.get("country") or attributes.get("city"):
        attributes["location_note"] = (
            f"{provider}'s estimate of where the address is used, not where a person or device is."
        )
    related: list[RelatedEntity] = []
    if number:
        related.append(RelatedEntity(type=EntityType.ASN, value=number, relation="announced_by"))
    _names(related, names, "named_by")
    _names(related, owned, "named_by")
    return Observation(
        kind=HOST,
        entity_type=EntityType.IP_ADDRESS,
        entity_value=ip,
        attributes=attributes,
        related=tuple(related),
        observed_at=seen,
        source_url=source_url,
        page=page,
        raw_pointer=raw_pointer,
        original=dict(original or {}),
    )


def service_observation(
    *,
    provider: str,
    ip: str,
    port: int,
    transport: Any = None,
    protocol: Any = None,
    product: Any = None,
    vendor: Any = None,
    version: Any = None,
    cpe: Any = None,
    title: Any = None,
    hostnames: Any = None,
    certificate_sha256: Any = None,
    vulnerabilities: Any = None,
    tags: Any = None,
    seen_at: Any = None,
    historical: bool = False,
    source_url: str | None = None,
    raw_pointer: str | None = None,
    page: int = 1,
    provider_object_id: str | None = None,
    original: Mapping[str, Any] | None = None,
    extra: Mapping[str, Any] | None = None,
    also_related: Iterable[RelatedEntity] = (),
) -> Observation:
    names = texts(hostnames)
    reported = cves(vulnerabilities)
    seen = when(seen_at)
    fingerprint = str(certificate_sha256 or "").replace(":", "").strip().lower() or None
    if fingerprint and not _SHA256.match(fingerprint):
        fingerprint = None
    attributes = compact(
        {
            "provider": provider,
            "port": port,
            "transport": transport_of(transport),
            "service": (text_of(protocol, 64) or "").lower() or None,
            "product": text_of(product, 120),
            "vendor": text_of(vendor, 120),
            "version": text_of(version, 64),
            "cpe": texts(cpe),
            "title": text_of(title),
            "hostnames": names,
            "certificate_sha256": fingerprint,
            "reported_vulnerabilities": reported,
            "tags": texts(tags),
            "seen_at": seen.isoformat() if seen else None,
            **(extra or {}),
        }
    )
    attributes["historical"] = historical
    if reported:
        attributes["vulnerability_note"] = VULNERABILITY_NOTE.format(provider=provider)
    related: list[RelatedEntity] = []
    if fingerprint:
        related.append(
            RelatedEntity(type=EntityType.CERTIFICATE, value=fingerprint, relation="presented")
        )
    _names(related, names, "served_name")
    for identifier in reported:
        related.append(
            RelatedEntity(
                type=EntityType.VULNERABILITY,
                value=identifier,
                relation="reported_vulnerability",
            )
        )
    related += [item for item in also_related if item not in related]
    return Observation(
        kind=SERVICE,
        entity_type=EntityType.IP_ADDRESS,
        entity_value=ip,
        attributes=attributes,
        related=tuple(related),
        observed_at=seen,
        source_url=source_url,
        page=page,
        raw_pointer=raw_pointer,
        provider_object_id=provider_object_id,
        original=dict(original or {}),
    )


def provider_message(response: HttpResponse) -> str | None:
    """The reason a provider gave in its JSON error body, if any (short)."""
    try:
        body = response.json()
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(body, Mapping):
        return None
    errors = body.get("errors")
    if isinstance(errors, list) and errors and isinstance(errors[0], Mapping):
        body = errors[0]  # AbuseIPDB: {"errors": [{"detail": ..., "status": ...}]}
    for key in ("error", "errmsg", "message", "detail", "text", "title"):
        value = body.get(key)
        if isinstance(value, Mapping):
            value = value.get("message") or value.get("reason")
        if isinstance(value, str) and value.strip():
            return text_of(value, 200)
    return None


def check_answer(
    response: HttpResponse,
    *,
    name: str,
    authenticated: bool,
    allow: Iterable[int] = (),
    rate_limited: Iterable[int] = (429,),
) -> None:
    """Raise the provider error an HTTP status means, with the provider's reason.

    Statuses in ``allow`` pass (a 404 that means "no record"). ``rate_limited``
    lists the statuses a provider documents for throttling (Censys uses 503).
    """
    status = response.status_code
    if 200 <= status < 300 or status in set(allow):
        return
    reason = provider_message(response)
    said = f": {reason}" if reason else ""
    retry_after = None
    value = response.headers.get("retry-after")
    if value is not None and value.strip().isdigit():
        retry_after = float(value.strip())
    if status in set(rate_limited):
        raise ProviderRateLimited(
            f"{name} asked to slow down (HTTP {status}){said}.", retry_after=retry_after
        )
    if status == 402:
        raise ProviderQuotaExceeded(f"{name}: the account's credits are used up{said}.")
    if status in (401, 403):
        if authenticated:
            raise ProviderAuthFailed(
                f"{name} refused the configured credentials (HTTP {status}){said}."
            )
        raise ProviderUnavailable(f"{name} refused the request (HTTP {status}){said}.")
    if status >= 500:
        raise ProviderUnavailable(
            f"{name} answered with a server error (HTTP {status}){said}.", retry_after=retry_after
        )
    raise ProviderRejectedInput(f"{name} rejected the request (HTTP {status}){said}.")


def from_rows(
    rows: Iterable[Mapping[str, Any]],
    *,
    provider: str,
    source_url: str | None,
    pointer: str,
    queried_domain: str | None = None,
    limit: int = 500,
) -> list[Observation]:
    """Observations from search-engine rows, each a dict with any of: ``ip``,
    ``port``, ``transport``, ``service``, ``product``, ``vendor``, ``version``,
    ``title``, ``host``, ``domain``, ``hostname``, ``country``, ``city``,
    ``asn``, ``organization``, ``seen_at``, ``cpe``, ``vulnerabilities``.

    One ``asset.service`` per row with an address and a port, and one
    ``asset.host`` per address (its fields from the first row that has them).
    Rows found by searching a domain also name that domain.
    """
    also: list[RelatedEntity] = []
    if queried_domain:
        typed = related_host(queried_domain, "found_for_domain")
        if typed is not None:
            also.append(typed)
    hosts: dict[str, dict[str, Any]] = {}
    services: list[Observation] = []
    for index, row in enumerate(rows):
        if len(services) >= limit:
            break
        ip = ip_of(row.get("ip"))
        port = port_of(row.get("port"))
        if ip is None:
            continue
        names = [
            name for name in (host_name_of(row.get("host")), *texts(row.get("hostname"))) if name
        ] + texts(row.get("domain"))
        summary = hosts.setdefault(ip, {"ports": set(), "names": []})
        for key in ("organization", "asn", "country", "city"):
            if row.get(key) and not summary.get(key):
                summary[key] = row.get(key)
        summary["names"] += [name for name in names if name not in summary["names"]]
        if port is None:
            continue
        summary["ports"].add(port)
        services.append(
            service_observation(
                provider=provider,
                ip=ip,
                port=port,
                transport=row.get("transport"),
                protocol=row.get("service"),
                product=row.get("product"),
                vendor=row.get("vendor"),
                version=row.get("version"),
                cpe=row.get("cpe"),
                title=row.get("title"),
                hostnames=names,
                certificate_sha256=row.get("certificate_sha256"),
                vulnerabilities=row.get("vulnerabilities"),
                seen_at=row.get("seen_at"),
                source_url=source_url,
                raw_pointer=f"{pointer}/{index}",
                original=compact({key: row.get(key) for key in ("ip", "port", "service")}),
                also_related=also,
            )
        )
    summaries = [
        host_observation(
            provider=provider,
            ip=ip,
            organization=summary.get("organization"),
            asn=summary.get("asn"),
            country=summary.get("country"),
            city=summary.get("city"),
            hostnames=summary["names"],
            ports=sorted(summary["ports"]),
            source_url=source_url,
            raw_pointer=pointer,
            extra={"found_for_domain": queried_domain} if queried_domain else None,
        )
        for ip, summary in hosts.items()
    ]
    return summaries + services


def no_record(
    *, provider: str, value: str, domain: bool, source_url: str | None, note: str | None = None
) -> Observation:
    """The provider answered and has nothing: recorded, so "nothing found" is
    evidence too, distinct from "not collected"."""
    if not domain:
        return host_observation(
            provider=provider,
            ip=ip_of(value) or value,
            source_url=source_url,
            raw_pointer="/pages/0",
            extra={"no_record": True, "note": note or f"{provider} has no record of this address."},
        )
    return Observation(
        kind=SEARCH,
        entity_type=EntityType.DOMAIN,
        entity_value=value,
        attributes={
            "provider": provider,
            "no_record": True,
            "note": note or f"{provider} has no record of hosts under this domain.",
        },
        source_url=source_url,
        raw_pointer="/pages/0",
    )
