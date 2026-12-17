"""Cloud attribution from the address ranges cloud operators publish (ADR-042).

Each operator below publishes, on its own site and without an account, the
address ranges its platform uses:

* Amazon Web Services: ``ip-ranges.json`` (``prefixes[]`` with ``ip_prefix``,
  ``region``, ``service``, ``network_border_group``; ``ipv6_prefixes[]`` with
  ``ipv6_prefix``);
* Google Cloud: ``cloud.json`` (``prefixes[]`` with ``ipv4Prefix`` or
  ``ipv6Prefix``, ``service``, ``scope``): the ranges customers' resources use,
  not every Google address;
* Oracle Cloud Infrastructure: ``public_ip_ranges.json`` (``regions[]`` with
  ``region`` and ``cidrs[]`` of ``cidr`` and ``tags``);
* Cloudflare: ``ips-v4`` and ``ips-v6``, one range per line;
* Fastly: ``public-ip-list`` (``addresses``, ``ipv6_addresses``);
* DigitalOcean: its geofeed (RFC 8805 CSV: prefix, country, region, city,
  postal code).

A lookup never contacts the address: the published list is downloaded (once
every few hours, shared by every lookup) and the address is matched against it
on this computer. A match is the operator's own statement that the address is
part of its platform; it says nothing about which customer uses the address,
and an address that is not listed may still be in that cloud (lists can lag,
and customers bring their own addresses). Microsoft Azure publishes its
ranges as a weekly file whose address changes each week, found only through
a download page; it is not read (docs/ARCHITECTURE.md, ADR-042).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, ClassVar

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.addresses import IPAddress, IPNetwork, classify_address
from omniosint.providers.assets import check_answer, mapping, text_of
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
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

KIND = "cloud.range"
REUSE_SECONDS = 6 * 3600
MAX_BYTES = 20 * 1024 * 1024
MAX_MATCHES = 20
NOT_CUSTOMER = (
    "The operator lists this address in its published ranges. That shows the address is "
    "part of its platform, not which customer uses it."
)
NOT_LISTED = (
    "Not in the ranges the operator publishes. That does not show the address is outside "
    "its platform: lists can lag, and customers can bring their own addresses."
)


@dataclass(frozen=True, slots=True)
class PublishedRange:
    network: IPNetwork
    details: dict[str, Any]
    pointer: str


def _network(value: Any) -> IPNetwork | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _document(pages: list[RawPage], name: str) -> dict[str, Any]:
    document = json_of(pages[0], name=name)
    if not isinstance(document, dict):
        raise ProviderMalformedResponse(f"The {name} range list is not a JSON object.")
    return document


def parse_aws(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    document = _document(pages, "AWS")
    found: list[PublishedRange] = []
    for field_name, key in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        entries = document.get(field_name)
        if not isinstance(entries, list):
            raise ProviderMalformedResponse(f"The AWS range list has no {field_name}.")
        for index, entry in enumerate(entries):
            item = mapping(entry)
            network = _network(item.get(key))
            if network is None:
                continue
            found.append(
                PublishedRange(
                    network,
                    compact(
                        {
                            "service": text_of(item.get("service"), 64),
                            "region": text_of(item.get("region"), 64),
                            "network_border_group": text_of(item.get("network_border_group"), 64),
                        }
                    ),
                    f"/pages/0/{field_name}/{index}",
                )
            )
    published = compact(
        {
            "sync_token": text_of(document.get("syncToken"), 64),
            "created": text_of(document.get("createDate"), 64),
        }
    )
    return found, published


def parse_google_cloud(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    document = _document(pages, "Google Cloud")
    entries = document.get("prefixes")
    if not isinstance(entries, list):
        raise ProviderMalformedResponse("The Google Cloud range list has no prefixes.")
    found = []
    for index, entry in enumerate(entries):
        item = mapping(entry)
        network = _network(item.get("ipv4Prefix") or item.get("ipv6Prefix"))
        if network is None:
            continue
        found.append(
            PublishedRange(
                network,
                compact(
                    {
                        "service": text_of(item.get("service"), 64),
                        "region": text_of(item.get("scope"), 64),
                    }
                ),
                f"/pages/0/prefixes/{index}",
            )
        )
    published = compact(
        {
            "sync_token": text_of(document.get("syncToken"), 64),
            "created": text_of(document.get("creationTime"), 64),
        }
    )
    return found, published


def parse_oracle(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    document = _document(pages, "Oracle Cloud")
    regions = document.get("regions")
    if not isinstance(regions, list):
        raise ProviderMalformedResponse("The Oracle Cloud range list has no regions.")
    found = []
    for region_index, region_entry in enumerate(regions):
        region = mapping(region_entry)
        cidrs = region.get("cidrs")
        for index, entry in enumerate(cidrs if isinstance(cidrs, list) else []):
            item = mapping(entry)
            network = _network(item.get("cidr"))
            if network is None:
                continue
            tags = item.get("tags")
            found.append(
                PublishedRange(
                    network,
                    compact(
                        {
                            "region": text_of(region.get("region"), 64),
                            "tags": [text_of(tag, 32) for tag in tags if isinstance(tag, str)]
                            if isinstance(tags, list)
                            else None,
                        }
                    ),
                    f"/pages/0/regions/{region_index}/cidrs/{index}",
                )
            )
    return found, compact({"updated": text_of(document.get("last_updated_timestamp"), 64)})


def _lines(pages: Iterable[RawPage]) -> list[tuple[int, int, str]]:
    found = []
    for page_index, page in enumerate(pages):
        try:
            text = page.content.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ProviderMalformedResponse("The range list is not UTF-8 text.") from error
        for line_index, line in enumerate(text.splitlines()):
            if line.strip() and not line.lstrip().startswith("#"):
                found.append((page_index, line_index, line.strip()))
    return found


def parse_cloudflare(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    found = []
    for page_index, line_index, line in _lines(pages):
        network = _network(line)
        if network is None:
            raise ProviderMalformedResponse(
                "The Cloudflare range list has a line that is not a range."
            )
        found.append(PublishedRange(network, {}, f"/pages/{page_index}/lines/{line_index}"))
    if not found:
        raise ProviderMalformedResponse("The Cloudflare range lists are empty.")
    return found, {}


def parse_fastly(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    document = _document(pages, "Fastly")
    found = []
    for field_name in ("addresses", "ipv6_addresses"):
        entries = document.get(field_name)
        if not isinstance(entries, list):
            raise ProviderMalformedResponse(f"The Fastly range list has no {field_name}.")
        for index, entry in enumerate(entries):
            network = _network(entry)
            if network is not None:
                found.append(PublishedRange(network, {}, f"/pages/0/{field_name}/{index}"))
    return found, {}


def parse_geofeed(pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
    """An RFC 8805 geofeed: ``prefix,country,region,city,postal``."""
    try:
        text = pages[0].content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ProviderMalformedResponse("The geofeed is not UTF-8 text.") from error
    found = []
    for index, row in enumerate(csv.reader(io.StringIO(text))):
        if not row or row[0].lstrip().startswith("#"):
            continue
        network = _network(row[0])
        if network is None:
            continue
        cells = [*row[1:5], "", "", "", ""][:4]
        found.append(
            PublishedRange(
                network,
                compact(
                    {
                        "country": text_of(cells[0], 8),
                        "region": text_of(cells[1], 16),
                        "city": text_of(cells[2], 64),
                    }
                ),
                f"/pages/0/rows/{index}",
            )
        )
    if not found:
        raise ProviderMalformedResponse("The geofeed lists no ranges.")
    return found, {}


LOOKUP_ACCEPTS = frozenset({IndicatorType.IPV4, IndicatorType.IPV6})


def _capability(provider_id: str, operator: str) -> Capability:
    return Capability(
        id=f"{provider_id}.address",
        name=f"In {operator}'s published ranges?",
        description=(
            f"Whether {operator} lists the address in the ranges it publishes for its "
            "platform, with the service and region it names. The address is not contacted."
        ),
        accepts=LOOKUP_ACCEPTS,
        cache_ttl_seconds=24 * 3600,
        timeout_seconds=60.0,
        max_pages=2,
    )


class PublishedRangesProvider(IntelligenceProvider):
    """Matches an address against one operator's published range list."""

    operator: ClassVar[str]
    urls: ClassVar[tuple[str, ...]]
    # Downloaded lists, by provider, shared by the lookups of this process.
    _lists: ClassVar[dict[str, tuple[float, tuple[RawPage, ...]]]] = {}

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        raise NotImplementedError

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        try:
            address = ipaddress.ip_address(indicator.value)
        except ValueError:
            return "Not an IP address."
        if not classify_address(address).is_public:
            return "Not a public Internet address; no cloud operator publishes it."
        return None

    async def _pages(self, context: CollectionContext) -> tuple[RawPage, ...]:
        key = self.metadata.id
        cached = PublishedRangesProvider._lists.get(key)
        if cached is not None and time.monotonic() - cached[0] < REUSE_SECONDS:
            return cached[1]
        pages = []
        for url in self.urls:
            response = await http_of(context).get(url, max_bytes=MAX_BYTES)
            check_answer(response, name=self.metadata.name, authenticated=False)
            pages.append(page_of(response))
        PublishedRangesProvider._lists[key] = (time.monotonic(), tuple(pages))
        return tuple(pages)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        return RawResult(pages=await self._pages(context))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        address: IPAddress = ipaddress.ip_address(indicator.value)
        ranges, published = self.parse(list(raw.pages))
        matches = sorted(
            (
                item
                for item in ranges
                if item.network.version == address.version and address in item.network
            ),
            key=lambda item: item.network.prefixlen,
            reverse=True,
        )
        related: list[RelatedEntity] = []
        attributes: dict[str, Any] = {
            "operator": self.operator,
            "listed": bool(matches),
            "ranges_published": len(ranges),
            **({"published": published} if published else {}),
        }
        if matches:
            attributes["note"] = NOT_CUSTOMER
            attributes["matches"] = [
                {"prefix": item.network.with_prefixlen, **item.details}
                for item in matches[:MAX_MATCHES]
            ]
            related.append(
                RelatedEntity(
                    type=EntityType.ORGANIZATION,
                    value=self.operator,
                    display=self.operator,
                    relation="cloud_range",
                )
            )
            related.append(
                RelatedEntity(
                    type=EntityType.NETWORK_PREFIX,
                    value=matches[0].network.with_prefixlen,
                    relation="within_network",
                )
            )
        else:
            attributes["note"] = NOT_LISTED
        return [
            Observation(
                kind=KIND,
                entity_type=EntityType.IP_ADDRESS,
                entity_value=address.compressed,
                attributes=attributes,
                related=tuple(related),
                source_url=raw.pages[0].source_url,
                raw_pointer=matches[0].pointer if matches else "/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            pages = await self._pages(context)
            ranges, _published = self.parse(list(pages))
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(
            status="ok", detail=f"{self.operator} publishes {len(ranges)} address ranges."
        )


def _metadata(
    provider_id: str, name: str, operator: str, capability: Capability, homepage: str, terms: str
) -> ProviderMetadata:
    return ProviderMetadata(
        id=provider_id,
        name=name,
        category="cloud",
        version="1.0",
        description=f"The address ranges {operator} publishes for its platform.",
        capabilities=(capability,),
        rate_limit=RateLimit(requests=2, per_seconds=1.0, burst=4),
        homepage_url=homepage,
        terms_note=terms,
        source_kind="dataset",
        verified_live=True,
    )


AWS = _capability("aws_ip_ranges", "Amazon Web Services")
GOOGLE_CLOUD = _capability("google_cloud_ip_ranges", "Google Cloud")
ORACLE_CLOUD = _capability("oracle_cloud_ip_ranges", "Oracle Cloud Infrastructure")
CLOUDFLARE = _capability("cloudflare_ip_ranges", "Cloudflare")
FASTLY = _capability("fastly_ip_ranges", "Fastly")
DIGITALOCEAN = _capability("digitalocean_ip_ranges", "DigitalOcean")


class AwsRangesProvider(PublishedRangesProvider):
    operator = "Amazon Web Services"
    urls = ("https://ip-ranges.amazonaws.com/ip-ranges.json",)

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_aws(pages)

    metadata = _metadata(
        "aws_ip_ranges",
        "AWS IP address ranges",
        operator,
        AWS,
        "https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html",
        "Published by Amazon Web Services for anyone to use.",
    )


class GoogleCloudRangesProvider(PublishedRangesProvider):
    operator = "Google Cloud"
    urls = ("https://www.gstatic.com/ipranges/cloud.json",)

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_google_cloud(pages)

    metadata = _metadata(
        "google_cloud_ip_ranges",
        "Google Cloud IP address ranges",
        operator,
        GOOGLE_CLOUD,
        "https://cloud.google.com/compute/docs/faq#find_ip_range",
        "Published by Google for anyone to use; it covers Google Cloud customers' ranges.",
    )


class OracleCloudRangesProvider(PublishedRangesProvider):
    operator = "Oracle Cloud Infrastructure"
    urls = ("https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",)

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_oracle(pages)

    metadata = _metadata(
        "oracle_cloud_ip_ranges",
        "Oracle Cloud IP address ranges",
        operator,
        ORACLE_CLOUD,
        "https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm",
        "Published by Oracle for anyone to use.",
    )


class CloudflareRangesProvider(PublishedRangesProvider):
    operator = "Cloudflare"
    urls = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_cloudflare(pages)

    metadata = _metadata(
        "cloudflare_ip_ranges",
        "Cloudflare IP address ranges",
        operator,
        CLOUDFLARE,
        "https://www.cloudflare.com/ips/",
        "Published by Cloudflare for anyone to use. A Cloudflare address usually fronts "
        "a site served from elsewhere.",
    )


class FastlyRangesProvider(PublishedRangesProvider):
    operator = "Fastly"
    urls = ("https://api.fastly.com/public-ip-list",)

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_fastly(pages)

    metadata = _metadata(
        "fastly_ip_ranges",
        "Fastly IP address ranges",
        operator,
        FASTLY,
        "https://www.fastly.com/documentation/reference/api/utils/public-ip-list/",
        "Published by Fastly without authentication. A Fastly address usually fronts a "
        "site served from elsewhere.",
    )


class DigitalOceanRangesProvider(PublishedRangesProvider):
    operator = "DigitalOcean"
    urls = ("https://www.digitalocean.com/geo/google.csv",)

    def parse(self, pages: list[RawPage]) -> tuple[list[PublishedRange], dict[str, Any]]:
        return parse_geofeed(pages)

    metadata = _metadata(
        "digitalocean_ip_ranges",
        "DigitalOcean geofeed",
        operator,
        DIGITALOCEAN,
        "https://docs.digitalocean.com/platform/",
        "DigitalOcean's RFC 8805 geofeed; the location is where DigitalOcean says the "
        "range is used, not where any device is.",
    )


CLOUD_PROVIDERS: tuple[type[PublishedRangesProvider], ...] = (
    AwsRangesProvider,
    GoogleCloudRangesProvider,
    OracleCloudRangesProvider,
    CloudflareRangesProvider,
    FastlyRangesProvider,
    DigitalOceanRangesProvider,
)
