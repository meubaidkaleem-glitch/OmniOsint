"""Phase 8: network contexts and cloud attribution.

The cloud adapters are tested on range lists recorded from the operators' own
sites (``tests/fixtures/providers/cloud_*``, trimmed to the entries around the
address looked up).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest

from omniosint.evidence.entities import canonical_value
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net import context
from omniosint.providers import cloud
from omniosint.providers.base import Capability, IntelligenceProvider
from tests.replay import indicator, replay_client
from tests.unit.test_phase5_providers import run

SCOPE = uuid.UUID("01900000-0000-7000-8000-000000000001")
OTHER = uuid.UUID("01900000-0000-7000-8000-000000000002")


@pytest.fixture(autouse=True)
def _fresh_lists() -> Iterator[None]:
    cloud.PublishedRangesProvider._lists.clear()
    yield
    cloud.PublishedRangesProvider._lists.clear()


# ---------------------------------------------------------------- network contexts
def test_private_addresses_are_keyed_by_their_network_public_ones_are_not() -> None:
    here, there = context.context_for_scope(SCOPE), context.context_for_scope(OTHER)
    a = canonical_value(EntityType.IP_ADDRESS, f"192.168.1.1@{here}")
    b = canonical_value(EntityType.IP_ADDRESS, f"192.168.1.1@{there}")
    assert a[0] != b[0]
    assert a[0] == f"192.168.1.1@{here}"
    assert a[1] == "192.168.1.1"
    # The same address typed into a search names no particular network.
    assert canonical_value(EntityType.IP_ADDRESS, "192.168.1.1")[0] == "192.168.1.1"
    # A public address is one host for everyone, wherever it was seen from.
    assert canonical_value(EntityType.IP_ADDRESS, f"8.8.8.8@{here}")[0] == "8.8.8.8"
    assert canonical_value(EntityType.NETWORK_PREFIX, f"10.0.0.7/24@{here}")[0] == (
        f"10.0.0.0/24@{here}"
    )
    assert canonical_value(EntityType.NETWORK_PREFIX, f"8.8.8.0/24@{here}")[0] == "8.8.8.0/24"


def test_devices_exist_only_inside_a_network() -> None:
    here = context.context_for_scope(SCOPE)
    key, display = canonical_value(EntityType.SWITCH, f"mac:00:11:22:AA:BB:CC@{here}")
    assert key == f"mac:00:11:22:aa:bb:cc@{here}"
    assert display == "00:11:22:AA:BB:CC"
    with pytest.raises(ValueError, match="network context"):
        canonical_value(EntityType.ROUTER, "name:core-1")
    with pytest.raises(ValueError, match="kind:value"):
        canonical_value(EntityType.ROUTER, f"core-1@{here}")


def test_zones_separate_the_internet_from_each_internal_network() -> None:
    here = context.context_for_scope(SCOPE)
    assert context.zone_of("ip_address", "8.8.8.8") == context.INTERNET
    assert context.zone_of("ip_address", "10.0.0.1") == context.UNPLACED
    assert context.zone_of("ip_address", f"10.0.0.1@{here}") == context.Zone("internal", here)
    assert context.zone_of("network_prefix", "100.64.0.0/10") == context.UNPLACED
    assert context.zone_of("domain", "example.com") == context.INTERNET
    assert context.zone_of("switch", f"name:sw1@{here}") == context.Zone("internal", here)
    assert context.zone_of("email", "a@example.com") is None
    assert context.scope_of_context(here) == SCOPE
    assert context.scope_of_context("scope:nonsense") is None
    assert str(context.address_of(f"10.0.0.1@{here}")) == "10.0.0.1"
    # Text that merely contains "@" is not a context.
    assert context.split_key("user@example.com") == ("user@example.com", None)


# ---------------------------------------------------------------- cloud ranges (recorded)
CASES: list[tuple[type[IntelligenceProvider], Capability, str, str, str, dict[str, str]]] = [
    (
        cloud.AwsRangesProvider,
        cloud.AWS,
        "cloud_aws_3_5_140_10",
        "3.5.140.10",
        "3.5.140.0/22",
        {"service": "S3", "region": "ap-northeast-2"},
    ),
    (
        cloud.GoogleCloudRangesProvider,
        cloud.GOOGLE_CLOUD,
        "cloud_google_34_35_1_1",
        "34.35.1.1",
        "34.35.0.0/16",
        {"service": "Google Cloud", "region": "africa-south1"},
    ),
    (
        cloud.OracleCloudRangesProvider,
        cloud.ORACLE_CLOUD,
        "cloud_oracle_40_233_0_5",
        "40.233.0.5",
        "40.233.0.0/19",
        {"region": "mx-monterrey-1"},
    ),
    (
        cloud.CloudflareRangesProvider,
        cloud.CLOUDFLARE,
        "cloud_cloudflare_104_16_1_1",
        "104.16.1.1",
        "104.16.0.0/13",
        {},
    ),
    (
        cloud.FastlyRangesProvider,
        cloud.FASTLY,
        "cloud_fastly_151_101_1_1",
        "151.101.1.1",
        "151.101.0.0/16",
        {},
    ),
    (
        cloud.DigitalOceanRangesProvider,
        cloud.DIGITALOCEAN,
        "cloud_digitalocean_24_144_64_5",
        "24.144.64.5",
        "24.144.64.0/22",
        {"country": "US", "city": "North Bergen"},
    ),
]


@pytest.mark.parametrize(
    ("adapter", "capability", "cassette", "address", "prefix", "details"), CASES
)
async def test_published_range_attributes_the_operator_not_a_customer(
    adapter: type[IntelligenceProvider],
    capability: Capability,
    cassette: str,
    address: str,
    prefix: str,
    details: dict[str, str],
) -> None:
    client, _ = replay_client(cassette)
    [record], raw = await run(adapter(), capability, address, client=client)
    assert record.kind == cloud.KIND
    assert record.entity_value == address
    attributes = record.attributes
    assert attributes["listed"] is True
    assert attributes["operator"] == adapter.operator  # type: ignore[attr-defined]
    assert attributes["note"] == cloud.NOT_CUSTOMER
    matched = [item for item in attributes["matches"] if item["prefix"] == prefix]
    assert matched
    assert any(all(item.get(k) == v for k, v in details.items()) for item in matched)
    relations = {(item.relation, item.type, item.value) for item in record.related}
    assert ("cloud_range", EntityType.ORGANIZATION, adapter.operator) in relations  # type: ignore[attr-defined]
    assert ("within_network", EntityType.NETWORK_PREFIX, prefix) in relations
    assert record.raw_pointer is not None and record.raw_pointer.startswith("/pages/")
    assert all(page.status_code == 200 for page in raw.pages)


async def test_an_unlisted_address_is_not_called_outside_the_cloud() -> None:
    client, _ = replay_client("cloud_aws_3_5_140_10")
    [record], _raw = await run(cloud.AwsRangesProvider(), cloud.AWS, "8.8.8.8", client=client)
    assert record.attributes["listed"] is False
    assert record.attributes["note"] == cloud.NOT_LISTED
    assert record.related == ()


async def test_aws_lists_every_service_that_claims_the_range() -> None:
    client, _ = replay_client("cloud_aws_3_5_140_10")
    [record], _raw = await run(cloud.AwsRangesProvider(), cloud.AWS, "3.5.140.10", client=client)
    services = {item["service"] for item in record.attributes["matches"]}
    assert {"AMAZON", "S3"} <= services
    assert record.attributes["published"]["sync_token"]


def test_private_addresses_are_never_sent_to_a_range_lookup() -> None:
    adapter = cloud.AwsRangesProvider()
    for value in ("10.1.2.3", "192.168.0.1", "fd00::1", "100.64.0.1"):
        reason = adapter.not_applicable(indicator(value, None), cloud.AWS)
        assert reason is not None and "not a public" in reason.lower()
    assert adapter.not_applicable(indicator("3.5.140.10", None), cloud.AWS) is None
    assert cloud.AWS.accepts == frozenset({IndicatorType.IPV4, IndicatorType.IPV6})
    assert not cloud.AWS.active


def test_every_cloud_adapter_is_a_keyless_lookup_verified_live() -> None:
    for adapter in cloud.CLOUD_PROVIDERS:
        metadata = adapter.metadata
        assert metadata.category == "cloud"
        assert metadata.verified_live
        assert not metadata.requires_credentials
        assert all(not item.active for item in metadata.capabilities)
