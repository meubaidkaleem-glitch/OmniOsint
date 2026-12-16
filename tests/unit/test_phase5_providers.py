"""Phase 5 adapters: internet asset providers.

InternetDB is tested on answers recorded from the live service. The keyed
providers are tested on answers built from their documentation
(``tests/documented.py``): they show that each adapter reads the documented
shapes, handles the documented errors and never keeps a key, not that the
services answer this way.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.http import SafeHttpClient
from omniosint.providers import censys, fofa, internetdb, netlas, onyphe, shodan, zoomeye
from omniosint.providers.assets import HOST, SERVICE, check_answer, from_rows, redacted_page
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    IntelligenceProvider,
    Observation,
    RawResult,
)
from omniosint.providers.errors import (
    ProviderAuthFailed,
    ProviderNotConfigured,
    ProviderQuotaExceeded,
    ProviderRateLimited,
    ProviderRejectedInput,
)
from omniosint.providers.manager import ProviderManager
from tests import documented as docs
from tests.replay import indicator, replay_client


async def run(
    adapter: IntelligenceProvider,
    capability: Capability,
    value: str,
    *,
    client: SafeHttpClient,
    credentials: dict[str, str] | None = None,
    wanted: IndicatorType | None = None,
    options: dict[str, Any] | None = None,
) -> tuple[list[Observation], RawResult]:
    target = indicator(value, wanted)
    try:
        raw = await adapter.collect(
            target,
            CollectionContext(
                capability=capability,
                http=client,
                credentials=credentials or {},
                options=options or {},
            ),
        )
    finally:
        await client.aclose()
    observations, error, _capped = ProviderManager.normalize(adapter, target, capability, raw)
    assert error is None, error
    return observations, raw


def kinds(observations: list[Observation], kind: str) -> list[Observation]:
    return [item for item in observations if item.kind == kind]


def services(observations: list[Observation]) -> dict[int, Observation]:
    return {item.attributes["port"]: item for item in kinds(observations, SERVICE)}


def assert_key_never_kept(raw: RawResult, observations: list[Observation]) -> None:
    kept = json.dumps([page.source_url for page in raw.pages]) + json.dumps(
        [item.model_dump(mode="json") for item in observations]
    )
    assert docs.TEST_KEY not in kept
    for page in raw.pages:
        assert docs.TEST_KEY.encode() not in page.content


# ---------------------------------------------------------------- shared shape
def test_key_parameters_are_removed_from_kept_urls() -> None:
    from omniosint.net.http import HttpResponse

    response = HttpResponse(
        status_code=200,
        url=f"https://api.shodan.io/api-info?key={docs.TEST_KEY}&history=true",
        headers={},
        content=b"{}",
        content_type="application/json",
    )
    page = redacted_page(response, ("key",))
    assert docs.TEST_KEY not in (page.source_url or "")
    assert "key=REDACTED" in (page.source_url or "") and "history=true" in (page.source_url or "")


def test_rows_never_guess_the_transport_and_name_the_searched_domain() -> None:
    rows = [{"ip": docs.HOST_IP, "port": 53, "service": "dns", "host": "ns.example.com"}]
    observations = from_rows(
        rows, provider="Test", source_url=None, pointer="/x", queried_domain="example.com"
    )
    service = services(observations)[53]
    assert "transport" not in service.attributes, "UDP or TCP: not said, so not recorded"
    related = {(item.type, item.value, item.relation) for item in service.related}
    assert (EntityType.DOMAIN, "example.com", "found_for_domain") in related
    assert (EntityType.SUBDOMAIN, "ns.example.com", "served_name") in related
    [host] = kinds(observations, HOST)
    assert host.attributes["ports"] == [53]


def test_errors_keep_the_providers_reason() -> None:
    from omniosint.net.http import HttpResponse

    def answer(status: int, body: Any, headers: dict[str, str] | None = None) -> HttpResponse:
        return HttpResponse(
            status_code=status,
            url="https://example.invalid/",
            headers=headers or {},
            content=json.dumps(body).encode(),
            content_type="application/json",
        )

    with pytest.raises(ProviderAuthFailed, match="Invalid API key"):
        check_answer(answer(401, {"error": "Invalid API key"}), name="X", authenticated=True)
    with pytest.raises(ProviderQuotaExceeded):
        check_answer(answer(402, {"title": "Not enough coins"}), name="X", authenticated=True)
    with pytest.raises(ProviderRateLimited) as limited:
        check_answer(answer(429, {}, {"retry-after": "30"}), name="X", authenticated=True)
    assert limited.value.retry_after == 30.0
    with pytest.raises(ProviderRateLimited):
        check_answer(answer(503, {}), name="X", authenticated=True, rate_limited=(429, 503))
    with pytest.raises(ProviderRejectedInput, match="Invalid IP"):
        check_answer(answer(400, {"error": "Invalid IP"}), name="X", authenticated=True)


# ---------------------------------------------------------------- InternetDB (live recordings)
async def test_internetdb_summary_recorded_live() -> None:
    client, _ = replay_client("internetdb_8_8_8_8")
    observations, _raw = await run(
        internetdb.InternetDbProvider(), internetdb.HOST, "8.8.8.8", client=client
    )
    [host] = observations
    assert host.kind == HOST and host.entity_value == "8.8.8.8"
    assert host.attributes["ports"] == [53, 443] and "dns.google" in host.attributes["hostnames"]
    assert "TCP or UDP" in host.attributes["ports_note"]
    assert not kinds(observations, SERVICE), "ports without a transport are not services"
    assert internetdb.InternetDbProvider.metadata.upstream_sources == ("shodan",)


async def test_internetdb_no_information_is_a_record_of_nothing() -> None:
    client, _ = replay_client("internetdb_nothing")
    [host], _raw = await run(
        internetdb.InternetDbProvider(), internetdb.HOST, "192.0.2.1", client=client
    )
    assert host.attributes["no_record"] is True and "no information" in host.attributes["note"]


# ---------------------------------------------------------------- Shodan
SHODAN_KEYS = {shodan.KEY: docs.TEST_KEY}


async def test_shodan_host_services_and_reported_vulnerabilities() -> None:
    client, transport = docs.documented_client()
    observations, raw = await run(
        shodan.ShodanProvider(), shodan.HOST, docs.HOST_IP, client=client, credentials=SHODAN_KEYS
    )
    [host] = kinds(observations, HOST)
    assert host.attributes["organization"] == "Example Hosting"
    assert host.attributes["asn"] == "AS64500" and host.attributes["ports"] == [22, 443]
    found = services(observations)
    ssh, https = found[22], found[443]
    assert ssh.attributes["product"] == "OpenSSH" and ssh.attributes["version"] == "8.9p1"
    assert ssh.attributes["service"] == "ssh" and ssh.attributes["transport"] == "tcp"
    assert ssh.attributes["reported_vulnerabilities"] == ["CVE-2023-48795"]
    assert "Not verified" in ssh.attributes["vulnerability_note"]
    related = {(item.type, item.relation) for item in ssh.related}
    assert (EntityType.VULNERABILITY, "reported_vulnerability") in related
    assert https.attributes["title"] == "Example Domain"
    assert https.attributes["certificate_sha256"] == docs.CERT
    assert any(item.type is EntityType.CERTIFICATE for item in https.related)
    assert_key_never_kept(raw, observations)
    assert transport.requests[0].url.params["key"] == docs.TEST_KEY


async def test_shodan_history_marks_older_banners() -> None:
    client, _ = docs.documented_client()
    observations, _raw = await run(
        shodan.ShodanProvider(),
        shodan.HOST_HISTORY,
        docs.HOST_IP,
        client=client,
        credentials=SHODAN_KEYS,
    )
    by_version = {
        (item.attributes["port"], item.attributes.get("version")): item
        for item in kinds(observations, SERVICE)
    }
    assert by_version[(22, "8.9p1")].attributes["historical"] is False
    assert by_version[(22, "7.4")].attributes["historical"] is True
    # Its only banner, but the port is no longer in the host's port list.
    assert by_version[(8080, None)].attributes["historical"] is True


async def test_shodan_errors_and_absence() -> None:
    client, _ = docs.documented_client()
    [nothing], _ = await run(
        shodan.ShodanProvider(), shodan.HOST, docs.EMPTY_IP, client=client, credentials=SHODAN_KEYS
    )
    assert nothing.attributes["no_record"] and "No information" in nothing.attributes["note"]
    client, _ = docs.documented_client()
    with pytest.raises(ProviderAuthFailed, match="Invalid API key"):
        await run(
            shodan.ShodanProvider(),
            shodan.HOST,
            docs.HOST_IP,
            client=client,
            credentials={shodan.KEY: "wrong"},
        )
    client, _ = docs.documented_client()
    with pytest.raises(ProviderNotConfigured):
        await run(shodan.ShodanProvider(), shodan.HOST, docs.HOST_IP, client=client)


async def test_shodan_domain_subdomains_and_addresses() -> None:
    client, _ = docs.documented_client()
    [record], raw = await run(
        shodan.ShodanProvider(), shodan.DOMAIN, docs.DOMAIN, client=client, credentials=SHODAN_KEYS
    )
    assert record.kind == "asset.subdomains" and record.entity_value == docs.DOMAIN
    assert record.attributes["subdomains"] == ["www", "mail"]
    related = {(item.type, item.value) for item in record.related}
    assert (EntityType.SUBDOMAIN, "www.example.com") in related
    assert (EntityType.IP_ADDRESS, docs.HOST_IP) in related
    assert_key_never_kept(raw, [record])


async def test_shodan_quota() -> None:
    client, _ = docs.documented_client()
    try:
        health = await shodan.ShodanProvider().health_check(
            CollectionContext(capability=shodan.HOST, http=client, credentials=SHODAN_KEYS)
        )
    finally:
        await client.aclose()
    assert health.status == "ok" and health.quota is not None
    assert (health.quota.plan, health.quota.remaining, health.quota.limit) == ("dev", 87.0, 100.0)


# ---------------------------------------------------------------- Censys
CENSYS_KEYS = {censys.TOKEN: docs.TEST_KEY}


async def test_censys_host() -> None:
    client, transport = docs.documented_client()
    observations, _raw = await run(
        censys.CensysProvider(), censys.HOST, docs.HOST_IP, client=client, credentials=CENSYS_KEYS
    )
    [host] = kinds(observations, HOST)
    assert host.attributes["asn"] == "AS64500" and host.attributes["organization"] == "EXAMPLE-AS"
    assert set(host.attributes["hostnames"]) == {"www.example.com", "host.example.net"}
    https = services(observations)[443]
    assert (https.attributes["vendor"], https.attributes["product"]) == ("F5", "nginx")
    assert https.attributes["certificate_sha256"] == docs.CERT
    assert https.attributes["seen_at"].startswith("2026-12-01T08:00")
    request = transport.requests[0]
    assert request.headers["authorization"] == f"Bearer {docs.TEST_KEY}"
    assert "x-organization-id" not in request.headers


async def test_censys_organisation_history_and_errors() -> None:
    client, transport = docs.documented_client()
    events, _raw = await run(
        censys.CensysProvider(),
        censys.HOST_HISTORY,
        docs.HOST_IP,
        client=client,
        credentials={**CENSYS_KEYS, censys.ORGANIZATION: "00000000-0000-0000-0000-000000000001"},
    )
    assert [item.attributes["events"] for item in events] == [
        ["service_scanned"],
        ["reverse_dns_resolved"],
    ]
    request = transport.requests[0]
    assert request.headers["x-organization-id"].endswith("0001")
    assert request.url.params["start_time"] > request.url.params["end_time"]

    client, _ = docs.documented_client()
    [nothing], _ = await run(
        censys.CensysProvider(), censys.HOST, docs.EMPTY_IP, client=client, credentials=CENSYS_KEYS
    )
    assert nothing.attributes["no_record"]

    for status, error in ((503, ProviderRateLimited), (422, ProviderRejectedInput)):
        routes = {
            ("api.platform.censys.io", f"/v3/global/asset/host/{docs.HOST_IP}"): (
                status,
                {"title": "Unprocessable Entity", "detail": "Missing Organization ID"},
            )
        }
        client, _ = docs.documented_client(routes)
        with pytest.raises(error) as raised:
            await run(
                censys.CensysProvider(),
                censys.HOST,
                docs.HOST_IP,
                client=client,
                credentials=CENSYS_KEYS,
            )
        if status == 422:
            assert censys.ORGANIZATION in raised.value.message


async def test_censys_credits() -> None:
    client, _ = docs.documented_client()
    try:
        health = await censys.CensysProvider().health_check(
            CollectionContext(capability=censys.HOST, http=client, credentials=CENSYS_KEYS)
        )
    finally:
        await client.aclose()
    assert health.status == "ok" and health.quota is not None
    assert (health.quota.remaining, health.quota.unit) == (97.0, "credits")


# ---------------------------------------------------------------- FOFA
FOFA_KEYS = {fofa.KEY: docs.TEST_KEY}


async def test_fofa_by_address_and_domain() -> None:
    client, transport = docs.documented_client()
    observations, raw = await run(
        fofa.FofaProvider(), fofa.BY_IP, docs.HOST_IP, client=client, credentials=FOFA_KEYS
    )
    request = transport.requests[0]
    assert base64.b64decode(request.url.params["qbase64"]).decode() == f'ip="{docs.HOST_IP}"'
    assert request.url.params["fields"] == ",".join(docs.FOFA_FIELDS)
    found = services(observations)
    assert set(found) == {22, 443} and found[443].attributes["service"] == "https"
    assert "www.example.com" in found[443].attributes["hostnames"]
    [host] = kinds(observations, HOST)
    assert host.attributes["asn"] == "AS64500"
    assert_key_never_kept(raw, observations)

    client, _ = docs.documented_client()
    observations, _ = await run(
        fofa.FofaProvider(), fofa.BY_DOMAIN, docs.DOMAIN, client=client, credentials=FOFA_KEYS
    )
    addresses = {item.entity_value for item in kinds(observations, SERVICE)}
    assert addresses == {docs.HOST_IP, docs.OTHER_IP}
    for item in kinds(observations, SERVICE):
        assert (EntityType.DOMAIN, docs.DOMAIN) in {(rel.type, rel.value) for rel in item.related}


async def test_fofa_error_and_nothing() -> None:
    routes = {("fofa.info", "/api/v1/search/all"): (200, docs.FOFA_ERROR)}
    client, _ = docs.documented_client(routes)
    with pytest.raises(ProviderRejectedInput, match="Account Invalid"):
        await run(
            fofa.FofaProvider(), fofa.BY_IP, docs.HOST_IP, client=client, credentials=FOFA_KEYS
        )
    client, _ = docs.documented_client()
    [nothing], _ = await run(
        fofa.FofaProvider(), fofa.BY_IP, docs.EMPTY_IP, client=client, credentials=FOFA_KEYS
    )
    assert nothing.attributes["no_record"]


# ---------------------------------------------------------------- ZoomEye
ZOOMEYE_KEYS = {zoomeye.KEY: docs.TEST_KEY}


async def test_zoomeye_search_and_points() -> None:
    client, transport = docs.documented_client()
    observations, _raw = await run(
        zoomeye.ZoomEyeProvider(),
        zoomeye.BY_IP,
        docs.HOST_IP,
        client=client,
        credentials=ZOOMEYE_KEYS,
    )
    request = transport.requests[0]
    assert request.method == "POST" and request.headers["api-key"] == docs.TEST_KEY
    body = json.loads(request.content)
    assert base64.b64decode(body["qbase64"]).decode() == f'ip="{docs.HOST_IP}"'
    https = services(observations)[443]
    assert (https.attributes["product"], https.attributes["version"]) == ("nginx", "1.24.0")
    assert https.attributes["title"] == "Example Domain"
    [host] = kinds(observations, HOST)
    assert host.attributes["organization"] == "Example Hosting"
    assert host.attributes["country"] == "Netherlands"

    client, _ = docs.documented_client()
    try:
        health = await zoomeye.ZoomEyeProvider().health_check(
            CollectionContext(capability=zoomeye.BY_IP, http=client, credentials=ZOOMEYE_KEYS)
        )
    finally:
        await client.aclose()
    assert health.quota is not None and (health.quota.plan, health.quota.remaining) == (
        "Free",
        2000.0,
    )

    routes = {("api.zoomeye.ai", "/v2/search"): (200, docs.ZOOMEYE_ERROR)}
    client, _ = docs.documented_client(routes)
    with pytest.raises(ProviderRejectedInput, match="60001"):
        await run(
            zoomeye.ZoomEyeProvider(),
            zoomeye.BY_IP,
            docs.HOST_IP,
            client=client,
            credentials=ZOOMEYE_KEYS,
        )


# ---------------------------------------------------------------- Netlas
NETLAS_KEYS = {netlas.KEY: docs.TEST_KEY}


async def test_netlas_host_and_limits() -> None:
    client, transport = docs.documented_client()
    observations, _raw = await run(
        netlas.NetlasProvider(), netlas.HOST, docs.HOST_IP, client=client, credentials=NETLAS_KEYS
    )
    assert transport.requests[0].headers["authorization"] == f"Bearer {docs.TEST_KEY}"
    found = services(observations)
    assert found[443].attributes["transport"] == "tcp"
    assert found[443].attributes["software"] == ["nginx 1.24.0"]
    assert "software" not in found[22].attributes
    [host] = kinds(observations, HOST)
    assert host.attributes["asn"] == "AS64500" and host.attributes["country"] == "NL"

    path = ("app.netlas.io", f"/api/host/{docs.HOST_IP}/")
    for answer, error in (
        ((402, docs.NETLAS_NO_COINS), ProviderQuotaExceeded),
        ((429, {"detail": "Request throttled"}, {"retry-after": "30"}), ProviderRateLimited),
    ):
        client, _ = docs.documented_client({path: answer})
        with pytest.raises(error):
            await run(
                netlas.NetlasProvider(),
                netlas.HOST,
                docs.HOST_IP,
                client=client,
                credentials=NETLAS_KEYS,
            )


# ---------------------------------------------------------------- ONYPHE
ONYPHE_KEYS = {onyphe.KEY: docs.TEST_KEY}


async def test_onyphe_summary() -> None:
    client, transport = docs.documented_client()
    observations, _raw = await run(
        onyphe.OnypheProvider(),
        onyphe.SUMMARY_IP,
        docs.HOST_IP,
        client=client,
        credentials=ONYPHE_KEYS,
    )
    assert transport.requests[0].headers["authorization"] == f"bearer {docs.TEST_KEY}"
    https = services(observations)[443]
    assert https.attributes["vendor"] == "F5 Networks" and https.attributes["version"] == "1.24.0"
    assert https.attributes["certificate_sha256"] == docs.CERT
    assert https.attributes["title"] == "Example Domain"
    located = [item for item in kinds(observations, HOST) if item.attributes.get("city")]
    assert located and located[0].attributes["city"] == "Amsterdam"

    client, _ = docs.documented_client()
    [nothing], _ = await run(
        onyphe.OnypheProvider(),
        onyphe.SUMMARY_IP,
        docs.EMPTY_IP,
        client=client,
        credentials=ONYPHE_KEYS,
    )
    assert nothing.attributes["no_record"] and "30 days" in nothing.attributes["note"]

    routes = {("www.onyphe.io", f"/api/v2/summary/ip/{docs.HOST_IP}"): (200, docs.ONYPHE_ERROR)}
    client, _ = docs.documented_client(routes)
    with pytest.raises(ProviderRejectedInput, match="Invalid query"):
        await run(
            onyphe.OnypheProvider(),
            onyphe.SUMMARY_IP,
            docs.HOST_IP,
            client=client,
            credentials=ONYPHE_KEYS,
        )


# ---------------------------------------------------------------- across adapters
KEYED = [
    (shodan.ShodanProvider(), shodan.KEY),
    (censys.CensysProvider(), censys.TOKEN),
    (fofa.FofaProvider(), fofa.KEY),
    (zoomeye.ZoomEyeProvider(), zoomeye.KEY),
    (netlas.NetlasProvider(), netlas.KEY),
    (onyphe.OnypheProvider(), onyphe.KEY),
]


@pytest.mark.parametrize(("adapter", "key"), KEYED)
def test_keyed_adapters_say_they_were_not_verified_live(
    adapter: IntelligenceProvider, key: str
) -> None:
    metadata = adapter.metadata
    assert metadata.verified_live is False and "not verified" in (metadata.terms_note or "")
    assert metadata.credential_names[0] == key and dict(metadata.credential_help)[key]
    assert metadata.category == "internet_assets"


@pytest.mark.parametrize(("adapter", "_key"), KEYED)
async def test_keyed_adapters_refuse_to_run_without_a_key(
    adapter: IntelligenceProvider, _key: str
) -> None:
    client = SafeHttpClient(transport=httpx.MockTransport(lambda request: httpx.Response(500)))
    capability = adapter.metadata.capabilities[0]
    target = indicator(docs.HOST_IP)
    try:
        with pytest.raises(ProviderNotConfigured):
            await adapter.collect(target, CollectionContext(capability=capability, http=client))
    finally:
        await client.aclose()


@pytest.mark.parametrize(
    "adapter",
    [internetdb.InternetDbProvider(), *(item for item, _ in KEYED)],
)
def test_private_addresses_are_never_sent(adapter: IntelligenceProvider) -> None:
    private = indicator("10.1.2.3")
    for capability in adapter.metadata.capabilities:
        if private.type in capability.accepts:
            assert adapter.not_applicable(private, capability)
