"""The Phase 4 adapters, run on exchanges recorded from the live services.

Each test replays a cassette from tests/fixtures/providers through the
adapter's own collect() and normalize(), as the provider manager would, so
both the requests the adapter makes and how it reads the real answers are
checked. Re-record with scripts/dev/record_fixtures.py when a service changes.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from omniosint.core.config import DnsSettings
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.intelligence import inference
from omniosint.net.http import SafeHttpClient
from omniosint.providers import ct, dns, phone, profiles, rdap, ripestat, wayback
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    IntelligenceProvider,
    Observation,
)
from omniosint.providers.errors import (
    ProviderMalformedResponse,
    ProviderRateLimited,
    ProviderUnavailable,
)
from omniosint.providers.manager import ProviderManager
from tests.replay import indicator, replay_client

DOH = "https://dns.google/dns-query"


async def run(
    adapter: IntelligenceProvider,
    capability: Capability | None,
    text: str,
    *cassettes: str,
    wanted: IndicatorType | None = None,
) -> list[Observation]:
    capability = capability or adapter.metadata.capabilities[0]
    client, _transport = replay_client(*cassettes)
    target = indicator(text, wanted)
    assert adapter.not_applicable(target, capability) is None
    try:
        raw = await adapter.collect(target, CollectionContext(capability=capability, http=client))
    finally:
        await client.aclose()
    observations, error, _capped = ProviderManager.normalize(adapter, target, capability, raw)
    assert error is None, error and error.message
    assert observations is not None
    return list(observations)


def by_kind(observations: list[Observation]) -> dict[str, Observation]:
    return {item.kind: item for item in observations}


def related(item: Observation, relation: str) -> set[str]:
    return {link.value for link in item.related if link.relation == relation}


# ---------------------------------------------------------------- DNS
async def test_dns_records_of_a_domain() -> None:
    found = by_kind(
        await run(
            dns.DnsProvider(doh_url=DOH), dns.RECORDS, "example.com", "dns_records_example_com"
        )
    )
    assert set(found) == {f"dns.{kind.lower()}" for kind in dns.RECORD_TYPES}
    a_records = found["dns.a"].attributes["records"]
    assert a_records and related(found["dns.a"], "resolves_to") == set(a_records)
    assert found["dns.mx"].attributes["records"] == [{"preference": 0, "exchange": "."}]
    assert "v=spf1 -all" in found["dns.txt"].attributes["records"]
    assert found["dns.cname"].attributes["status"] == "no_records"
    assert all(item.entity_type is EntityType.DOMAIN for item in found.values())


async def test_dns_follows_an_alias() -> None:
    found = by_kind(
        await run(
            dns.DnsProvider(doh_url=DOH),
            dns.RECORDS,
            "www.github.com",
            "dns_records_www_github_com",
        )
    )
    a_record = found["dns.a"]
    assert a_record.entity_type is EntityType.SUBDOMAIN
    assert a_record.attributes["cname_chain"] == ["github.com"]
    assert related(a_record, "alias_of") == {"github.com"}
    assert found["dns.cname"].attributes["records"] == ["github.com"]


async def test_a_name_that_does_not_exist() -> None:
    observations = await run(
        dns.DnsProvider(doh_url=DOH),
        dns.RECORDS,
        "omniosint-nonexistent-4f9c2a.com",
        "dns_records_nxdomain",
    )
    assert [item.kind for item in observations] == ["dns.nxdomain"]


async def test_reverse_dns() -> None:
    [ptr] = await run(dns.DnsProvider(doh_url=DOH), dns.REVERSE, "8.8.8.8", "dns_reverse_8_8_8_8")
    assert ptr.kind == "dns.ptr" and ptr.attributes["names"] == ["dns.google"]
    assert related(ptr, "reverse_dns") == {"dns.google"}


async def test_email_security_of_a_domain_that_sends_no_mail() -> None:
    found = by_kind(
        await run(
            dns.DnsProvider(doh_url=DOH), dns.EMAIL_SECURITY, "example.com", "dns_email_example_com"
        )
    )
    assert found["email.mx"].attributes["null_mx"] is True
    assert found["email.spf"].attributes["all"] == "-all"
    dmarc = found["email.dmarc"].attributes
    assert dmarc["status"] == "found" and dmarc["policy"] == "reject"
    selectors = found["email.dkim_selectors"].attributes
    # example.com answers every selector with an empty, revoked key.
    assert not selectors.get("found") and set(selectors["revoked"]) == set(selectors["checked"])


async def test_email_security_of_an_address() -> None:
    observations = await run(
        dns.DnsProvider(doh_url=DOH),
        dns.EMAIL_SECURITY,
        "postmaster@gmail.com",
        "dns_email_gmail_com",
    )
    found = by_kind(observations)
    assert all(item.entity_value == "gmail.com" for item in observations)
    hosts = related(found["email.mx"], "mail_exchanger")
    assert hosts and all(host.endswith("google.com") for host in hosts)
    assert set(inference.providers_of(hosts, inference.MAIL_PROVIDERS)) == {
        "Google (Gmail or Google Workspace)"
    }
    assert found["email.dmarc"].attributes["policy"] == "none"
    assert found["email.dmarc"].attributes["subdomain_policy"] == "quarantine"
    assert found["email.mta_sts"].attributes["status"] == "found"
    assert found["email.tls_rpt"].attributes["status"] == "found"
    assert "DKIM" in found["email.dkim_selectors"].attributes["note"]


def test_spf_and_dkim_records_are_read() -> None:
    parsed = dns.parse_spf(
        "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net mx redirect=x.example ~all"
    )
    assert parsed["all"] == "~all" and parsed["includes"] == ["_spf.example.net"]
    assert parsed["redirect"] == "x.example" and parsed["dns_lookups"] == 3
    assert dns.parse_spf("v=spf1 -all")["dns_lookups"] == 0
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    tags = dns.parse_tags(f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}")
    assert dns.dkim_key_bits(tags) == 2048
    assert dns.dkim_key_bits(dns.parse_tags("v=DKIM1; p=")) is None


def test_dns_settings_are_checked() -> None:
    assert DnsSettings(resolvers=["192.0.2.53", "2001:db8::53"]).resolvers
    with pytest.raises(ValueError, match="not an IP address"):
        DnsSettings(resolvers=["dns.example"])
    with pytest.raises(ValueError, match="https"):
        DnsSettings(doh_url="http://dns.example/dns-query")


def test_private_and_non_public_targets_are_not_sent_anywhere() -> None:
    provider = dns.DnsProvider()
    assert provider.not_applicable(indicator("10.1.2.3"), dns.REVERSE)
    assert provider.not_applicable(indicator("intranet.local"), dns.RECORDS)
    assert rdap.RdapProvider().not_applicable(indicator("192.168.0.1"), rdap.NETWORK)
    assert ripestat.RipeStatProvider().not_applicable(indicator("2001:db8::1"), ripestat.ROUTING)
    assert provider.not_applicable(indicator("8.8.8.8"), dns.REVERSE) is None


# ---------------------------------------------------------------- RDAP
async def test_rdap_domain_with_the_registrar_referral() -> None:
    [domain] = await run(
        rdap.RdapProvider(), rdap.DOMAIN, "github.com", "rdap_bootstrap", "rdap_domain_github_com"
    )
    values = domain.attributes
    assert domain.kind == "rdap.domain" and values["domain"] == "github.com"
    assert values["registrar"]["iana_id"] == "292"
    assert "markmonitor" in values["registrar"]["name"].lower()
    assert values["registered"].startswith("2007-10-09")
    assert values["registrar_server"], "the registrar's own RDAP answer was fetched"
    assert related(domain, "nameserver")


async def test_rdap_domain_not_registered() -> None:
    [missing] = await run(
        rdap.RdapProvider(),
        rdap.DOMAIN,
        "omniosint-nonexistent-4f9c2a.com",
        "rdap_bootstrap",
        "rdap_domain_not_found",
    )
    assert missing.kind == "rdap.not_found" and "not registered" in missing.attributes["meaning"]


async def test_rdap_network_and_autonomous_system() -> None:
    [google] = await run(
        rdap.RdapProvider(), rdap.NETWORK, "8.8.8.8", "rdap_bootstrap", "rdap_ip_8_8_8_8"
    )
    assert google.attributes["holder"] == "Google LLC"
    assert google.attributes["cidrs"] == ["8.8.8.0/24"]
    assert google.attributes["abuse"]["email"] == "network-abuse@google.com"
    [ripe] = await run(
        rdap.RdapProvider(), rdap.NETWORK, "193.0.6.139", "rdap_bootstrap", "rdap_ip_193_0_6_139"
    )
    assert "RIPE NCC" in ripe.attributes["holder"] and ripe.attributes["country"] == "NL"
    [autnum] = await run(
        rdap.RdapProvider(), rdap.AUTNUM, "AS3333", "rdap_bootstrap", "rdap_asn_3333"
    )
    assert autnum.kind == "rdap.autnum" and "RIPE NCC" in autnum.attributes["holder"]
    # Registries name people as contacts; their details are never lifted.
    for item in (ripe, autnum):
        assert "Example Person" not in json.dumps(item.model_dump(mode="json"))


# ---------------------------------------------------------------- certificates
async def test_certificate_transparency_from_both_services() -> None:
    crtsh = await run(ct.CrtShProvider(), ct.CRTSH_SEARCH, "example.org", "crtsh_example_org")
    spotter = await run(
        ct.CertSpotterProvider(), ct.CERTSPOTTER_SEARCH, "example.org", "certspotter_example_org"
    )
    for observations, source in ((crtsh, "crt.sh"), (spotter, "Cert Spotter")):
        summary = observations[0]
        assert summary.kind == "ct.names" and summary.attributes["source"] == source
        certificates = [item for item in observations if item.kind == "ct.certificate"]
        assert certificates and summary.attributes["certificates"] == len(certificates)
        names = {entry["name"] for entry in summary.attributes["names"]}
        assert "example.org" in names or "*.example.org" in names
    assert all(item.attributes.get("sha256") for item in spotter[1:])
    assert all(
        link.type is EntityType.CERTIFICATE
        for item in spotter[1:]
        for link in item.related
        if link.relation == "certificate"
    )


async def test_crtsh_answering_404_is_not_read_as_no_certificates() -> None:
    def answer(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="<html>404</html>")

    client = SafeHttpClient(transport=httpx.MockTransport(answer))
    with pytest.raises(ProviderUnavailable, match="did not complete"):
        await ct.CrtShProvider().collect(
            indicator("example.org"), CollectionContext(capability=ct.CRTSH_SEARCH, http=client)
        )
    await client.aclose()


# ---------------------------------------------------------------- archive and routing
async def test_web_archive_captures() -> None:
    [archived] = await run(
        wayback.WaybackProvider(), wayback.SNAPSHOTS, "ripe.net", "wayback_ripe_net"
    )
    assert archived.attributes["archived"] is True
    assert (
        archived.attributes["earliest"]["captured_at"]
        < archived.attributes["latest"]["captured_at"]
    )
    [nothing] = await run(
        wayback.WaybackProvider(),
        wayback.SNAPSHOTS,
        "omniosint-nonexistent-4f9c2a.com",
        "wayback_nothing",
    )
    assert nothing.attributes["archived"] is False


async def test_routing_location_and_autonomous_system() -> None:
    [route] = await run(
        ripestat.RipeStatProvider(), ripestat.ROUTING, "193.0.6.139", "ripestat_ip_193_0_6_139"
    )
    assert route.attributes["announced"] is True
    assert [origin["asn"] for origin in route.attributes["origin_asns"]] == ["AS3333"]
    assert related(route, "announced_in") == {route.attributes["prefix"]}
    [place] = await run(
        ripestat.RipeStatProvider(), ripestat.GEOLOCATION, "8.8.8.8", "ripestat_geo_8_8_8_8"
    )
    assert place.attributes["precision"] == "country" and "city" not in place.attributes
    assert "not a place" in place.attributes["note"]
    [system] = await run(
        ripestat.RipeStatProvider(), ripestat.AS_OVERVIEW, "AS3333", "ripestat_asn_3333"
    )
    assert system.attributes["announced"] is True
    total = system.attributes["ipv4_prefixes"] + system.attributes["ipv6_prefixes"]
    assert total == len(system.attributes["prefixes"]) == len(system.related)


# ---------------------------------------------------------------- phone
async def test_phone_numbers_offline() -> None:
    provider = phone.PhoneNumberProvider()
    assert provider.metadata.uses_network is False
    [mobile] = await run(provider, None, "+33 6 12 34 56 78")
    assert mobile.attributes["valid"] and mobile.attributes["number_type"] == "mobile"
    assert mobile.attributes["region"] == "FR" and mobile.attributes["range_carrier"]
    assert any(
        "not the current carrier" in text or "may not be" in text
        for text in mobile.attributes["caveats"]
    )
    # Ofcom reserves 07700 900xxx for drama: possible in form, never allocated.
    [drama] = await run(provider, None, "+44 7700 900123")
    assert drama.attributes["valid"] is False and "validity_note" in drama.attributes


async def test_phone_health_check() -> None:
    client = SafeHttpClient()
    try:
        health = await phone.PhoneNumberProvider().health_check(
            CollectionContext(capability=phone.METADATA, http=client)
        )
    finally:
        await client.aclose()
    assert health.status == "ok" and phone.phonenumbers.__version__ in health.detail


def test_range_tables_load_only_when_a_number_is_looked_up() -> None:
    # About 100 MB of geocoder tables: not for every process that imports the
    # provider registry (server, worker, each command).
    code = (
        "import sys, omniosint.api.app, omniosint.collection.runtime, omniosint.cli.main; "
        "print('phonenumbers.geocoder' in sys.modules)"
    )
    environment = {key: value for key, value in os.environ.items() if "COVERAGE" not in key}
    loaded = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=environment, check=True
    )
    assert loaded.stdout.strip() == "False"


# ---------------------------------------------------------------- usernames
@pytest.mark.parametrize(
    ("adapter", "username", "cassette", "platform_name"),
    [
        (profiles.GitHubProfiles(), "github", "github_found", "github"),
        (profiles.GitLabProfiles(), "gitlab", "gitlab_found", "gitlab"),
        (profiles.CodebergProfiles(), "forgejo", "codeberg_found", "forgejo"),
        (profiles.HackerNewsProfiles(), "whoishiring", "hackernews_found", "whoishiring"),
        (profiles.BlueskyProfiles(), "atproto", "bluesky_found", "atproto.bsky.social"),
        (profiles.MastodonSocialProfiles(), "mastodon", "mastodon_found", "mastodon"),
    ],
)
async def test_accounts_found(
    adapter: profiles.PlatformProfileProvider, username: str, cassette: str, platform_name: str
) -> None:
    [account] = await run(adapter, None, username, cassette, wanted=IndicatorType.USERNAME)
    values = account.attributes
    assert account.kind == "profile.account" and values["platform"] == adapter.platform
    assert str(values["username"]).lower() == platform_name
    assert "candidate association" in values["note"]
    assert related(account, "candidate_account") == {values["profile_url"]}


@pytest.mark.parametrize(
    ("adapter", "cassette"),
    [
        (profiles.GitLabProfiles(), "gitlab_absent"),
        (profiles.KeybaseProfiles(), "keybase_absent"),
        (profiles.BlueskyProfiles(), "bluesky_absent"),
    ],
)
async def test_accounts_not_found(adapter: profiles.PlatformProfileProvider, cassette: str) -> None:
    [absent] = await run(adapter, None, "zzomniosintzz", cassette, wanted=IndicatorType.USERNAME)
    assert absent.kind == "profile.absent" and absent.attributes["platform"] == adapter.platform


def _mastodon(account: dict[str, Any]) -> dict[str, Any]:
    return profiles.MastodonSocialProfiles().profile(account)


def test_mastodon_holders_who_opted_out_are_not_profiled() -> None:
    base = {"id": "1", "acct": "someone", "url": "https://mastodon.social/@someone"}
    shown = _mastodon(
        {**base, "display_name": "Someone", "note": "<p>Hello</p>", "discoverable": True}
    )
    assert shown["display_name"] == "Someone" and shown["bio"] == "Hello"
    for flags in ({"noindex": True}, {"discoverable": False}):
        withheld = _mastodon({**base, "display_name": "Someone", "note": "Hello", **flags})
        assert "display_name" not in withheld and "bio" not in withheld
        assert "details_withheld" in withheld


async def test_an_opted_out_mastodon_profile_is_not_stored_even_raw() -> None:
    account = {
        "id": "1",
        "username": "someone",
        "acct": "someone",
        "url": "https://mastodon.social/@someone",
        "display_name": "Someone Private",
        "note": "<p>Lives in Exampleville</p>",
        "avatar": "https://files.mastodon.social/a.png",
        "noindex": True,
    }

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=account)

    adapter = profiles.MastodonSocialProfiles()
    target = indicator("someone", IndicatorType.USERNAME)
    capability = adapter.metadata.capabilities[0]
    client = SafeHttpClient(transport=httpx.MockTransport(answer))
    try:
        raw = await adapter.collect(target, CollectionContext(capability=capability, http=client))
    finally:
        await client.aclose()
    stored = raw.pages[0].content.decode()
    assert "Someone Private" not in stored and "Exampleville" not in stored
    assert "avatar" not in stored and "omniosint_withheld" in stored
    [observation] = adapter.normalize(target, capability, raw)
    assert observation.kind == "profile.account" and "details_withheld" in observation.attributes

    # Without the opt-out the answer is stored as received.
    account["noindex"] = False
    client = SafeHttpClient(transport=httpx.MockTransport(answer))
    try:
        raw = await adapter.collect(target, CollectionContext(capability=capability, http=client))
    finally:
        await client.aclose()
    assert json.loads(raw.pages[0].content) == account


def test_usernames_a_platform_cannot_have_are_not_sent() -> None:
    hacker_news = profiles.HackerNewsProfiles()
    capability = hacker_news.metadata.capabilities[0]
    too_long = indicator("a_very_long_username_indeed", IndicatorType.USERNAME)
    assert hacker_news.not_applicable(too_long, capability)
    keybase = profiles.KeybaseProfiles()
    assert keybase.not_applicable(
        indicator("j", IndicatorType.USERNAME), keybase.metadata.capabilities[0]
    )


async def test_platform_errors_keep_their_meaning() -> None:
    def limited(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "0"}, json={}
        )

    def refused(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "InvalidRequest", "message": "Bad handle"})

    github = profiles.GitHubProfiles()
    client = SafeHttpClient(transport=httpx.MockTransport(limited))
    with pytest.raises(ProviderRateLimited):
        await github.collect(
            indicator("someone", IndicatorType.USERNAME),
            CollectionContext(capability=github.metadata.capabilities[0], http=client),
        )
    await client.aclose()
    bluesky = profiles.BlueskyProfiles()
    capability = bluesky.metadata.capabilities[0]
    client = SafeHttpClient(transport=httpx.MockTransport(refused))
    target = indicator("someone", IndicatorType.USERNAME)
    raw = await bluesky.collect(target, CollectionContext(capability=capability, http=client))
    await client.aclose()
    with pytest.raises(ProviderMalformedResponse, match="refused the lookup"):
        bluesky.normalize(target, capability, raw)


def test_mail_and_dns_providers_are_recognised_only_by_suffix() -> None:
    found = inference.providers_of(
        ["aspmx.l.google.com", "example-com.mail.protection.outlook.com", "mx.notgoogle.com.evil"],
        inference.MAIL_PROVIDERS,
    )
    assert set(found) == {
        "Google (Gmail or Google Workspace)",
        "Microsoft (Exchange Online / Microsoft 365)",
    }
    dns_hosts = inference.providers_of(
        ["ns-1283.awsdns-32.org", "hera.ns.cloudflare.com"], inference.DNS_PROVIDERS
    )
    assert set(dns_hosts) == {"Amazon Route 53", "Cloudflare"}
