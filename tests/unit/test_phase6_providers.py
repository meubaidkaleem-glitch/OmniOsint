"""Phase 6 adapters: threat intelligence and vulnerability sources.

NVD, CISA KEV, EPSS, CWE, OSV and OTX are tested on answers recorded from the
live services (``tests/fixtures/providers``). VirusTotal, AbuseIPDB, GreyNoise
and abuse.ch's URLhaus, ThreatFox and MalwareBazaar are tested on answers built
from their documentation (``tests/documented.py``): they show that each adapter
reads the documented shapes, handles the documented errors and never keeps a
key, not that the services answer this way.
"""

from __future__ import annotations

import pytest

from omniosint.collection.planner import options_for_provider
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers import (
    abusech,
    cwe,
    epss,
    kev,
    nvd,
    osv,
    otx,
    reputation,
    virustotal,
)
from omniosint.providers.errors import (
    ProviderAuthFailed,
    ProviderNotConfigured,
    ProviderRateLimited,
    ProviderRejectedInput,
)
from omniosint.providers.threat import VERDICT
from tests import documented as docs
from tests.replay import indicator, replay_client
from tests.unit.test_phase5_providers import assert_key_never_kept, kinds, run

T = IndicatorType


# ---------------------------------------------------------------- NVD (recorded)
async def test_nvd_record_scores_products_and_references() -> None:
    client, _ = replay_client("nvd_cve_2019_10906")
    [record], raw = await run(nvd.NvdProvider(), nvd.CVE, "CVE-2019-10906", client=client)
    assert record.kind == "vuln.nvd" and record.entity_type is EntityType.VULNERABILITY
    assert record.entity_value == "CVE-2019-10906"
    attributes = record.attributes
    assert "sandbox escape" in attributes["description"]
    scores = {score["version"]: score for score in attributes["scores"]}
    assert scores["3.1"]["score"] == 8.6 and scores["3.1"]["severity"] == "HIGH"
    assert scores["3.1"]["vector"].startswith("CVSS:3.1/")
    jinja = attributes["affected_products"][0]
    assert jinja["cpe"].startswith("cpe:2.3:a:palletsprojects:jinja:")
    assert jinja["to_excluding"] == "2.10.1"
    assert attributes["references"], "NVD's references are kept as sources"
    assert raw.pages[0].source_url and "cveId=CVE-2019-10906" in raw.pages[0].source_url


async def test_nvd_unknown_cve_is_a_record_of_nothing() -> None:
    client, _ = replay_client("nvd_unknown")
    [record], _raw = await run(nvd.NvdProvider(), nvd.CVE, "CVE-1999-9999", client=client)
    assert record.attributes["no_record"] is True
    assert "no record" in record.attributes["note"]


# ---------------------------------------------------------------- KEV, EPSS, CWE (recorded)
async def test_kev_lists_known_exploitation_with_dates_and_action() -> None:
    client, _ = replay_client("kev_catalogue")
    [record], _raw = await run(kev.KevProvider(), kev.LOOKUP, "CVE-2021-44228", client=client)
    attributes = record.attributes
    assert record.kind == "vuln.kev"
    assert attributes["vendor"] == "Apache" and attributes["product"] == "Log4j2"
    assert attributes["added"] == "2021-12-10" and attributes["due"] == "2021-12-24"
    assert "Apply updates" in attributes["required_action"]


async def test_kev_absence_is_stated_not_guessed() -> None:
    client, _ = replay_client("kev_catalogue")
    [record], _raw = await run(kev.KevProvider(), kev.LOOKUP, "CVE-2019-10906", client=client)
    assert record.attributes["in_catalogue"] is False
    assert record.attributes["catalogue_version"]
    assert "not that it is unexploited" in record.attributes["note"]


async def test_epss_is_a_probability_not_a_severity() -> None:
    client, _ = replay_client("epss_cve_2021_44228")
    [record], _raw = await run(epss.EpssProvider(), epss.SCORE, "CVE-2021-44228", client=client)
    attributes = record.attributes
    assert 0.99 < attributes["probability"] <= 1.0 and attributes["percentile"] == 1.0
    assert attributes["date"] and "not a severity" in attributes["note"]


async def test_cwe_names_the_weaknesses_from_mitre() -> None:
    client, _ = replay_client("cwe_cve_2021_44228")
    [record], raw = await run(cwe.CweProvider(), cwe.WEAKNESSES, "CVE-2021-44228", client=client)
    weaknesses = {item["id"]: item for item in record.attributes["weaknesses"]}
    assert set(weaknesses) == {"CWE-20", "CWE-400", "CWE-502", "CWE-917"}
    assert weaknesses["CWE-502"]["name"] == "Deserialization of Untrusted Data"
    assert len(raw.pages) == 5, "NVD once, then MITRE once per weakness"


async def test_cwe_reports_nvd_placeholders_instead_of_inventing_a_weakness() -> None:
    client, _ = replay_client("cwe_cve_2019_10906")
    [record], raw = await run(cwe.CweProvider(), cwe.WEAKNESSES, "CVE-2019-10906", client=client)
    assert record.attributes["weaknesses"] == []
    assert record.attributes["nvd_placeholders"] == ["NVD-CWE-noinfo"]
    assert "NVD-CWE-noinfo" in record.attributes["note"]
    assert len(raw.pages) == 1, "placeholders are not looked up at MITRE"


# ---------------------------------------------------------------- OSV (recorded)
async def test_osv_vulnerability_lists_packages_from_its_aliases() -> None:
    client, _ = replay_client("osv_cve_2021_44228")
    [record], raw = await run(osv.OsvProvider(), osv.VULNERABILITY, "CVE-2021-44228", client=client)
    assert record.kind == "vuln.osv" and "GHSA-jfh8-c2jp-5v3q" in record.attributes["aliases"]
    packages = record.attributes["affected_packages"]
    core = next(p for p in packages if p["name"] == "org.apache.logging.log4j:log4j-core")
    assert core["ecosystem"] == "Maven" and core["via"] == "GHSA-jfh8-c2jp-5v3q"
    names = [(p["ecosystem"], p["name"]) for p in packages]
    assert len(names) == len(set(names)), "packages are listed once"
    related = {(item.type, item.relation) for item in record.related}
    assert related == {(EntityType.PACKAGE, "affects")}
    assert len(raw.pages) == 2


async def test_osv_unknown_identifier_is_a_record_of_nothing() -> None:
    client, _ = replay_client("osv_unknown")
    [record], _raw = await run(osv.OsvProvider(), osv.VULNERABILITY, "CVE-1999-9999", client=client)
    assert record.attributes["no_record"] is True


async def test_osv_package_version_is_in_affected_ranges_but_not_verified() -> None:
    client, _ = replay_client("osv_package_lodash")
    observations, _raw = await run(
        osv.OsvProvider(), osv.PACKAGE, "pkg:npm/lodash@4.17.20", client=client
    )
    affected = kinds(observations, "software.affected")
    assert affected and all(o.entity_value == "pkg:npm/lodash@4.17.20" for o in affected)
    by_alias = {alias: o for o in affected for alias in o.attributes["aliases"]}
    command_injection = by_alias["CVE-2021-23337"]
    assert command_injection.attributes["fixed_versions"] == ["4.17.21"]
    assert "not verified" in command_injection.attributes["note"]
    assert (EntityType.VULNERABILITY, "CVE-2021-23337", "affected_by") in {
        (item.type, item.value, item.relation) for item in command_injection.related
    }


async def test_osv_sbom_batch_checks_only_the_given_purls() -> None:
    purls = ["pkg:npm/lodash@4.17.20", "pkg:pypi/markupsafe@2.1.5", "pkg:pypi/jinja2@3.1.6"]
    client, _ = replay_client("osv_sbom_demo")
    observations, _raw = await run(
        osv.OsvProvider(),
        osv.SBOM,
        "a" * 64,
        client=client,
        wanted=T.DOCUMENT,
        options={"purls": purls},
    )
    [check] = kinds(observations, "software.sbom_check")
    assert check.entity_type is EntityType.DOCUMENT
    assert check.attributes["checked_components"] == 3
    affected = kinds(observations, "software.affected")
    assert check.attributes["affected_components"] == len({o.entity_value for o in affected})
    assert check.attributes["vulnerabilities"] == len(affected)
    for item in affected:
        assert (EntityType.DOCUMENT, "a" * 64, "found_in_sbom") in {
            (r.type, r.value, r.relation) for r in item.related
        }


def test_osv_sbom_option_reaches_only_osv() -> None:
    from omniosint.collection.planner import PlanOptions

    options = PlanOptions(providers=("osv",), provider_options={"purls": ["pkg:npm/x@1"]})
    assert options_for_provider(options, False, osv.SBOM.options) == {"purls": ["pkg:npm/x@1"]}
    assert options_for_provider(options, False, osv.PACKAGE.options) == {}


# ---------------------------------------------------------------- OTX (recorded)
async def test_otx_allowlisted_domain_is_benign_not_flagged_by_pulse_count() -> None:
    client, _ = replay_client("otx_example_com")
    [verdict], _raw = await run(otx.OtxProvider(), otx.GENERAL, "example.com", client=client)
    assert verdict.kind == VERDICT and verdict.entity_type is EntityType.DOMAIN
    attributes = verdict.attributes
    assert attributes["status"] == "benign" and "allowlist" in attributes["summary"]
    assert attributes["pulse_count"] == 50
    assert len(attributes["pulses"]) <= otx.MAX_PULSES
    assert attributes["link"].startswith("https://otx.alienvault.com/indicator/domain/")


async def test_otx_documentation_address_reads_as_allowlisted() -> None:
    client, _ = replay_client("otx_192_0_2_123")
    [verdict], _raw = await run(otx.OtxProvider(), otx.GENERAL, "192.0.2.123", client=client)
    assert verdict.attributes["status"] == "benign"
    assert verdict.attributes["pulse_count"] == 0


# ---------------------------------------------------------------- VirusTotal (documented)
VT_KEYS = {virustotal.KEY: docs.TEST_KEY}


async def test_virustotal_counts_engines_and_keeps_no_key() -> None:
    client, transport = docs.documented_client()
    [verdict], raw = await run(
        virustotal.VirusTotalProvider(),
        virustotal.REPORT,
        docs.HOST_IP,
        client=client,
        credentials=VT_KEYS,
    )
    attributes = verdict.attributes
    assert attributes["status"] == "flagged"
    assert attributes["summary"] == "5 of 90 engines flag it malicious, 1 suspicious"
    assert attributes["as_owner"] == "Example Hosting" and attributes["asn"] == 64500
    assert attributes["link"].endswith(f"/gui/ip-address/{docs.HOST_IP}")
    assert transport.requests[0].headers["x-apikey"] == docs.TEST_KEY
    assert_key_never_kept(raw, [verdict])


async def test_virustotal_clean_domain_is_not_flagged() -> None:
    client, _ = docs.documented_client()
    [verdict], _raw = await run(
        virustotal.VirusTotalProvider(),
        virustotal.REPORT,
        docs.DOMAIN,
        client=client,
        credentials=VT_KEYS,
    )
    assert verdict.attributes["status"] == "not_flagged"
    assert verdict.attributes["registrar"] == "Example Registrar"


async def test_virustotal_unknown_file_and_errors() -> None:
    client, _ = docs.documented_client()
    [verdict], _raw = await run(
        virustotal.VirusTotalProvider(),
        virustotal.REPORT,
        docs.UNKNOWN_SHA256,
        client=client,
        wanted=T.FILE_HASH,
        credentials=VT_KEYS,
    )
    assert verdict.attributes["status"] == "no_record"
    client, _ = docs.documented_client()
    with pytest.raises(ProviderRateLimited, match="Quota exceeded"):
        await run(
            virustotal.VirusTotalProvider(),
            virustotal.REPORT,
            docs.SAMPLE_SHA256,
            client=client,
            wanted=T.FILE_HASH,
            credentials=VT_KEYS,
        )
    client, _ = docs.documented_client()
    with pytest.raises(ProviderAuthFailed, match="Wrong API key"):
        await run(
            virustotal.VirusTotalProvider(),
            virustotal.REPORT,
            docs.HOST_IP,
            client=client,
            credentials={virustotal.KEY: "wrong"},
        )
    client, _ = docs.documented_client()
    with pytest.raises(ProviderNotConfigured):
        await run(virustotal.VirusTotalProvider(), virustotal.REPORT, docs.HOST_IP, client=client)


def test_virustotal_url_identifier_and_private_targets() -> None:
    assert virustotal.url_id("http://example.com/") == "aHR0cDovL2V4YW1wbGUuY29tLw"
    adapter = virustotal.VirusTotalProvider()
    assert adapter.not_applicable(indicator("10.0.0.1"), virustotal.REPORT)
    assert adapter.not_applicable(indicator("8.8.8.8"), virustotal.REPORT) is None


# ---------------------------------------------------------------- AbuseIPDB (documented)
ABUSE_KEYS = {reputation.ABUSEIPDB_KEY: docs.TEST_KEY}


async def test_abuseipdb_reports_and_allowlist() -> None:
    client, transport = docs.documented_client()
    [verdict], raw = await run(
        reputation.AbuseIpdbProvider(),
        reputation.ABUSE_CHECK,
        docs.HOST_IP,
        client=client,
        credentials=ABUSE_KEYS,
    )
    attributes = verdict.attributes
    assert attributes["status"] == "flagged"
    assert attributes["summary"] == "Abuse confidence 87% from 42 reports by 9 users in 90 days"
    assert attributes["last_seen"].startswith("2026-11-30")
    assert transport.requests[0].url.params["maxAgeInDays"] == "90"
    assert_key_never_kept(raw, [verdict])
    client, _ = docs.documented_client()
    [clean], _raw = await run(
        reputation.AbuseIpdbProvider(),
        reputation.ABUSE_CHECK,
        docs.OTHER_IP,
        client=client,
        credentials=ABUSE_KEYS,
    )
    assert clean.attributes["status"] == "benign" and clean.attributes["allowlisted"] is True


async def test_abuseipdb_refusal_keeps_its_reason() -> None:
    client, _ = docs.documented_client()
    with pytest.raises(ProviderAuthFailed, match="Authentication failed"):
        await run(
            reputation.AbuseIpdbProvider(),
            reputation.ABUSE_CHECK,
            docs.HOST_IP,
            client=client,
            credentials={reputation.ABUSEIPDB_KEY: "wrong"},
        )


# ---------------------------------------------------------------- GreyNoise (documented)
async def test_greynoise_noise_riot_and_unknown() -> None:
    adapter = reputation.GreyNoiseProvider()
    client, transport = docs.documented_client()
    [noise], _raw = await run(adapter, reputation.GREYNOISE_CHECK, docs.HOST_IP, client=client)
    assert noise.attributes["status"] == "flagged"
    assert "classified malicious" in noise.attributes["summary"]
    assert "key" not in transport.requests[0].headers, "the Community API works without a key"
    client, _ = docs.documented_client()
    [riot], _raw = await run(adapter, reputation.GREYNOISE_CHECK, docs.OTHER_IP, client=client)
    assert (
        riot.attributes["status"] == "benign" and "Example Public DNS" in riot.attributes["summary"]
    )
    client, _ = docs.documented_client()
    [unknown], _raw = await run(adapter, reputation.GREYNOISE_CHECK, docs.EMPTY_IP, client=client)
    assert unknown.attributes["status"] == "no_record"


async def test_greynoise_keyless_answer_recorded_live() -> None:
    # The Community API without a key, as it answered for Google's resolver.
    client, _transport = replay_client("greynoise_8_8_8_8")
    [verdict], raw = await run(
        reputation.GreyNoiseProvider(), reputation.GREYNOISE_CHECK, "8.8.8.8", client=client
    )
    assert raw.pages[0].status_code == 404
    assert verdict.attributes["status"] == "no_record"
    assert "Not observed scanning" in verdict.attributes["summary"]


# ---------------------------------------------------------------- abuse.ch (documented)
ABUSECH_KEYS = {abusech.KEY: docs.TEST_KEY}


async def test_urlhaus_host_and_url() -> None:
    client, transport = docs.documented_client()
    [host], raw = await run(
        abusech.UrlhausProvider(),
        abusech.URLHAUS_LOOKUP,
        "malware.example.net",
        client=client,
        credentials=ABUSECH_KEYS,
    )
    assert host.attributes["status"] == "flagged"
    assert host.attributes["summary"] == "2 malware URLs listed on this host, 1 online when listed"
    assert host.attributes["other_lists"] == {
        "spamhaus_dbl": "abused_legit_malware",
        "surbl": "not listed",
    }
    assert transport.requests[0].headers["content-type"] == "application/x-www-form-urlencoded"
    assert_key_never_kept(raw, [host])
    client, _ = docs.documented_client()
    [url], _raw = await run(
        abusech.UrlhausProvider(),
        abusech.URLHAUS_LOOKUP,
        docs.MALWARE_URL,
        client=client,
        credentials=ABUSECH_KEYS,
    )
    assert url.attributes["status"] == "flagged" and url.attributes["url_status"] == "online"
    assert url.attributes["payloads"][0]["sha256"] == docs.SAMPLE_SHA256
    client, _ = docs.documented_client()
    [nothing], _raw = await run(
        abusech.UrlhausProvider(),
        abusech.URLHAUS_LOOKUP,
        "example.org",
        client=client,
        credentials=ABUSECH_KEYS,
    )
    assert nothing.attributes["status"] == "no_record"


async def test_threatfox_keeps_only_entries_for_this_indicator() -> None:
    client, transport = docs.documented_client()
    [verdict], _raw = await run(
        abusech.ThreatFoxProvider(),
        abusech.THREATFOX_SEARCH,
        docs.HOST_IP,
        client=client,
        credentials=ABUSECH_KEYS,
    )
    iocs = verdict.attributes["iocs"]
    assert [item["ioc"] for item in iocs] == [f"{docs.HOST_IP}:8443"], (
        "a search match on a longer address is not this address"
    )
    assert verdict.attributes["malware"] == ["ExampleRAT"]
    assert iocs[0]["link"] == "https://threatfox.abuse.ch/ioc/900001/"
    assert transport.requests[0].headers["auth-key"] == docs.TEST_KEY
    client, _ = docs.documented_client()
    [nothing], _raw = await run(
        abusech.ThreatFoxProvider(),
        abusech.THREATFOX_SEARCH,
        docs.OTHER_IP,
        client=client,
        credentials=ABUSECH_KEYS,
    )
    assert nothing.attributes["status"] == "no_record"


async def test_malwarebazaar_sample_unknown_and_rejected() -> None:
    adapter = abusech.MalwareBazaarProvider()
    client, _ = docs.documented_client()
    [sample], _raw = await run(
        adapter,
        abusech.MALWAREBAZAAR_INFO,
        docs.SAMPLE_SHA256,
        client=client,
        wanted=T.FILE_HASH,
        credentials=ABUSECH_KEYS,
    )
    assert sample.attributes["status"] == "flagged"
    assert sample.attributes["summary"] == "A known malware sample (ExampleLoader)"
    assert sample.attributes["link"] == f"https://bazaar.abuse.ch/sample/{docs.SAMPLE_SHA256}/"
    client, _ = docs.documented_client()
    [unknown], _raw = await run(
        adapter,
        abusech.MALWAREBAZAAR_INFO,
        docs.UNKNOWN_SHA256,
        client=client,
        wanted=T.FILE_HASH,
        credentials=ABUSECH_KEYS,
    )
    assert unknown.attributes["status"] == "no_record"
    client, _ = docs.documented_client()
    with pytest.raises(ProviderAuthFailed):
        await run(
            adapter,
            abusech.MALWAREBAZAAR_INFO,
            docs.SAMPLE_SHA256,
            client=client,
            wanted=T.FILE_HASH,
            credentials={abusech.KEY: "wrong"},
        )


def test_abusech_status_is_checked() -> None:
    from omniosint.core.timeutil import utcnow
    from omniosint.providers.base import RawPage, RawResult

    page = RawPage(
        status_code=200,
        content=b'{"query_status": "illegal_hash"}',
        content_type="application/json",
        received_at=utcnow(),
        source_url="https://mb-api.abuse.ch/api/v1/",
    )
    target = indicator(docs.SAMPLE_SHA256, T.FILE_HASH)
    with pytest.raises(ProviderRejectedInput, match="illegal_hash"):
        abusech.MalwareBazaarProvider().normalize(
            target, abusech.MALWAREBAZAAR_INFO, RawResult(pages=(page,))
        )


def test_abusech_shares_one_credential_and_says_not_verified_live() -> None:
    for adapter in (
        abusech.UrlhausProvider(),
        abusech.ThreatFoxProvider(),
        abusech.MalwareBazaarProvider(),
    ):
        assert adapter.metadata.credential_names == (abusech.KEY,)
        assert adapter.metadata.verified_live is False
