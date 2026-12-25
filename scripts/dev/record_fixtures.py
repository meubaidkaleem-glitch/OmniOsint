"""Record the provider exchanges the tests replay, from the live services.

Usage (from the project root, inside the virtual environment, with network):

    python scripts/dev/record_fixtures.py            # every cassette
    python scripts/dev/record_fixtures.py rdap_*     # those whose name matches

Each cassette is one adapter run: the real HTTP exchanges, as the guarded
client made them, written to tests/fixtures/providers/<name>.json. DNS goes
through a DNS-over-HTTPS service so its exchanges can be recorded.

The targets are reserved names (example.com), organisations and project
accounts, so no private individual's data ends up in the repository. Check a
new cassette before committing it.
"""

from __future__ import annotations

import asyncio
import base64
import fnmatch
import ipaddress
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.replay import FIXTURES, indicator, question_of  # noqa: E402

from omniosint.core.timeutil import isoformat, utcnow  # noqa: E402
from omniosint.indicators.types import IndicatorType  # noqa: E402
from omniosint.net.http import DestinationPolicy, GuardedTransport, SafeHttpClient  # noqa: E402
from omniosint.providers import (  # noqa: E402
    cloud,
    ct,
    cwe,
    dns,
    epss,
    internetdb,
    kev,
    news,
    nominatim,
    nvd,
    organisations,
    osv,
    otx,
    profiles,
    rdap,
    reputation,
    research,
    ripestat,
    wayback,
)
from omniosint.providers.base import CollectionContext, IntelligenceProvider  # noqa: E402

DOH = "https://dns.google/dns-query"
T = IndicatorType

# name: (adapter, capability, input, wanted type, options)
CASSETTES: dict[
    str, tuple[IntelligenceProvider, Any, str, IndicatorType | None, dict[str, Any]]
] = {
    "dns_records_example_com": (dns.DnsProvider(doh_url=DOH), dns.RECORDS, "example.com", None, {}),
    "dns_records_www_github_com": (
        dns.DnsProvider(doh_url=DOH),
        dns.RECORDS,
        "www.github.com",
        None,
        {},
    ),
    "dns_records_nxdomain": (
        dns.DnsProvider(doh_url=DOH),
        dns.RECORDS,
        "omniosint-nonexistent-4f9c2a.com",
        None,
        {},
    ),
    "dns_reverse_8_8_8_8": (dns.DnsProvider(doh_url=DOH), dns.REVERSE, "8.8.8.8", None, {}),
    "dns_email_example_com": (
        dns.DnsProvider(doh_url=DOH),
        dns.EMAIL_SECURITY,
        "example.com",
        None,
        {},
    ),
    "dns_email_gmail_com": (
        dns.DnsProvider(doh_url=DOH),
        dns.EMAIL_SECURITY,
        "postmaster@gmail.com",
        None,
        {},
    ),
    "rdap_domain_github_com": (rdap.RdapProvider(), rdap.DOMAIN, "github.com", None, {}),
    "rdap_domain_example_com": (rdap.RdapProvider(), rdap.DOMAIN, "example.com", None, {}),
    "rdap_domain_not_found": (
        rdap.RdapProvider(),
        rdap.DOMAIN,
        "omniosint-nonexistent-4f9c2a.com",
        None,
        {},
    ),
    "rdap_ip_8_8_8_8": (rdap.RdapProvider(), rdap.NETWORK, "8.8.8.8", None, {}),
    "rdap_ip_193_0_6_139": (rdap.RdapProvider(), rdap.NETWORK, "193.0.6.139", None, {}),
    "rdap_asn_3333": (rdap.RdapProvider(), rdap.AUTNUM, "AS3333", None, {}),
    "crtsh_example_org": (ct.CrtShProvider(), ct.CRTSH_SEARCH, "example.org", None, {}),
    "certspotter_example_org": (
        ct.CertSpotterProvider(),
        ct.CERTSPOTTER_SEARCH,
        "example.org",
        None,
        {},
    ),
    "wayback_ripe_net": (wayback.WaybackProvider(), wayback.SNAPSHOTS, "ripe.net", None, {}),
    "wayback_nothing": (
        wayback.WaybackProvider(),
        wayback.SNAPSHOTS,
        "omniosint-nonexistent-4f9c2a.com",
        None,
        {},
    ),
    "ripestat_ip_193_0_6_139": (
        ripestat.RipeStatProvider(),
        ripestat.ROUTING,
        "193.0.6.139",
        None,
        {},
    ),
    "ripestat_geo_8_8_8_8": (
        ripestat.RipeStatProvider(),
        ripestat.GEOLOCATION,
        "8.8.8.8",
        None,
        {},
    ),
    "ripestat_asn_3333": (ripestat.RipeStatProvider(), ripestat.AS_OVERVIEW, "AS3333", None, {}),
    "github_found": (profiles.GitHubProfiles(), None, "github", T.USERNAME, {}),
    "gitlab_found": (profiles.GitLabProfiles(), None, "gitlab", T.USERNAME, {}),
    "gitlab_absent": (profiles.GitLabProfiles(), None, "zzomniosintzz", T.USERNAME, {}),
    "codeberg_found": (profiles.CodebergProfiles(), None, "forgejo", T.USERNAME, {}),
    "hackernews_found": (profiles.HackerNewsProfiles(), None, "whoishiring", T.USERNAME, {}),
    "keybase_absent": (profiles.KeybaseProfiles(), None, "zzomniosintzz", T.USERNAME, {}),
    "bluesky_found": (profiles.BlueskyProfiles(), None, "atproto", T.USERNAME, {}),
    "bluesky_absent": (profiles.BlueskyProfiles(), None, "zzomniosintzz", T.USERNAME, {}),
    "mastodon_found": (profiles.MastodonSocialProfiles(), None, "mastodon", T.USERNAME, {}),
    "internetdb_8_8_8_8": (internetdb.InternetDbProvider(), None, "8.8.8.8", None, {}),
    # A documentation address: InternetDB answers 404 "No information available".
    "internetdb_nothing": (internetdb.InternetDbProvider(), None, "192.0.2.1", None, {}),
    # Phase 6: vulnerabilities, software and keyless threat intelligence.
    "nvd_cve_2019_10906": (nvd.NvdProvider(), None, "CVE-2019-10906", None, {}),
    "nvd_unknown": (nvd.NvdProvider(), None, "CVE-1999-9999", None, {}),
    "kev_catalogue": (kev.KevProvider(), None, "CVE-2021-44228", None, {}),
    "epss_cve_2021_44228": (epss.EpssProvider(), None, "CVE-2021-44228", None, {}),
    # A public landmark, open water, and a landmark's name.
    "nominatim_reverse_westminster": (
        nominatim.NominatimProvider(),
        nominatim.REVERSE,
        "51.5007,-0.1246",
        None,
        {},
    ),
    "nominatim_reverse_ocean": (
        nominatim.NominatimProvider(),
        nominatim.REVERSE,
        "0,-30",
        None,
        {},
    ),
    "nominatim_search_eiffel": (
        nominatim.NominatimProvider(),
        nominatim.SEARCH,
        "Eiffel Tower",
        T.QUESTION,
        {},
    ),
    # Phase 9: registries, research and news. Organisations, a project account,
    # and ORCID's own fictional test researcher (Josiah Carberry).
    "gleif_lei_bloomberg_finance": (
        organisations.GleifProvider(),
        organisations.GLEIF_RECORD,
        "5493001KJTIIGC8Y1R12",
        T.LEI,
        {},
    ),
    "gleif_lei_unknown": (
        organisations.GleifProvider(),
        organisations.GLEIF_RECORD,
        "984500OMNIOSINT0TE78",
        T.LEI,
        {},
    ),
    "gleif_search_bloomberg": (
        organisations.GleifProvider(),
        organisations.GLEIF_SEARCH,
        "Bloomberg Finance",
        T.ORGANIZATION,
        {},
    ),
    "crossref_work_nature": (
        research.CrossrefProvider(),
        None,
        "10.1038/nature12373",
        T.DOI,
        {},
    ),
    "crossref_work_unknown": (
        research.CrossrefProvider(),
        None,
        "10.5555/omniosint-no-such-work",
        T.DOI,
        {},
    ),
    "openalex_work_nature": (
        research.OpenAlexProvider(),
        research.OPENALEX_WORK,
        "10.1038/nature12373",
        T.DOI,
        {},
    ),
    "openalex_author_carberry": (
        research.OpenAlexProvider(),
        research.OPENALEX_AUTHOR,
        "0000-0002-1825-0097",
        T.ORCID,
        {},
    ),
    "orcid_carberry": (research.OrcidProvider(), None, "0000-0002-1825-0097", T.ORCID, {}),
    "orcid_unknown": (research.OrcidProvider(), None, "0000-0000-0000-0001", T.ORCID, {}),
    "gdelt_mentions_gleif": (
        news.GdeltProvider(),
        None,
        "Global Legal Entity Identifier Foundation",
        T.ORGANIZATION,
        {},
    ),
    "dev_found": (profiles.DevProfiles(), None, "thepracticaldev", T.USERNAME, {}),
    "dev_absent": (profiles.DevProfiles(), None, "omniosint_no_such_user", T.USERNAME, {}),
    "cwe_cve_2019_10906": (cwe.CweProvider(), None, "CVE-2019-10906", None, {}),
    "cwe_cve_2021_44228": (cwe.CweProvider(), None, "CVE-2021-44228", None, {}),
    "osv_cve_2021_44228": (osv.OsvProvider(), osv.VULNERABILITY, "CVE-2021-44228", None, {}),
    "osv_unknown": (osv.OsvProvider(), osv.VULNERABILITY, "CVE-1999-9999", None, {}),
    "osv_package_lodash": (osv.OsvProvider(), osv.PACKAGE, "pkg:npm/lodash@4.17.20", None, {}),
    "osv_sbom_demo": (
        osv.OsvProvider(),
        osv.SBOM,
        "a" * 64,
        T.DOCUMENT,
        {"purls": ["pkg:npm/lodash@4.17.20", "pkg:pypi/markupsafe@2.1.5", "pkg:pypi/jinja2@3.1.6"]},
    ),
    "otx_example_com": (otx.OtxProvider(), None, "example.com", None, {}),
    "greynoise_8_8_8_8": (reputation.GreyNoiseProvider(), None, "8.8.8.8", None, {}),
    "otx_192_0_2_123": (otx.OtxProvider(), None, "192.0.2.123", None, {}),
    # Cloud operators' published ranges (Phase 8); trimmed, see CLOUD_KEPT.
    "cloud_aws_3_5_140_10": (cloud.AwsRangesProvider(), None, "3.5.140.10", None, {}),
    "cloud_google_34_35_1_1": (cloud.GoogleCloudRangesProvider(), None, "34.35.1.1", None, {}),
    "cloud_oracle_40_233_0_5": (cloud.OracleCloudRangesProvider(), None, "40.233.0.5", None, {}),
    "cloud_cloudflare_104_16_1_1": (
        cloud.CloudflareRangesProvider(),
        None,
        "104.16.1.1",
        None,
        {},
    ),
    "cloud_fastly_151_101_1_1": (cloud.FastlyRangesProvider(), None, "151.101.1.1", None, {}),
    "cloud_digitalocean_24_144_64_5": (
        cloud.DigitalOceanRangesProvider(),
        None,
        "24.144.64.5",
        None,
        {},
    ),
}

# The KEV feed lists well over a thousand vulnerabilities; the cassette keeps the
# looked-up one and a few others, and says so.
KEV_KEPT = 5
# OTX returns every pulse in full; the adapter reads the twenty most recent and
# none of their descriptions, references or authors.
OTX_KEPT = 20
OTX_DROPPED = frozenset({"description", "references", "author"})
# Cloud range lists run to thousands of entries (AWS: about 3 MB); each cassette
# keeps the entries containing its address and the first CLOUD_KEPT others.
CLOUD_KEPT = 20


def _contains(address: str, value: object) -> bool:
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return False
    target = ipaddress.ip_address(address)
    return network.version == target.version and target in network


def _trim(items: list[Any], address: str, prefix_of: Callable[[Any], object]) -> list[Any]:
    wanted = [item for item in items if _contains(address, prefix_of(item))]
    others = [item for item in items if not _contains(address, prefix_of(item))]
    return wanted + others[:CLOUD_KEPT]


def trim_cloud(name: str, cassette: dict[str, Any]) -> None:
    """Keep the entries containing the cassette's address and a few others."""
    address = cassette["input"]
    for interaction in cassette["interactions"]:
        text = interaction["body_text"]
        if name.startswith("cloud_digitalocean"):
            rows = text.splitlines()
            total = len(rows)
            kept = _trim(rows, address, lambda row: str(row).split(",", 1)[0])
            interaction["body_text"] = "\n".join(kept) + "\n"
        elif name.startswith(("cloud_aws", "cloud_google")):
            document = json.loads(text)
            total = 0
            for field in ("prefixes", "ipv6_prefixes"):
                items = document.get(field)
                if isinstance(items, list):
                    total += len(items)
                    document[field] = _trim(
                        items,
                        address,
                        lambda item: (
                            item.get("ip_prefix")
                            or item.get("ipv6_prefix")
                            or item.get("ipv4Prefix")
                            or item.get("ipv6Prefix")
                        ),
                    )
            interaction["body_text"] = json.dumps(document, indent=1, ensure_ascii=False)
        elif name.startswith("cloud_oracle"):
            document = json.loads(text)
            regions = document["regions"]
            total = sum(len(region["cidrs"]) for region in regions)
            wanted = [
                region
                for region in regions
                if any(_contains(address, cidr["cidr"]) for cidr in region["cidrs"])
            ]
            document["regions"] = wanted + [r for r in regions if r not in wanted][:2]
            interaction["body_text"] = json.dumps(document, indent=1, ensure_ascii=False)
        else:
            continue
        cassette["trimmed"] = (
            f"The list had {total} entries; those containing the address and a few others "
            "are kept, as the operator published them."
        )


class RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.interactions: list[dict[str, Any]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        response = await self._inner.handle_async_request(request)
        content = await response.aread()
        entry: dict[str, Any] = {
            "method": request.method,
            "url": str(request.url),
            "status": response.status_code,
            "content_type": response.headers.get("content-type", ""),
        }
        if request.headers.get("content-type") == "application/dns-message":
            entry["dns_question"] = list(question_of(request.content))
        try:
            entry["body_text"] = content.decode("utf-8")
            if "dns-message" in entry["content_type"]:
                raise UnicodeDecodeError("utf-8", b"", 0, 1, "binary")
        except UnicodeDecodeError:
            entry.pop("body_text", None)
            entry["body_base64"] = base64.b64encode(content).decode("ascii")
        self.interactions.append(entry)
        # The body is already decoded: the encoding headers no longer apply.
        headers = [
            (key, value)
            for key, value in response.headers.items()
            if key.lower() not in ("content-encoding", "content-length", "transfer-encoding")
        ]
        return httpx.Response(
            response.status_code, headers=headers, content=content, request=request
        )


async def record(name: str) -> None:
    adapter, capability, text, wanted, options = CASSETTES[name]
    capability = capability or adapter.metadata.capabilities[0]
    transport = RecordingTransport(GuardedTransport(DestinationPolicy()))
    client = SafeHttpClient(transport=transport)
    target = indicator(text, wanted)
    try:
        await adapter.collect(
            target, CollectionContext(capability=capability, http=client, options=options)
        )
    finally:
        await client.aclose()
    cassette: dict[str, Any] = {
        "recorded_at": isoformat(utcnow()),
        "adapter": adapter.metadata.id,
        "capability": capability.id,
        "input": text,
        "type": target.type.value,
        "options": options,
        "interactions": transport.interactions,
    }
    cassette = postprocess(name, cassette)
    path = FIXTURES / f"{name}.json"
    path.write_text(json.dumps(cassette, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    size = path.stat().st_size // 1024
    print(f"recorded {name}: {len(transport.interactions)} exchanges, {size} KiB")


PLACEHOLDER = "Example Person (redacted in the test fixture)"
BOOTSTRAP_PREFIX = "https://data.iana.org/rdap/"


def _redact_entities(entities: Any) -> int:
    """Replace the names and contact details of individuals; returns how many."""
    count = 0
    for entity in entities if isinstance(entities, list) else []:
        if not isinstance(entity, dict):
            continue
        array = entity.get("vcardArray")
        if isinstance(array, list) and len(array) > 1 and isinstance(array[1], list):
            props = array[1]
            individual = any(
                isinstance(p, list) and len(p) > 3 and p[0] == "kind" and p[3] == "individual"
                for p in props
            )
            if individual:
                count += 1
                array[1] = [
                    ["fn", {}, "text", PLACEHOLDER] if p[0] == "fn" else p
                    for p in props
                    if isinstance(p, list) and p and p[0] not in ("email", "tel", "adr")
                ]
        count += _redact_entities(entity.get("entities"))
    return count


def postprocess(name: str, cassette: dict[str, Any]) -> dict[str, Any]:
    """Keep personal data and duplicates out of the repository."""
    redacted = 0
    kept = []
    for interaction in cassette["interactions"]:
        if interaction["url"].startswith(BOOTSTRAP_PREFIX) and name != "rdap_bootstrap":
            continue  # shared: tests/fixtures/providers/rdap_bootstrap.json
        text = interaction.get("body_text")
        if text and "rdap" in interaction.get("content_type", "") + interaction["url"]:
            try:
                document = json.loads(text)
            except ValueError:
                document = None
            if isinstance(document, dict):
                found = _redact_entities(document.get("entities"))
                if found:
                    redacted += found
                    interaction["body_text"] = json.dumps(document, ensure_ascii=False)
        kept.append(interaction)
    cassette["interactions"] = kept
    if name == "kev_catalogue":
        for interaction in kept:
            document = json.loads(interaction["body_text"])
            entries = document["vulnerabilities"]
            if len(entries) <= KEV_KEPT:
                continue
            wanted = [item for item in entries if item.get("cveID") == cassette["input"]]
            others = [item for item in entries if item.get("cveID") != cassette["input"]]
            document["vulnerabilities"] = wanted + others[: KEV_KEPT - len(wanted)]
            interaction["body_text"] = json.dumps(document, ensure_ascii=False)
            cassette["trimmed"] = (
                f"The feed listed {len(entries)} vulnerabilities; {KEV_KEPT} are kept, "
                "including the one looked up. Everything kept is as CISA published it."
            )
    if name.startswith("otx_"):
        for interaction in kept:
            document = json.loads(interaction["body_text"])
            pulses = document.get("pulse_info", {}).get("pulses") or []
            if len(pulses) <= OTX_KEPT:
                continue
            pulses.sort(key=lambda pulse: str(pulse.get("modified") or ""), reverse=True)
            document["pulse_info"]["pulses"] = [
                {key: value for key, value in pulse.items() if key not in OTX_DROPPED}
                for pulse in pulses[:OTX_KEPT]
            ]
            interaction["body_text"] = json.dumps(document, ensure_ascii=False)
            cassette["trimmed"] = (
                f"OTX listed {len(pulses)} pulses; the {OTX_KEPT} most recently modified "
                "are kept (the adapter reads no more), without their "
                + ", ".join(sorted(OTX_DROPPED))
                + ", which the adapter does not read. Everything else is as OTX sent it."
            )
    if name.startswith("cloud_"):
        trim_cloud(name, cassette)
    if redacted:
        cassette["redacted"] = (
            f"{redacted} individuals' names, email addresses, telephone numbers and postal "
            "addresses were replaced; everything else is as the service sent it."
        )
    return cassette


async def record_bootstrap() -> None:
    transport = RecordingTransport(GuardedTransport(DestinationPolicy()))
    client = SafeHttpClient(transport=transport)
    try:
        for kind in ("dns", "ipv4", "ipv6", "asn"):
            await client.get(f"{BOOTSTRAP_PREFIX}{kind}.json")
    finally:
        await client.aclose()
    cassette = {
        "recorded_at": isoformat(utcnow()),
        "adapter": "rdap",
        "capability": None,
        "input": "IANA RDAP bootstrap registry",
        "interactions": transport.interactions,
    }
    path = FIXTURES / "rdap_bootstrap.json"
    path.write_text(json.dumps(cassette, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"recorded rdap_bootstrap: {len(transport.interactions)} exchanges")


async def main(patterns: list[str]) -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    if "--postprocess-only" in patterns:
        for path in sorted(FIXTURES.glob("*.json")):
            cassette = json.loads(path.read_text(encoding="utf-8"))
            cleaned = postprocess(path.stem, cassette)
            path.write_text(
                json.dumps(cleaned, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        return
    if not patterns or any(fnmatch.fnmatch("rdap_bootstrap", p) for p in patterns):
        await record_bootstrap()
    chosen = [n for n in CASSETTES if not patterns or any(fnmatch.fnmatch(n, p) for p in patterns)]
    for name in chosen:
        try:
            await record(name)
        except Exception as error:  # report and go on: one slow service must not stop the rest
            print(f"FAILED {name}: {type(error).__name__}: {getattr(error, 'message', error)}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
