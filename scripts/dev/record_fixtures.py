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
import json
import sys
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
    ct,
    dns,
    internetdb,
    profiles,
    rdap,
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
}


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
