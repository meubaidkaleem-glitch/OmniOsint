"""Live checks of the threat and vulnerability adapters (Phase 6).

Opt-in: nothing here runs unless ``OMNIOSINT_LIVE_TESTS=1`` is set. The
keyless sources (OTX, NVD, CISA KEV, EPSS, CWE, OSV) then run; each keyed one
also needs its key in the environment (never in a file):

    OMNIOSINT_LIVE_VIRUSTOTAL_KEY, OMNIOSINT_LIVE_ABUSEIPDB_KEY,
    OMNIOSINT_LIVE_GREYNOISE_KEY (optional: the Community API works without),
    OMNIOSINT_LIVE_ABUSECH_KEY (URLhaus, ThreatFox and MalwareBazaar)

Each check runs the provider's health check and one lookup: 8.8.8.8 (Google's
public DNS service), example.com, a hash no sample has, or CVE-2021-44228. A
passing check is what allows a keyed adapter to be marked ``verified_live``.
"""

from __future__ import annotations

import json
import os

import pytest

from omniosint.indicators.types import IndicatorType
from omniosint.net.http import DestinationPolicy, GuardedTransport, SafeHttpClient
from omniosint.providers import abusech, cwe, epss, kev, nvd, osv, otx, reputation, virustotal
from omniosint.providers.base import Capability, CollectionContext, IntelligenceProvider
from omniosint.providers.manager import ProviderManager
from omniosint.providers.threat import VERDICT
from tests.replay import indicator

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("OMNIOSINT_LIVE_TESTS") != "1",
        reason="live provider tests are opt-in: set OMNIOSINT_LIVE_TESTS=1",
    ),
]

CVE = "CVE-2021-44228"
NO_SAMPLE = "f" * 64

Case = tuple[IntelligenceProvider, Capability, str, IndicatorType | None, dict[str, str], str]
CASES: list[Case] = [
    (otx.OtxProvider(), otx.GENERAL, "8.8.8.8", None, {}, VERDICT),
    (nvd.NvdProvider(), nvd.CVE, CVE, None, {}, "vuln.nvd"),
    (kev.KevProvider(), kev.LOOKUP, CVE, None, {}, "vuln.kev"),
    (epss.EpssProvider(), epss.SCORE, CVE, None, {}, "vuln.epss"),
    (cwe.CweProvider(), cwe.WEAKNESSES, CVE, None, {}, "vuln.cwe"),
    (osv.OsvProvider(), osv.VULNERABILITY, CVE, None, {}, "vuln.osv"),
    (
        virustotal.VirusTotalProvider(),
        virustotal.REPORT,
        "8.8.8.8",
        None,
        {virustotal.KEY: "OMNIOSINT_LIVE_VIRUSTOTAL_KEY"},
        VERDICT,
    ),
    (
        reputation.AbuseIpdbProvider(),
        reputation.ABUSE_CHECK,
        "8.8.8.8",
        None,
        {reputation.ABUSEIPDB_KEY: "OMNIOSINT_LIVE_ABUSEIPDB_KEY"},
        VERDICT,
    ),
    (
        reputation.GreyNoiseProvider(),
        reputation.GREYNOISE_CHECK,
        "8.8.8.8",
        None,
        {reputation.GREYNOISE_KEY: "OMNIOSINT_LIVE_GREYNOISE_KEY"},
        VERDICT,
    ),
    (
        abusech.UrlhausProvider(),
        abusech.URLHAUS_LOOKUP,
        "example.com",
        None,
        {abusech.KEY: "OMNIOSINT_LIVE_ABUSECH_KEY"},
        VERDICT,
    ),
    (
        abusech.ThreatFoxProvider(),
        abusech.THREATFOX_SEARCH,
        "8.8.8.8",
        None,
        {abusech.KEY: "OMNIOSINT_LIVE_ABUSECH_KEY"},
        VERDICT,
    ),
    (
        abusech.MalwareBazaarProvider(),
        abusech.MALWAREBAZAAR_INFO,
        NO_SAMPLE,
        IndicatorType.FILE_HASH,
        {abusech.KEY: "OMNIOSINT_LIVE_ABUSECH_KEY"},
        VERDICT,
    ),
]


def _credentials(adapter: IntelligenceProvider, names: dict[str, str]) -> dict[str, str]:
    found = {
        name: os.environ[variable] for name, variable in names.items() if os.environ.get(variable)
    }
    missing = [name for name in adapter.metadata.credential_names if name not in found]
    if missing:
        pytest.skip(f"{adapter.metadata.name}: no key in the environment ({names[missing[0]]})")
    return found


@pytest.mark.parametrize(
    ("adapter", "capability", "value", "wanted", "names", "kind"),
    CASES,
    ids=[case[0].metadata.id for case in CASES],
)
async def test_live_lookup(
    adapter: IntelligenceProvider,
    capability: Capability,
    value: str,
    wanted: IndicatorType | None,
    names: dict[str, str],
    kind: str,
) -> None:
    credentials = _credentials(adapter, names)
    client = SafeHttpClient(transport=GuardedTransport(DestinationPolicy()))
    target = indicator(value, wanted)
    try:
        health = await adapter.health_check(
            CollectionContext(capability=capability, http=client, credentials=credentials)
        )
        if credentials or adapter.metadata.credential_names:
            assert health.status == "ok", health.detail
        else:
            # A keyless check spends nothing, so it reports what it cannot know.
            assert health.status in ("ok", "unknown"), health.detail
        raw = await adapter.collect(
            target, CollectionContext(capability=capability, http=client, credentials=credentials)
        )
    finally:
        await client.aclose()
    observations, error, _capped = ProviderManager.normalize(adapter, target, capability, raw)
    assert error is None, error
    assert observations and all(item.kind == kind for item in observations)
    kept = json.dumps([page.source_url for page in raw.pages]) + json.dumps(
        [item.model_dump(mode="json") for item in observations]
    )
    for secret in credentials.values():
        assert secret not in kept, "a credential must never be kept"
