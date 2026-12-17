"""Live checks of the internet asset adapters against the real services.

Opt-in: nothing here runs unless ``OMNIOSINT_LIVE_TESTS=1`` is set, and each
keyed provider also needs its key in the environment (never in a file):

    OMNIOSINT_LIVE_SHODAN_KEY, OMNIOSINT_LIVE_CENSYS_TOKEN
    (OMNIOSINT_LIVE_CENSYS_ORGANIZATION_ID for organisation accounts),
    OMNIOSINT_LIVE_FOFA_KEY, OMNIOSINT_LIVE_ZOOMEYE_KEY,
    OMNIOSINT_LIVE_NETLAS_KEY, OMNIOSINT_LIVE_ONYPHE_KEY

Each check runs the provider's health check (account endpoint, free) and one
lookup of 8.8.8.8, Google's public DNS service. Censys and Netlas charge one
credit for that lookup; ZoomEye, FOFA and ONYPHE charge according to the plan.
A passing check is what allows an adapter to be marked ``verified_live``.
"""

from __future__ import annotations

import json
import os

import pytest

from omniosint.net.http import DestinationPolicy, GuardedTransport, SafeHttpClient
from omniosint.providers import censys, fofa, internetdb, netlas, onyphe, shodan, zoomeye
from omniosint.providers.assets import HOST, SERVICE
from omniosint.providers.base import Capability, CollectionContext, IntelligenceProvider
from omniosint.providers.manager import ProviderManager
from tests.replay import indicator

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("OMNIOSINT_LIVE_TESTS") != "1",
        reason="live provider tests are opt-in: set OMNIOSINT_LIVE_TESTS=1",
    ),
]

TARGET = "8.8.8.8"

CASES: list[tuple[IntelligenceProvider, Capability, dict[str, str]]] = [
    (internetdb.InternetDbProvider(), internetdb.HOST, {}),
    (shodan.ShodanProvider(), shodan.HOST, {shodan.KEY: "OMNIOSINT_LIVE_SHODAN_KEY"}),
    (
        censys.CensysProvider(),
        censys.HOST,
        {
            censys.TOKEN: "OMNIOSINT_LIVE_CENSYS_TOKEN",
            censys.ORGANIZATION: "OMNIOSINT_LIVE_CENSYS_ORGANIZATION_ID",
        },
    ),
    (fofa.FofaProvider(), fofa.BY_IP, {fofa.KEY: "OMNIOSINT_LIVE_FOFA_KEY"}),
    (zoomeye.ZoomEyeProvider(), zoomeye.BY_IP, {zoomeye.KEY: "OMNIOSINT_LIVE_ZOOMEYE_KEY"}),
    (netlas.NetlasProvider(), netlas.HOST, {netlas.KEY: "OMNIOSINT_LIVE_NETLAS_KEY"}),
    (onyphe.OnypheProvider(), onyphe.SUMMARY_IP, {onyphe.KEY: "OMNIOSINT_LIVE_ONYPHE_KEY"}),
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
    ("adapter", "capability", "names"), CASES, ids=[case[0].metadata.id for case in CASES]
)
async def test_live_lookup(
    adapter: IntelligenceProvider, capability: Capability, names: dict[str, str]
) -> None:
    credentials = _credentials(adapter, names)
    client = SafeHttpClient(transport=GuardedTransport(DestinationPolicy()))
    target = indicator(TARGET)
    try:
        health = await adapter.health_check(
            CollectionContext(capability=capability, http=client, credentials=credentials)
        )
        assert health.status == "ok", health.detail
        raw = await adapter.collect(
            target, CollectionContext(capability=capability, http=client, credentials=credentials)
        )
    finally:
        await client.aclose()
    observations, error, _capped = ProviderManager.normalize(adapter, target, capability, raw)
    assert error is None, error
    assert observations and {item.kind for item in observations} <= {HOST, SERVICE}
    kept = json.dumps([page.source_url for page in raw.pages]) + json.dumps(
        [item.model_dump(mode="json") for item in observations]
    )
    for value in credentials.values():
        assert value not in kept, "a credential must never be kept"
