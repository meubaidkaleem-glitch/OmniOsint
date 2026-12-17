"""SNMP: read what a managed device reports about itself and its neighbours.

An active operation (ADR-043): the device is contacted on UDP port 161, so the
job runs only in active mode, against a scope that permits discovery, covers
the device's address and allows port 161, after approval. The community
string is the one an administrator stored for their own devices (the
``snmp.community`` credential, kept in the protected secret store). Only
reads of fixed standard subtrees are made (``topology.snmp_mib.WALKED``).

The raw record of a run is the list of variables the agent returned. The
SNMP messages themselves are not kept, because every SNMPv2c message,
answers included, carries the community string.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from omniosint.core.config import DiscoverySettings, Settings
from omniosint.core.timeutil import utcnow
from omniosint.indicators.types import IndicatorType
from omniosint.net.context import NETWORK_CONTEXT
from omniosint.net.snmp import SnmpClient, SnmpError, SnmpTimeout
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    Indicator,
    IntelligenceProvider,
    Observation,
    Operation,
    ProviderMetadata,
    RateLimit,
    RawPage,
    RawResult,
)
from omniosint.providers.common import json_of
from omniosint.providers.errors import (
    ProviderMalformedResponse,
    ProviderNotConfigured,
    ProviderRejectedInput,
    ProviderTimeout,
    ProviderUnavailable,
)
from omniosint.topology.snmp_mib import WALKED, snmp_observations

NAME = "SNMP (read-only)"
COMMUNITY = "snmp.community"
PORT = 161

DEVICE = Capability(
    id="snmp.device",
    name="What the device reports (SNMP)",
    description=(
        "Reads a managed device's system description, interfaces and addresses, ARP "
        "cache, and LLDP and CDP neighbours over SNMPv2c, with the community stored for "
        "your devices. Read-only; UDP port 161."
    ),
    accepts=frozenset({IndicatorType.IPV4, IndicatorType.IPV6}),
    operation=Operation.DISCOVERY,
    cache_ttl_seconds=0,
    timeout_seconds=300.0,
    max_pages=1,
    max_results=2000,
    ports=(PORT,),
)


class SnmpProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="snmp",
        name=NAME,
        category="network_tools",
        version="1.0",
        description=(
            "Read-only SNMPv2c queries of devices you manage, inside an approved scope only."
        ),
        capabilities=(DEVICE,),
        rate_limit=RateLimit(requests=1, per_seconds=2.0, burst=2),
        homepage_url="https://www.rfc-editor.org/rfc/rfc3416",
        terms_note=(
            "Query only devices you administer or are authorised to query. SNMPv2c sends "
            "the community in clear text; use it on management networks."
        ),
        credential_names=(COMMUNITY,),
        credential_help=(
            (
                COMMUNITY,
                "The read-only SNMPv2c community configured on your devices (never a "
                "read-write one).",
            ),
        ),
        source_kind="tool",
        verified_live=True,
    )

    def __init__(self, settings: DiscoverySettings | None = None) -> None:
        self._settings = settings or DiscoverySettings()

    @classmethod
    def from_settings(cls, settings: Settings) -> SnmpProvider:
        return cls(settings.discovery)

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        community = context.credentials.get(COMMUNITY)
        if not community:
            raise ProviderNotConfigured("No SNMP community is stored.")
        try:
            address = ipaddress.ip_address(indicator.value).compressed
        except ValueError as error:
            raise ProviderRejectedInput("SNMP takes a single device address.") from error
        client = SnmpClient(
            address,
            community,
            port=PORT,
            timeout=self._settings.snmp_timeout_seconds,
            retries=self._settings.snmp_retries,
        )
        await context.progress({"message": f"Reading {address} over SNMP."})
        try:
            result = await client.walk(list(WALKED))
        except SnmpTimeout as error:
            raise ProviderTimeout(str(error)) from error
        except SnmpError as error:
            raise ProviderUnavailable(f"The SNMP agent's answer was refused: {error}.") from error
        except OSError as error:
            raise ProviderUnavailable(f"SNMP could not reach {address}: {error}.") from error
        if not result.varbinds:
            raise ProviderUnavailable(
                f"The agent at {address} answered but returned none of the objects read."
            )
        document = {
            "agent": address,
            "port": PORT,
            "version": "2c",
            "walked": list(WALKED),
            "requests": result.requests,
            "truncated": result.truncated,
            "varbinds": [item.as_list() for item in result.varbinds],
            "note": "The variables the agent returned. The SNMP messages are not kept: "
            "each carries the community string.",
        }
        return RawResult(
            pages=(
                RawPage(
                    content=json.dumps(document, separators=(",", ":")).encode("utf-8"),
                    content_type="application/json",
                    received_at=utcnow(),
                ),
            ),
            truncated=result.truncated,
            truncation_reason="The variable limit was reached." if result.truncated else None,
        )

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        network_context = indicator.details.get(NETWORK_CONTEXT)
        if not isinstance(network_context, str):
            raise ProviderRejectedInput("Device data is recorded only within a scope's network.")
        document: Any = json_of(raw.pages[0], name=NAME)
        if not isinstance(document, dict) or not isinstance(document.get("varbinds"), list):
            raise ProviderMalformedResponse("The SNMP record has no variables.")
        return snmp_observations(
            document["varbinds"], str(document.get("agent") or indicator.value), network_context
        )
