"""Phone numbers: what Google's libphonenumber knows, entirely offline.

Validity, country, number type, the area the number range belongs to, its time
zones, and the carrier the range was originally allocated to. Nothing is sent
anywhere. None of it identifies a subscriber: numbers are ported between
carriers, and the area of a range is not where a phone or its user is.
"""

from __future__ import annotations

import asyncio
import functools
import importlib
import json
from types import ModuleType
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType

from omniosint.core.timeutil import utcnow
from omniosint.indicators.types import EntityType, IndicatorType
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
from omniosint.providers.common import compact
from omniosint.providers.errors import ProviderMalformedResponse, ProviderRejectedInput

TYPE_LABELS = {
    PhoneNumberType.FIXED_LINE: "fixed line",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed line or mobile",
    PhoneNumberType.TOLL_FREE: "toll free",
    PhoneNumberType.PREMIUM_RATE: "premium rate",
    PhoneNumberType.SHARED_COST: "shared cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "personal number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "universal access number",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}
CAVEATS = (
    "Nothing here identifies the subscriber; no subscriber records are consulted.",
    "The carrier is the one the number range was originally allocated to. Numbers are "
    "ported between carriers, so it may not be the current carrier.",
    "The location is the area the number range belongs to, not where the phone or its user is.",
)

METADATA = Capability(
    id="libphonenumber.metadata",
    name="Number validation and range metadata",
    description=(
        "Validity, country, number type, range area, time zones and original range "
        "carrier of a phone number, from libphonenumber's offline data."
    ),
    accepts=frozenset({IndicatorType.PHONE}),
    cache_ttl_seconds=30 * 24 * 3600,
    timeout_seconds=10.0,
    max_pages=1,
)


@functools.cache
def range_tables() -> tuple[ModuleType, ModuleType, ModuleType]:
    """The geocoder, carrier and time zone tables, loaded on first use.

    The geocoder's tables take about 100 MB of memory, so they are loaded when a
    number is first looked up rather than in every process that imports the
    provider registry (the server, the worker and each command).
    """
    return (
        importlib.import_module("phonenumbers.geocoder"),
        importlib.import_module("phonenumbers.carrier"),
        importlib.import_module("phonenumbers.timezone"),
    )


def describe(e164: str) -> dict[str, Any]:
    """What the library says about ``e164``, as plain data."""
    try:
        number = phonenumbers.parse(e164, None)
    except phonenumbers.NumberParseException as error:
        raise ProviderRejectedInput(f"libphonenumber cannot read this number: {error}.") from error
    geocoder, carrier, timezone = range_tables()
    number_type = phonenumbers.number_type(number)
    zones = [zone for zone in timezone.time_zones_for_number(number) if zone != "Etc/Unknown"]
    return {
        "library": "phonenumbers (Python port of libphonenumber)",
        "library_version": phonenumbers.__version__,
        "e164": phonenumbers.format_number(number, PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(number, PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(number, PhoneNumberFormat.NATIONAL),
        "country_code": number.country_code,
        "region": phonenumbers.region_code_for_number(number),
        "valid": phonenumbers.is_valid_number(number),
        "possible": phonenumbers.is_possible_number(number),
        "number_type": TYPE_LABELS.get(number_type, "unknown"),
        "range_area": geocoder.description_for_number(number, "en") or None,
        "range_carrier": carrier.name_for_number(number, "en") or None,
        "time_zones": zones,
    }


class PhoneNumberProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="libphonenumber",
        name="libphonenumber",
        category="phone",
        version="1.1",
        description=(
            "Google's phone number library, run locally: validation, formatting, "
            "number type and range metadata. Nothing leaves this computer."
        ),
        capabilities=(METADATA,),
        rate_limit=RateLimit(requests=100, per_seconds=1.0, burst=100),
        homepage_url="https://github.com/google/libphonenumber",
        terms_note=(
            "Apache 2.0. Carrier data reflects the original allocation of a number range, "
            "not the current carrier of a number."
        ),
        source_kind="local",
        uses_network=False,
        verified_live=True,
    )

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        # Off the event loop: the first call loads the range tables.
        document = await asyncio.to_thread(describe, indicator.value)
        return RawResult(
            pages=(
                RawPage(
                    content=json.dumps(document, sort_keys=True).encode(),
                    content_type="application/json",
                    received_at=utcnow(),
                ),
            )
        )

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        try:
            document = json.loads(raw.pages[0].content)
        except (ValueError, IndexError) as error:
            raise ProviderMalformedResponse("The library's answer could not be read.") from error
        attributes = compact(
            {
                key: document.get(key)
                for key in (
                    "e164",
                    "international",
                    "national",
                    "country_code",
                    "region",
                    "number_type",
                    "range_area",
                    "range_carrier",
                    "time_zones",
                )
            }
        )
        attributes["valid"] = bool(document.get("valid"))
        attributes["possible"] = bool(document.get("possible"))
        attributes["caveats"] = list(CAVEATS)
        if not attributes["valid"]:
            attributes["validity_note"] = (
                "Not a valid number for its country's numbering plan: it may be unallocated, "
                "reserved (for example for drama), or mistyped."
            )
        # The carrier the number's range was allocated to: a candidate link to an
        # organisation, since numbers are ported between carriers.
        carrier_name = attributes.get("range_carrier") if attributes["valid"] else None
        related = (
            (
                RelatedEntity(
                    type=EntityType.ORGANIZATION,
                    value=str(carrier_name),
                    relation="number_range_holder",
                ),
            )
            if carrier_name
            else ()
        )
        return [
            Observation(
                kind="phone.metadata",
                entity_type=EntityType.PHONE,
                entity_value=str(document.get("e164") or indicator.value),
                attributes=attributes,
                related=related,
                raw_pointer="/pages/0",
                original={"library_version": document.get("library_version")},
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        sample = await asyncio.to_thread(describe, "+442079460000")
        if not sample["valid"]:
            return HealthResult(status="failed", detail="The library rejected a known number.")
        return HealthResult(
            status="ok", detail=f"libphonenumber {phonenumbers.__version__} is loaded."
        )
