"""OpenStreetMap Nominatim: place names for coordinates, and place search.

``GET {base}/reverse?lat=&lon=&format=jsonv2&zoom=&addressdetails=1`` answers
the OpenStreetMap feature at the point (at ``zoom`` 14, a neighbourhood),
with ``display_name``, ``address`` parts, the feature's own ``lat``/``lon``
and ``boundingbox``; a point with nothing near it answers ``{"error":
"Unable to geocode"}``. ``GET {base}/search?q=&format=jsonv2&limit=`` answers
a list of such features.

The public instance's usage policy (https://operations.osmfoundation.org/
policies/nominatim/) allows at most one request a second, needs an
identifying User-Agent, asks for results to be cached, and forbids
search-as-you-type: searches are sent only when the analyst submits one.
A place name says what is at a point; it says nothing about who was there.
"""

from __future__ import annotations

from typing import Any

from omniosint.core.config import GeoSettings, Settings
from omniosint.indicators.geo import coordinate_key
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import check_answer, mapping, text_of
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    ProviderMetadata,
    RateLimit,
    RawResult,
)
from omniosint.providers.common import compact, http_of, json_of, page_of
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse

NAME = "OpenStreetMap Nominatim"
LICENCE = "Data © OpenStreetMap contributors, ODbL 1.0."
PLACE_NOTE = (
    "The named area around the coordinates, from OpenStreetMap. It says what is at the "
    "point, not who was there or when."
)
MAX_SEARCH_RESULTS = 10
ADDRESS_PARTS = (
    "quarter",
    "neighbourhood",
    "suburb",
    "village",
    "town",
    "city",
    "municipality",
    "county",
    "state_district",
    "state",
    "region",
    "postcode",
    "country",
    "country_code",
)

REVERSE = Capability(
    id="nominatim.reverse",
    name="Place name (OpenStreetMap)",
    description="The named area at a pair of coordinates, with its address parts.",
    accepts=frozenset({IndicatorType.COORDINATES}),
    cache_ttl_seconds=30 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)
SEARCH = Capability(
    id="nominatim.search",
    name="Place search (OpenStreetMap)",
    description="Places matching a name, for moving the map. Not recorded as evidence.",
    accepts=frozenset({IndicatorType.QUESTION}),
    cache_ttl_seconds=7 * 24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
    max_results=MAX_SEARCH_RESULTS,
    on_request=True,
)


def _number(value: Any) -> float | None:
    try:
        number = float(str(value))
    except (TypeError, ValueError):
        return None
    return number if -180.0 <= number <= 180.0 else None


def _box(value: Any) -> list[float] | None:
    """``[south, north, west, east]`` as numbers, or ``None``."""
    if not isinstance(value, list) or len(value) != 4:
        return None
    numbers = [_number(item) for item in value]
    return None if any(item is None for item in numbers) else [float(n or 0) for n in numbers]


def place_of(item: dict[str, Any]) -> dict[str, Any]:
    """The parts of a Nominatim feature that are kept."""
    address = mapping(item.get("address"))
    return compact(
        {
            "name": text_of(item.get("name"), 300),
            "display_name": text_of(item.get("display_name"), 600),
            "category": text_of(item.get("category"), 64),
            "type": text_of(item.get("type"), 64),
            "place_rank": item.get("place_rank")
            if isinstance(item.get("place_rank"), int)
            else None,
            "latitude": _number(item.get("lat")),
            "longitude": _number(item.get("lon")),
            "bounding_box": _box(item.get("boundingbox")),
            "address": compact({key: text_of(address.get(key), 200) for key in ADDRESS_PARTS}),
            "osm_type": text_of(item.get("osm_type"), 16),
            "osm_id": item.get("osm_id") if isinstance(item.get("osm_id"), int) else None,
        }
    )


class NominatimProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="nominatim",
        name=NAME,
        category="geospatial",
        version="1.0",
        description="Place names for coordinates, and place search, from OpenStreetMap.",
        capabilities=(REVERSE, SEARCH),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=1),
        homepage_url="https://nominatim.org/release-docs/latest/api/Overview/",
        terms_note=(
            "OpenStreetMap data under the ODbL. The public instance allows light use only "
            "(one request a second, no bulk or as-you-type searches); results are cached."
        ),
        source_kind="api",
        verified_live=True,
    )

    def __init__(self, settings: GeoSettings | None = None) -> None:
        self._settings = settings or GeoSettings()

    @classmethod
    def from_settings(cls, settings: Settings) -> NominatimProvider:
        return cls(settings.geo)

    @property
    def base_url(self) -> str:
        return self._settings.nominatim_url

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        http = http_of(context)
        if context.capability.id == SEARCH.id:
            response = await http.get(
                f"{self.base_url}/search",
                params={
                    "q": indicator.value[:300],
                    "format": "jsonv2",
                    "limit": str(MAX_SEARCH_RESULTS),
                    "addressdetails": "1",
                    "accept-language": "en",
                },
            )
        else:
            latitude, _, longitude = indicator.value.partition(",")
            response = await http.get(
                f"{self.base_url}/reverse",
                params={
                    "lat": latitude.strip(),
                    "lon": longitude.strip(),
                    "format": "jsonv2",
                    "zoom": str(self._settings.reverse_zoom),
                    "addressdetails": "1",
                    "accept-language": "en",
                },
            )
        check_answer(response, name=NAME, authenticated=False)
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        document = json_of(page, name=NAME)
        if capability.id == SEARCH.id:
            if not isinstance(document, list):
                raise ProviderMalformedResponse("Nominatim's search answer is not a list.")
            places = [place_of(mapping(item)) for item in document[:MAX_SEARCH_RESULTS]]
            return [
                Observation(
                    kind="geo.search_result",
                    entity_type=EntityType.GEOGRAPHIC_LOCATION,
                    entity_value=coordinate_key(place["latitude"], place["longitude"]),
                    entity_display=place.get("display_name"),
                    attributes={**place, "licence": LICENCE},
                    source_url=page.source_url,
                    raw_pointer=f"/pages/0/{index}",
                )
                for index, place in enumerate(places)
                if place.get("latitude") is not None and place.get("longitude") is not None
            ]
        answer = mapping(document)
        if answer.get("error"):
            attributes: dict[str, Any] = {
                "no_record": True,
                "note": "OpenStreetMap has no named place at these coordinates (open water, "
                "or nothing mapped nearby).",
            }
        else:
            place = place_of(answer)
            if place.get("latitude") is None:
                raise ProviderMalformedResponse("Nominatim's answer has no position.")
            attributes = {
                **place,
                "zoom": self._settings.reverse_zoom,
                "precision": "neighbourhood" if self._settings.reverse_zoom <= 14 else "street",
                "licence": LICENCE,
                "note": PLACE_NOTE,
            }
        return [
            Observation(
                kind="geo.place",
                entity_type=EntityType.GEOGRAPHIC_LOCATION,
                entity_value=indicator.value,
                entity_display=attributes.get("display_name"),
                attributes=attributes,
                source_url=page.source_url,
                raw_pointer="/pages/0",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            response = await http_of(context).get(
                f"{self.base_url}/status", params={"format": "json"}
            )
            check_answer(response, name=NAME, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered.")
