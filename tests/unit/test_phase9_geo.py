"""Phase 9: place names, map points and map settings.

Nominatim is tested on answers recorded from the public instance
(``tests/fixtures/providers/nominatim_*``): a landmark, open water and a
landmark's name.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from omniosint.api.middleware import content_security_policy
from omniosint.core.config import GeoSettings
from omniosint.files.service import EMBEDDED_LOCATION
from omniosint.geo.service import IP_ESTIMATE, PLACE, _point, haversine_m
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.http import USER_AGENT
from omniosint.providers import nominatim
from omniosint.providers.catalog import load_catalogue
from omniosint.providers.registry import ProviderRegistry
from tests.replay import replay_client
from tests.unit.test_phase5_providers import run


# --------------------------------------------------------------------------- Nominatim
async def test_reverse_geocoding_names_the_area_at_neighbourhood_level() -> None:
    client, transport = replay_client("nominatim_reverse_westminster")
    [place], _raw = await run(
        nominatim.NominatimProvider(), nominatim.REVERSE, "51.5007,-0.1246", client=client
    )
    assert "zoom=14" in transport.requests[0]
    assert place.kind == "geo.place" and place.entity_type is EntityType.GEOGRAPHIC_LOCATION
    assert place.entity_value == "51.5007,-0.1246"
    attributes = place.attributes
    assert attributes["name"] == "Westminster"
    assert attributes["address"]["country"] == "United Kingdom"
    assert attributes["precision"] == "neighbourhood"
    assert "not who was there" in attributes["note"] and "ODbL" in attributes["licence"]
    assert len(attributes["bounding_box"]) == 4


async def test_open_water_is_a_record_of_nothing() -> None:
    client, _ = replay_client("nominatim_reverse_ocean")
    [place], _raw = await run(
        nominatim.NominatimProvider(), nominatim.REVERSE, "0,-30", client=client
    )
    assert place.attributes["no_record"] is True


async def test_place_search_lists_places_and_is_never_planned() -> None:
    client, _ = replay_client("nominatim_search_eiffel")
    places, _raw = await run(
        nominatim.NominatimProvider(),
        nominatim.SEARCH,
        "Eiffel Tower",
        client=client,
        wanted=IndicatorType.QUESTION,
    )
    assert places and places[0].attributes["name"] == "Eiffel Tower"
    assert 48.8 < places[0].attributes["latitude"] < 48.9
    registry = ProviderRegistry(load_catalogue(), adapters=[nominatim.NominatimProvider()])
    planned = {option.capability.id for option in registry.options_for(IndicatorType.QUESTION)}
    assert nominatim.SEARCH.id not in planned
    assert nominatim.REVERSE.id in {
        option.capability.id for option in registry.options_for(IndicatorType.COORDINATES)
    }


def test_a_self_hosted_instance_and_a_stricter_zoom_can_be_configured() -> None:
    adapter = nominatim.NominatimProvider(
        GeoSettings(nominatim_url="https://geo.example.internal/", reverse_zoom=10)
    )
    assert adapter.base_url == "https://geo.example.internal"
    assert nominatim.NominatimProvider.metadata.rate_limit.rate == 1.0
    assert "self-hosted OSINT platform" in USER_AGENT


# --------------------------------------------------------------------------- tiles
def test_tiles_are_off_by_default_and_only_https_templates_are_accepted() -> None:
    assert GeoSettings().tile_url is None and GeoSettings().tile_origin() is None
    settings = GeoSettings(tile_url="https://{s}.tiles.example.net/{z}/{x}/{y}.png")
    assert settings.tile_origin() == "https://*.tiles.example.net"
    for bad in ("http://tiles.example.net/{z}/{x}/{y}.png", "https://tiles.example.net/a.png"):
        with pytest.raises(ValidationError):
            GeoSettings(tile_url=bad)
    assert "img-src 'self' data: blob:;" in content_security_policy()
    assert "img-src 'self' data: blob: https://*.tiles.example.net;" in content_security_policy(
        ("https://*.tiles.example.net",)
    )


# --------------------------------------------------------------------------- map points
def _evidence(kind: str, attributes: dict[str, Any]) -> Any:
    return SimpleNamespace(
        id=uuid.uuid4(),
        observation_kind=kind,
        normalized={"attributes": attributes},
        collected_at=datetime(2024, 6, 1, tzinfo=UTC),
        investigation_id=None,
        provider_id="ripestat",
        source_id="ripestat",
    )


def _entity(entity_type: str, key: str) -> Any:
    return SimpleNamespace(id=uuid.uuid4(), type=entity_type, canonical_key=key, display_name=key)


def test_points_carry_their_precision_and_caveat() -> None:
    stated = _point(
        _evidence(
            EMBEDDED_LOCATION,
            {
                "latitude": 51.5,
                "longitude": -0.1275,
                "file_name": "a.jpg",
                "timestamp_utc": "2024-05-01T11:30:00+00:00",
            },
        ),
        _entity("geographic_location", "51.5,-0.1275"),
    )
    assert stated is not None and stated.layer == "stated_in_file"
    assert stated.radius_m is None and "not proof" in stated.caveat
    assert stated.time_basis == "GPS time in the file"
    city = _point(
        _evidence(
            IP_ESTIMATE,
            {
                "located": True,
                "latitude": 52.37,
                "longitude": 4.9,
                "city": "Amsterdam",
                "country": "NL",
                "precision": "city",
            },
        ),
        _entity("ip_address", "193.0.6.139"),
    )
    assert city is not None and city.radius_m == 25_000 and "never the location" in city.caveat
    country = _point(
        _evidence(
            IP_ESTIMATE,
            {
                "located": True,
                "latitude": 37.75,
                "longitude": -97.8,
                "country": "US",
                "precision": "country",
            },
        ),
        _entity("ip_address", "8.8.8.8"),
    )
    assert country is not None and country.radius_m == 500_000
    unknown = _point(_evidence(IP_ESTIMATE, {"located": False}), _entity("ip_address", "192.0.2.1"))
    assert unknown is None
    place = _point(
        _evidence(
            PLACE, {"display_name": "Westminster", "bounding_box": [51.49, 51.51, -0.14, -0.12]}
        ),
        _entity("geographic_location", "51.5007,-0.1246"),
    )
    assert place is not None and 1000 < (place.radius_m or 0) < 2000


def test_haversine() -> None:
    assert abs(haversine_m(51.5, -0.12, 48.85, 2.29) - 343_000) < 3000
