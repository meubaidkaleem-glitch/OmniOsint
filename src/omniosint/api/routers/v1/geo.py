"""Maps and places (Phase 9).

Reading points needs ``evidence:read`` and shows only evidence the caller may
see; searching for a place sends the search text to OpenStreetMap Nominatim,
so it needs ``collection:run`` and is refused in offline mode.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from omniosint.api.deps import (
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.audit.service import record
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.core.config import Settings
from omniosint.core.errors import Conflict
from omniosint.geo.service import LAYERS, MAX_POINTS, NOTES, map_points
from omniosint.indicators.types import IndicatorType
from omniosint.providers.base import Indicator
from omniosint.providers.errors import ProviderError
from omniosint.providers.nominatim import SEARCH

router = APIRouter(prefix="/geo", tags=["geospatial"])

CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]
CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
Layer = Literal["stated_in_file", "ip_estimate", "place"]

TILES_OFF = (
    "Map tiles are off. The points are drawn on a plain grid. To show a map, set "
    "geo.tile_url; the tile server then learns which areas are viewed."
)
TILES_OFFLINE = "Map tiles are off in offline mode."
TILES_ON = "Map tiles are fetched by your browser from {origin}, which learns which areas you view."
SEARCH_CACHE_SECONDS = 24 * 3600
_search_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}


def tile_sources(settings: Settings) -> tuple[str, ...]:
    """Origins the content security policy lets images come from."""
    if settings.collection.offline_mode:
        return ()
    origin = settings.geo.tile_origin()
    return (origin,) if origin else ()


class TilesOut(BaseModel):
    enabled: bool
    url: str | None
    attribution: str
    max_zoom: int
    note: str


class GeoSettingsOut(BaseModel):
    tiles: TilesOut
    place_search: bool
    place_search_note: str
    layers: list[str]
    notes: list[str]


class MapPointOut(BaseModel):
    id: uuid.UUID = Field(description="The evidence the point comes from.")
    layer: Layer
    latitude: float
    longitude: float
    radius_m: float | None = Field(description="How approximate the point is; null if unstated.")
    precision: str
    label: str
    entity_id: uuid.UUID
    entity_type: str
    subject: str
    time: datetime | None
    time_basis: str
    source: str
    investigation_id: uuid.UUID | None
    caveat: str
    details: dict[str, Any]


class MapPointsOut(BaseModel):
    items: list[MapPointOut]
    truncated: bool
    notes: list[str]


class PlaceOut(BaseModel):
    name: str | None
    display_name: str | None
    latitude: float
    longitude: float
    bounding_box: list[float] | None = Field(description="[south, north, west, east]")
    category: str | None
    type: str | None


class PlaceSearchOut(BaseModel):
    items: list[PlaceOut]
    cached: bool
    attribution: str


@router.get(
    "/settings",
    response_model=GeoSettingsOut,
    summary="Map tiles and place search here",
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403)},
)
async def geo_settings(principal: CanRead, intel: IntelDep) -> GeoSettingsOut:
    settings = intel.settings
    offline = settings.collection.offline_mode
    origin = settings.geo.tile_origin()
    enabled = origin is not None and not offline
    note = (
        TILES_OFFLINE
        if offline and origin
        else TILES_ON.format(origin=origin)
        if enabled
        else TILES_OFF
    )
    state = intel.registry.state("nominatim")
    available = state is not None and state.status == "available"
    return GeoSettingsOut(
        tiles=TilesOut(
            enabled=enabled,
            url=settings.geo.tile_url if enabled else None,
            attribution=settings.geo.tile_attribution,
            max_zoom=settings.geo.tile_max_zoom,
            note=note,
        ),
        place_search=available,
        place_search_note=(
            "Searches are sent to OpenStreetMap Nominatim when you submit them."
            if available
            else (state.message if state else "Place search is not available.")
        ),
        layers=list(LAYERS),
        notes=list(NOTES),
    )


@router.get(
    "/points",
    response_model=MapPointsOut,
    summary="Locations in the evidence",
    description=(
        "Coordinates written into submitted images, IP geolocation estimates and place "
        "names looked up for coordinates, each with how approximate it is and a link to its "
        "evidence. Only evidence the caller may see is included."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403, 404)},
)
async def points(
    principal: CanRead,
    session: SessionDep,
    investigation_id: uuid.UUID | None = None,
    layer: Annotated[list[Layer] | None, Query()] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_POINTS)] = MAX_POINTS,
) -> MapPointsOut:
    found, truncated = await map_points(
        session,
        caller_of(principal),
        investigation_id=investigation_id,
        layers=tuple(layer or LAYERS),
        since=since,
        until=until,
        limit=limit,
    )
    items = [
        MapPointOut(
            id=point.id,
            layer=point.layer,
            latitude=point.latitude,
            longitude=point.longitude,
            radius_m=point.radius_m,
            precision=point.precision,
            label=point.label,
            entity_id=point.entity_id,
            entity_type=point.entity_type,
            subject=point.subject,
            time=point.time if isinstance(point.time, datetime) else _parse(point.time),
            time_basis=point.time_basis,
            source=point.source,
            investigation_id=point.investigation_id,
            caveat=point.caveat,
            details={key: value for key, value in point.details.items() if value is not None},
        )
        for point in found
    ]
    return MapPointsOut(items=items, truncated=truncated, notes=list(NOTES))


def _parse(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


@router.get(
    "/search",
    response_model=PlaceSearchOut,
    summary="Find a place",
    description=(
        "Sends the text to OpenStreetMap Nominatim and returns matching places, to move the "
        "map. Results are not evidence and are not stored, apart from a day's cache. Send a "
        "search only when the analyst submits one (the public instance forbids searching as "
        "the user types)."
    ),
    openapi_extra=permission_doc(Permission.COLLECTION_RUN),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403, 409, 422)},
)
async def search(
    principal: CanRun,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
    q: Annotated[str, Query(min_length=2, max_length=200)],
) -> PlaceSearchOut:
    text = " ".join(q.split())
    key = text.casefold()
    now = time.monotonic()
    cached = _search_cache.get(key)
    if cached is not None and now - cached[0] < SEARCH_CACHE_SECONDS:
        return PlaceSearchOut(
            items=[PlaceOut(**item) for item in cached[1]],
            cached=True,
            attribution="Data © OpenStreetMap contributors, ODbL 1.0.",
        )
    state = intel.registry.state("nominatim")
    if state is None or state.status != "available":
        raise Conflict(state.message if state else "Place search is not available.")
    try:
        result = await intel.manager.call(
            "nominatim",
            SEARCH.id,
            Indicator(type=IndicatorType.QUESTION, value=text, display=text),
        )
    except ProviderError as error:
        raise Conflict(f"OpenStreetMap Nominatim did not answer: {error.message}") from error
    places = [
        {
            "name": item.attributes.get("name"),
            "display_name": item.attributes.get("display_name"),
            "latitude": item.attributes["latitude"],
            "longitude": item.attributes["longitude"],
            "bounding_box": item.attributes.get("bounding_box"),
            "category": item.attributes.get("category"),
            "type": item.attributes.get("type"),
        }
        for item in result.observations or ()
    ]
    if len(_search_cache) > 500:
        _search_cache.clear()
    _search_cache[key] = (now, places)
    record(
        session,
        action="geo.place_search",
        actor=principal.actor,
        target_type="provider",
        target_id=None,
        request=info,
        details={"query": text, "results": len(places)},
    )
    await session.commit()
    return PlaceSearchOut(
        items=[PlaceOut(**item) for item in places],
        cached=False,
        attribution="Data © OpenStreetMap contributors, ODbL 1.0.",
    )
