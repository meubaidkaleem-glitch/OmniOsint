"""Locations the evidence states or estimates, for the map.

Three kinds of evidence carry a location, and each is shown as what it is:

* ``stated_in_file``: coordinates written into an image (EXIF GPS). The file's
  own claim, which can be edited; not proof that anyone was there.
* ``ip_estimate``: where a geolocation database places a network, usually to
  a city or only a country. Never where a person or device is.
* ``place``: the named area OpenStreetMap has at coordinates investigated.

Every point links to its evidence. There is no live tracking: nothing here
follows a person or device over time; points are evidence already collected.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases import service as cases
from omniosint.cases.access import Caller, visibility_for
from omniosint.database.models import Entity, Evidence, InvestigationEvidence
from omniosint.files.service import EMBEDDED_LOCATION, LOCATION_CAVEAT

IP_ESTIMATE = "geo.estimate"
PLACE = "geo.place"
LAYERS = ("stated_in_file", "ip_estimate", "place")
MAX_POINTS = 5000
CITY_RADIUS_M = 25_000
COUNTRY_RADIUS_M = 500_000
IP_CAVEAT = (
    "An estimate of where the network is used, from a geolocation database: often only "
    "the city or the country. It is never the location of a person or a device."
)
PLACE_CAVEAT = "The named area OpenStreetMap has at investigated coordinates."
NOTES = (
    "Points are evidence already collected; nothing is tracked live.",
    "Circles show how approximate a point is. A point without a circle has no stated "
    "precision, which does not make it exact.",
)


@dataclass(slots=True)
class MapPoint:
    id: uuid.UUID
    layer: str
    latitude: float
    longitude: float
    radius_m: float | None
    precision: str
    label: str
    entity_id: uuid.UUID
    entity_type: str
    subject: str
    time: datetime | str | None
    time_basis: str
    source: str
    investigation_id: uuid.UUID | None
    caveat: str
    details: dict[str, Any]


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    radius = 6_371_000.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi, dlambda = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def _coordinates(value: Any, other: Any) -> tuple[float, float] | None:
    try:
        latitude, longitude = float(value), float(other)
    except (TypeError, ValueError):
        return None
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return None
    return latitude, longitude


def _from_key(key: str) -> tuple[float, float] | None:
    latitude, _, longitude = key.partition(",")
    return _coordinates(latitude, longitude)


def _point(item: Evidence, entity: Entity) -> MapPoint | None:
    values: dict[str, Any] = (item.normalized or {}).get("attributes") or {}
    kind = item.observation_kind
    if kind == EMBEDDED_LOCATION:
        place = _coordinates(values.get("latitude"), values.get("longitude"))
        if place is None:
            return None
        accuracy = values.get("accuracy_m")
        gps_time = values.get("timestamp_utc")
        return MapPoint(
            id=item.id,
            layer="stated_in_file",
            latitude=place[0],
            longitude=place[1],
            radius_m=float(accuracy) if isinstance(accuracy, int | float) else None,
            precision="as stated in the file",
            label=f"Stated in {values.get('file_name') or 'a file'}",
            entity_id=entity.id,
            entity_type=entity.type,
            subject=str(values.get("file_name") or values.get("file_sha256") or "file")[:200],
            time=gps_time or item.collected_at,
            time_basis="GPS time in the file" if gps_time else "when the file was analysed",
            source="EXIF GPS in a submitted image",
            investigation_id=item.investigation_id,
            caveat=LOCATION_CAVEAT,
            details={
                "file_sha256": values.get("file_sha256"),
                "altitude_m": values.get("altitude_m"),
            },
        )
    if kind == IP_ESTIMATE:
        if not values.get("located"):
            return None
        place = _coordinates(values.get("latitude"), values.get("longitude"))
        if place is None:
            return None
        city = values.get("city")
        precision = values.get("precision") or ("city" if city else "country")
        where = ", ".join(str(part) for part in (city, values.get("country")) if part)
        return MapPoint(
            id=item.id,
            layer="ip_estimate",
            latitude=place[0],
            longitude=place[1],
            radius_m=float(CITY_RADIUS_M if precision == "city" else COUNTRY_RADIUS_M),
            precision=f"{precision} (estimate)",
            label=f"{entity.display_name}: {where or 'estimated'}",
            entity_id=entity.id,
            entity_type=entity.type,
            subject=entity.display_name,
            time=item.collected_at,
            time_basis="when the estimate was collected",
            source=str(values.get("source") or item.provider_id or item.source_id),
            investigation_id=item.investigation_id,
            caveat=IP_CAVEAT,
            details={"country": values.get("country"), "city": city},
        )
    if kind == PLACE:
        if values.get("no_record"):
            return None
        place = _from_key(entity.canonical_key)
        if place is None:
            return None
        radius = None
        box = values.get("bounding_box")
        if isinstance(box, list) and len(box) == 4:
            south, north, west, east = (float(part) for part in box)
            radius = haversine_m(south, west, north, east) / 2
        return MapPoint(
            id=item.id,
            layer="place",
            latitude=place[0],
            longitude=place[1],
            radius_m=round(radius) if radius else None,
            precision=str(values.get("precision") or "named area"),
            label=str(values.get("display_name") or entity.display_name)[:300],
            entity_id=entity.id,
            entity_type=entity.type,
            subject=entity.display_name,
            time=item.collected_at,
            time_basis="when the place name was looked up",
            source="OpenStreetMap Nominatim",
            investigation_id=item.investigation_id,
            caveat=PLACE_CAVEAT,
            details={"address": values.get("address") or {}},
        )
    return None


def moment(point: MapPoint) -> datetime | None:
    """The point's time as an aware datetime (``None`` if unreadable)."""
    if isinstance(point.time, datetime):
        return point.time if point.time.tzinfo else point.time.replace(tzinfo=UTC)
    try:
        value = datetime.fromisoformat(str(point.time))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def map_points(
    session: AsyncSession,
    caller: Caller,
    *,
    investigation_id: str | uuid.UUID | None = None,
    layers: tuple[str, ...] = LAYERS,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = MAX_POINTS,
) -> tuple[list[MapPoint], bool]:
    """Points the caller may see, newest first, and whether the list was cut."""
    kinds = {
        "stated_in_file": EMBEDDED_LOCATION,
        "ip_estimate": IP_ESTIMATE,
        "place": PLACE,
    }
    wanted = [kinds[layer] for layer in layers if layer in kinds]
    visibility = await visibility_for(session, caller)
    query = (
        select(Evidence, Entity)
        .join(Entity, Entity.id == Evidence.entity_id)
        .where(
            Evidence.observation_kind.in_(wanted),
            Evidence.is_simulated.is_(False),
            Entity.deleted_at.is_(None),
            visibility.evidence(),
        )
    )
    if investigation_id is not None:
        case = (await cases.open_case(session, investigation_id, caller)).case
        query = query.where(
            Evidence.id.in_(
                select(InvestigationEvidence.evidence_id).where(
                    InvestigationEvidence.investigation_id == case.id
                )
            )
        )
    rows = (
        await session.execute(
            query.order_by(Evidence.collected_at.desc(), Evidence.id.desc()).limit(limit + 1)
        )
    ).all()
    truncated = len(rows) > limit
    points = [point for item, entity in rows[:limit] if (point := _point(item, entity))]
    # The newest estimate of each IP address only: older ones repeat it.
    seen: set[tuple[str, uuid.UUID]] = set()
    unique = []
    for point in points:
        key = (point.layer, point.entity_id)
        if point.layer == "ip_estimate" and key in seen:
            continue
        seen.add(key)
        unique.append(point)
    if since is not None or until is not None:

        def within(point: MapPoint) -> bool:
            when = moment(point)
            if when is None:
                return False
            return (since is None or when >= since) and (until is None or when <= until)

        unique = [point for point in unique if within(point)]
    return unique, truncated
