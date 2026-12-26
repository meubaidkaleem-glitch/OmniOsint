"""What a workflow is: an ordered list of stages, each of a fixed type.

There is no scripting: a stage is one of five types implemented in
:mod:`.stages`, configured with the parameters checked here. Every stage takes
its input from the run's inputs or from one earlier stage, so a workflow is a
small directed acyclic graph drawn in order.

* ``collect``: passive collection for each indicator, in the run's case, with
  the plan's free sources or the providers named; steps that need approval are
  left out.
* ``extract``: indicators taken from what an earlier ``collect`` stage found:
  related entities of the chosen types (name servers, addresses, mail servers
  and so on).
* ``filter``: keeps the indicators that match: their types, text they contain
  or end with, values to leave out.
* ``watch``: sets up a monitoring watch for each indicator.
* ``note``: writes a note on the case listing what each stage did.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from omniosint.core.errors import ValidationFailed
from omniosint.indicators.types import IndicatorType

STAGE_TYPES = ("collect", "extract", "filter", "watch", "note")
StageType = Literal["collect", "extract", "filter", "watch", "note"]
INPUT = "input"
MAX_STAGES = 12
MAX_INPUTS = 10
MAX_INDICATORS = 50
KEY_PATTERN = r"^[a-z][a-z0-9_]{0,31}$"

STAGE_LABELS = {
    "collect": "Collect",
    "extract": "Extract related",
    "filter": "Filter",
    "watch": "Watch",
    "note": "Write a note",
}

STAGE_DESCRIPTIONS = {
    "collect": (
        "Passive collection for each indicator in the case: the plan's free sources, or the "
        "providers named. Steps that need approval are left out."
    ),
    "extract": (
        "Takes related entities of the chosen types from what a collect stage found, as new "
        "indicators. Each keeps the evidence it came from."
    ),
    "filter": "Keeps the indicators of the chosen types, or containing or ending with a text.",
    "watch": "Sets up a monitoring watch for each indicator.",
    "note": "Writes a note on the case listing what each stage did.",
}

# Related-entity types an extract stage may take, and the indicator type each
# becomes (None: recognised from the value).
EXTRACTABLE: dict[str, IndicatorType | None] = {
    "domain": IndicatorType.DOMAIN,
    "subdomain": IndicatorType.DOMAIN,
    "ip_address": None,
    "network_prefix": IndicatorType.NETWORK_PREFIX,
    "asn": IndicatorType.ASN,
    "email": IndicatorType.EMAIL,
    "url": IndicatorType.URL,
    "certificate": IndicatorType.CERTIFICATE_FINGERPRINT,
    "file_hash": IndicatorType.FILE_HASH,
    "vulnerability": IndicatorType.CVE,
    "package": IndicatorType.PACKAGE,
    "organization": IndicatorType.ORGANIZATION,
}


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CollectParams(_Params):
    providers: tuple[str, ...] | None = Field(default=None, max_length=20)
    max_indicators: int = Field(default=10, ge=1, le=25)

    @field_validator("providers")
    @classmethod
    def _names(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is not None:
            if not value:
                raise ValueError("Name at least one provider, or leave providers out.")
            if any(not re.fullmatch(r"[a-z0-9_.-]{1,64}", item) for item in value):
                raise ValueError("Provider identifiers are lower-case names such as rdap.")
        return value


class ExtractParams(_Params):
    entity_types: tuple[str, ...] = Field(min_length=1, max_length=len(EXTRACTABLE))
    relations: tuple[str, ...] | None = Field(default=None, max_length=20)
    limit: int = Field(default=25, ge=1, le=MAX_INDICATORS)

    @field_validator("entity_types")
    @classmethod
    def _types(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        unknown = sorted(set(value) - set(EXTRACTABLE))
        if unknown:
            raise ValueError(
                f"Cannot extract {', '.join(unknown)}; choose from {', '.join(EXTRACTABLE)}."
            )
        return value

    @field_validator("relations")
    @classmethod
    def _relations(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if value is not None and any(
            not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item) for item in value
        ):
            raise ValueError("Relations are lower-case names such as name_server.")
        return value


class FilterParams(_Params):
    indicator_types: tuple[IndicatorType, ...] | None = Field(default=None, max_length=30)
    contains: tuple[str, ...] = Field(default=(), max_length=20)
    ends_with: tuple[str, ...] = Field(default=(), max_length=20)
    exclude: tuple[str, ...] = Field(default=(), max_length=100)

    @field_validator("contains", "ends_with", "exclude")
    @classmethod
    def _texts(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if any(not item.strip() or len(item) > 200 for item in value):
            raise ValueError("Each text is 1 to 200 characters.")
        return tuple(item.strip().lower() for item in value)


class WatchParams(_Params):
    interval_minutes: int = Field(default=1440, ge=1, le=60 * 24 * 90)
    max_watches: int = Field(default=5, ge=1, le=10)
    notify: tuple[Literal["webhook", "email"], ...] = ()
    notify_min_severity: Literal["low", "medium", "high"] = "medium"


class NoteParams(_Params):
    heading: str = Field(default="Workflow run", min_length=1, max_length=200)


PARAMS: dict[str, type[_Params]] = {
    "collect": CollectParams,
    "extract": ExtractParams,
    "filter": FilterParams,
    "watch": WatchParams,
    "note": NoteParams,
}


class StageIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(pattern=KEY_PATTERN)
    type: StageType
    source: str = INPUT
    label: str | None = Field(default=None, max_length=120)
    params: dict[str, Any] = Field(default_factory=dict)


class DefinitionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stages: list[StageIn] = Field(min_length=1, max_length=MAX_STAGES)


@dataclass(frozen=True, slots=True)
class Stage:
    key: str
    type: str
    source: str
    label: str
    params: _Params

    def as_json(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "type": self.type,
            "source": self.source,
            "label": self.label,
            "params": self.params.model_dump(mode="json"),
        }


@dataclass(frozen=True, slots=True)
class Definition:
    stages: tuple[Stage, ...]

    def as_json(self) -> dict[str, Any]:
        return {"stages": [stage.as_json() for stage in self.stages]}

    def stage(self, key: str) -> Stage:
        for stage in self.stages:
            if stage.key == key:
                return stage
        raise KeyError(key)


def _problem(field: str, message: str) -> dict[str, str]:
    return {"field": field, "message": message}


def parse_definition(data: Any) -> Definition:
    """Check a definition and return it with every parameter filled in.

    Raises :class:`ValidationFailed` with one detail per problem."""
    try:
        raw = DefinitionIn.model_validate(data)
    except ValidationError as error:
        raise ValidationFailed(
            "The workflow definition is not valid.",
            details=[
                _problem(
                    ".".join(str(part) for part in item["loc"]) or "definition",
                    str(item["msg"]),
                )
                for item in error.errors()[:20]
            ],
        ) from None
    problems: list[dict[str, str]] = []
    stages: list[Stage] = []
    types: dict[str, str] = {}
    for index, item in enumerate(raw.stages):
        where = f"stages.{index}"
        if item.key == INPUT or item.key in types:
            problems.append(_problem(f"{where}.key", f"The key {item.key!r} is already used."))
        if item.source != INPUT and item.source not in types:
            problems.append(
                _problem(
                    f"{where}.source",
                    f"Stage {item.key!r} reads from {item.source!r}, which is not an earlier "
                    "stage.",
                )
            )
        elif item.type == "extract" and types.get(item.source) != "collect":
            problems.append(
                _problem(
                    f"{where}.source",
                    f"Stage {item.key!r} extracts from what a collect stage found; "
                    f"{item.source!r} is not one.",
                )
            )
        try:
            params = PARAMS[item.type].model_validate(item.params)
        except ValidationError as error:
            for detail in error.errors()[:5]:
                loc = ".".join(str(part) for part in detail["loc"])
                problems.append(
                    _problem(f"{where}.params{'.' + loc if loc else ''}", str(detail["msg"]))
                )
            params = None
        types.setdefault(item.key, item.type)
        if params is not None:
            stages.append(
                Stage(
                    key=item.key,
                    type=item.type,
                    source=item.source,
                    label=(item.label or "").strip() or STAGE_LABELS[item.type],
                    params=params,
                )
            )
    if problems:
        raise ValidationFailed("The workflow definition is not valid.", details=problems[:20])
    return Definition(stages=tuple(stages))


def stage_catalogue() -> list[dict[str, Any]]:
    """The stage types and their parameters' JSON Schemas, for the builder."""
    return [
        {
            "type": kind,
            "label": STAGE_LABELS[kind],
            "description": STAGE_DESCRIPTIONS[kind],
            "params_schema": PARAMS[kind].model_json_schema(),
        }
        for kind in STAGE_TYPES
    ]


EXAMPLE_DEFINITION: dict[str, Any] = {
    "stages": [
        {"key": "lookup", "type": "collect", "source": INPUT},
        {
            "key": "servers",
            "type": "extract",
            "source": "lookup",
            "params": {"entity_types": ["domain", "ip_address"]},
        },
        {"key": "servers_lookup", "type": "collect", "source": "servers"},
        {"key": "summary", "type": "note", "source": "servers_lookup"},
    ]
}
