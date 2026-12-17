"""The common shape of threat intelligence observations (Phase 6).

VirusTotal, AbuseIPDB, GreyNoise, OTX, URLhaus, ThreatFox and MalwareBazaar
each answer "what do you know about this indicator?" in their own terms. Their
adapters write one ``threat.verdict`` observation per answer:

* ``status``: ``flagged`` (the provider lists or detects it as malicious or
  abusive), ``not_flagged`` (it knows the indicator and does not), ``benign``
  (it positively lists it as a known benign service), or ``no_record`` (it
  has nothing on it).
* ``summary``: the provider's finding in its own terms ("3 of 92 engines",
  "abuse confidence 87% from 40 reports"), never rewritten into a score.

A verdict is the provider's opinion from its own data. Providers disagree,
lists contain false positives, and absence from a list is not evidence that
an indicator is safe.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Literal

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.base import Indicator, Observation, RelatedEntity
from omniosint.providers.common import compact

VERDICT = "threat.verdict"
Status = Literal["flagged", "not_flagged", "benign", "no_record"]

ENTITY: dict[IndicatorType, EntityType] = {
    IndicatorType.IPV4: EntityType.IP_ADDRESS,
    IndicatorType.IPV6: EntityType.IP_ADDRESS,
    IndicatorType.DOMAIN: EntityType.DOMAIN,
    IndicatorType.URL: EntityType.URL,
    IndicatorType.FILE_HASH: EntityType.FILE_HASH,
}


def subject(indicator: Indicator) -> tuple[EntityType, str]:
    entity_type = indicator.entity_type or ENTITY.get(indicator.type, EntityType.THREAT_INDICATOR)
    return entity_type, indicator.value


def verdict(
    indicator: Indicator,
    *,
    provider: str,
    status: Status,
    summary: str,
    details: Mapping[str, Any] | None = None,
    tags: Iterable[Any] = (),
    first_seen: Any = None,
    last_seen: Any = None,
    link: str | None = None,
    related: Iterable[RelatedEntity] = (),
    source_url: str | None = None,
    raw_pointer: str | None = "/pages/0",
    original: Mapping[str, Any] | None = None,
) -> Observation:
    entity_type, value = subject(indicator)
    attributes = compact(
        {
            "provider": provider,
            "status": status,
            "summary": summary[:300],
            "tags": sorted({str(tag)[:80] for tag in tags if tag})[:40],
            "first_seen": str(first_seen)[:40] if first_seen else None,
            "last_seen": str(last_seen)[:40] if last_seen else None,
            "link": link,
            **(details or {}),
        }
    )
    return Observation(
        kind=VERDICT,
        entity_type=entity_type,
        entity_value=value,
        attributes=attributes,
        related=tuple(related),
        source_url=source_url,
        raw_pointer=raw_pointer,
        original=dict(original or {}),
    )
