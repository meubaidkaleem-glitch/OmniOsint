"""AlienVault OTX: which community "pulses" mention an indicator.

DirectConnect API (https://otx.alienvault.com/api): ``GET
https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general`` where
the section is ``IPv4``, ``IPv6``, ``domain``, ``hostname``, ``url`` or
``file``. It answers without a key (checked from this build environment); a
key goes in ``X-OTX-API-KEY``. The answer carries ``pulse_info`` (``count``
and ``pulses[]`` with ``id``, ``name``, ``created``, ``modified``, ``tags``,
``adversary``, ``malware_families``, ``TLP``), ``validation`` (OTX's own
allowlist notes, e.g. a well-known domain) and ``false_positive`` reports.

A pulse is a user-contributed collection of indicators; benign infrastructure
appears in many pulses (example.com was in 50 when checked), so a pulse count
is context, not a verdict. An indicator on OTX's allowlist is marked ``benign``;
one with other validation notes (a popularity rank) is not flagged; only one
with pulses and no validation note is marked ``flagged``.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import check_answer, mapping, text_of, texts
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
from omniosint.providers.common import compact, http_of, json_of, page_of, public_domain
from omniosint.providers.errors import ProviderError, ProviderMalformedResponse
from omniosint.providers.threat import Status, verdict

BASE = "https://otx.alienvault.com/api/v1"
NAME = "AlienVault OTX"
KEY = "otx.api_key"
MAX_PULSES = 20

GENERAL = Capability(
    id="otx.general",
    name="Community pulses (AlienVault OTX)",
    description=(
        "How many OTX community pulses mention an address, domain, host, URL or file hash, "
        "the most recent of them, and OTX's own allowlist notes."
    ),
    accepts=frozenset(
        {
            IndicatorType.IPV4,
            IndicatorType.IPV6,
            IndicatorType.DOMAIN,
            IndicatorType.URL,
            IndicatorType.FILE_HASH,
        }
    ),
    cache_ttl_seconds=24 * 3600,
    timeout_seconds=30.0,
    max_pages=1,
)


def section_of(indicator: Indicator) -> str:
    if indicator.type is IndicatorType.IPV4:
        return "IPv4"
    if indicator.type is IndicatorType.IPV6:
        return "IPv6"
    if indicator.type is IndicatorType.DOMAIN:
        return "hostname" if indicator.entity_type is EntityType.SUBDOMAIN else "domain"
    if indicator.type is IndicatorType.URL:
        return "url"
    return "file"


def pulse_of(record: Any) -> dict[str, Any] | None:
    pulse = mapping(record)
    if not pulse.get("id"):
        return None
    return compact(
        {
            "id": text_of(pulse.get("id"), 40),
            "name": text_of(pulse.get("name"), 300),
            "created": text_of(pulse.get("created"), 40),
            "modified": text_of(pulse.get("modified"), 40),
            "adversary": text_of(pulse.get("adversary"), 200),
            "malware_families": [
                text_of(mapping(family).get("display_name") or family, 120)
                for family in pulse.get("malware_families") or []
                if family
            ][:10]
            or None,
            "tlp": text_of(pulse.get("TLP") or pulse.get("tlp"), 16),
            "tags": texts(pulse.get("tags"))[:15] or None,
            "link": f"https://otx.alienvault.com/pulse/{pulse['id']}",
        }
    )


class OtxProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="otx",
        name=NAME,
        category="threat",
        version="1.0",
        description="AlienVault OTX community pulses that mention an indicator.",
        capabilities=(GENERAL,),
        rate_limit=RateLimit(requests=1, per_seconds=1.0, burst=2),
        homepage_url="https://otx.alienvault.com/api",
        terms_note=(
            "Indicator lookups answer without a key; a free OTX key can be added. Pulses are "
            "contributed by the community and include benign infrastructure."
        ),
        optional_credential_names=(KEY,),
        credential_help=((KEY, "The OTX key on your OTX account settings page."),),
        source_kind="api",
        verified_live=True,
    )

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        if indicator.type is IndicatorType.DOMAIN:
            return public_domain(indicator.value)
        if indicator.type in (IndicatorType.IPV4, IndicatorType.IPV6) and not indicator.details.get(
            "public", True
        ):
            return "Not a public address; reputation services have nothing on it."
        return None

    def _headers(self, context: CollectionContext) -> dict[str, str]:
        key = context.credentials.get(KEY)
        return {"X-OTX-API-KEY": key} if key else {}

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        value = (
            quote(indicator.value, safe="")
            if indicator.type is IndicatorType.URL
            else indicator.value
        )
        response = await http_of(context).get(
            f"{BASE}/indicators/{section_of(indicator)}/{value}/general",
            headers=self._headers(context),
        )
        check_answer(
            response, name=NAME, authenticated=bool(context.credentials.get(KEY)), allow=(404,)
        )
        return RawResult(pages=(page_of(response),))

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        page = raw.pages[0]
        if page.status_code == 404:
            return [
                verdict(
                    indicator,
                    provider=NAME,
                    status="no_record",
                    summary="OTX has no record of this.",
                    source_url=page.source_url,
                )
            ]
        document = mapping(json_of(page, name=NAME))
        if "pulse_info" not in document:
            raise ProviderMalformedResponse("OTX's answer has no pulse information.")
        info = mapping(document.get("pulse_info"))
        count = int(info.get("count") or 0)
        pulses = [p for p in (pulse_of(r) for r in info.get("pulses") or []) if p]
        pulses.sort(key=lambda p: str(p.get("modified") or ""), reverse=True)
        validation = [
            text_of(mapping(v).get("message") or mapping(v).get("name"), 200)
            for v in document.get("validation") or []
        ]
        validation = [v for v in validation if v]
        false_positive = [
            text_of(mapping(v).get("report") or mapping(v).get("assessment"), 200)
            for v in document.get("false_positive") or []
        ]
        # OTX's allowlist ("Whitelisted domain ...") marks an indicator benign; other
        # validation notes (a popularity rank) are context and stop it being flagged.
        allowlisted = [note for note in validation if "whitelist" in note.lower()]
        status: Status
        if allowlisted:
            status = "benign"
            summary = f"On OTX's allowlist: {allowlisted[0]} ({count} pulses mention it)"
        elif validation:
            status = "not_flagged"
            summary = f"OTX notes: {validation[0]} ({count} pulses mention it)"
        elif count:
            status = "flagged"
            summary = f"Mentioned in {count} OTX community pulses"
        else:
            status = "not_flagged"
            summary = "Known to OTX, in no pulse"
        tags = {tag for pulse in pulses for tag in pulse.get("tags", [])}
        return [
            verdict(
                indicator,
                provider=NAME,
                status=status,
                summary=summary,
                details=compact(
                    {
                        "pulse_count": count,
                        "pulses": pulses[:MAX_PULSES] or None,
                        "validation": validation or None,
                        "false_positive_reports": [f for f in false_positive if f] or None,
                        "note": (
                            "Pulses are community collections and include benign "
                            "infrastructure; a count is context, not a verdict."
                        )
                        if count
                        else None,
                    }
                ),
                tags=tags,
                link=f"https://otx.alienvault.com/indicator/{section_of(indicator).lower()}/"
                f"{quote(indicator.value, safe='')}",
                source_url=page.source_url,
                raw_pointer="/pages/0/pulse_info",
            )
        ]

    async def health_check(self, context: CollectionContext) -> HealthResult:
        try:
            if context.credentials.get(KEY):
                response = await http_of(context).get(
                    f"{BASE}/users/me", headers=self._headers(context)
                )
                check_answer(response, name=NAME, authenticated=True)
                return HealthResult(status="ok", detail=f"{NAME} accepted the key.")
            response = await http_of(context).get(f"{BASE}/indicators/domain/example.com/general")
            check_answer(response, name=NAME, authenticated=False)
        except ProviderError as error:
            return HealthResult(status="failed", detail=error.message)
        return HealthResult(status="ok", detail=f"{NAME} answered an indicator lookup.")
