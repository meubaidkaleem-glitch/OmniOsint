"""The threat intelligence profile (Phase 6): what each service says.

One row per service with its newest verdict, in its own terms; the reports
behind the verdicts (pulses, IOC entries, listed URLs, a sample record); the
tags services attach; and earlier verdicts, so a change is visible.

There is no combined score. Services draw on different data and disagree; a
count of services that flag an indicator is shown with that caveat, and a
service with no record is not counted as calling the indicator safe.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.cases.access import Visibility
from omniosint.core.timeutil import isoformat
from omniosint.database.models import Entity, Evidence
from omniosint.intelligence.profile import Fact, Loaded, Section, Table, attrs, ids
from omniosint.providers.threat import VERDICT

MAX_ROWS = 300
STATUS_LABELS = {
    "flagged": "Flagged",
    "not_flagged": "Known, not flagged",
    "benign": "Listed as benign",
    "no_record": "No record",
}


def newest_per_provider(items: list[Evidence]) -> tuple[list[Evidence], list[Evidence]]:
    """Each provider's newest verdict, and the older ones (newest first)."""
    current: dict[str | None, Evidence] = {}
    older: list[Evidence] = []
    for item in items:  # newest first
        if item.provider_id in current:
            older.append(item)
        else:
            current[item.provider_id] = item
    return list(current.values()), older


def _reports(item: Evidence) -> list[dict[str, Any]]:
    """The individual reports behind one verdict, in a common shape."""
    values = attrs(item)
    provider = values.get("provider") or item.provider_id
    rows: list[dict[str, Any]] = []
    for pulse in values.get("pulses") or []:
        rows.append(
            {
                "provider": provider,
                "report": pulse.get("name"),
                "context": ", ".join(pulse.get("malware_families") or [])
                or pulse.get("adversary")
                or ", ".join((pulse.get("tags") or [])[:5])
                or None,
                "date": str(pulse.get("modified") or pulse.get("created") or "")[:10] or None,
                "link": pulse.get("link"),
            }
        )
    for ioc in values.get("iocs") or []:
        rows.append(
            {
                "provider": provider,
                "report": ioc.get("ioc"),
                "context": " · ".join(
                    str(part) for part in (ioc.get("malware"), ioc.get("threat_type")) if part
                )
                or None,
                "date": str(ioc.get("last_seen") or ioc.get("first_seen") or "")[:10] or None,
                "link": ioc.get("link"),
            }
        )
    for url in values.get("urls") or []:
        rows.append(
            {
                "provider": provider,
                "report": url.get("url"),
                "context": " · ".join(
                    str(part) for part in (url.get("threat"), url.get("status")) if part
                )
                or None,
                "date": str(url.get("added") or "")[:10] or None,
                "link": url.get("link"),
            }
        )
    for payload in values.get("payloads") or []:
        rows.append(
            {
                "provider": provider,
                "report": payload.get("sha256"),
                "context": " · ".join(
                    str(part)
                    for part in (payload.get("signature"), payload.get("file_type"))
                    if part
                )
                or "Payload",
                "date": str(payload.get("first_seen") or "")[:10] or None,
                "link": None,
            }
        )
    return rows


def _details(values: dict[str, Any]) -> str | None:
    """A provider's key figures, as one line."""
    parts: list[str] = []
    engines = values.get("engines")
    if isinstance(engines, dict):
        parts.append(
            f"{engines.get('malicious', 0)} malicious, {engines.get('suspicious', 0)} "
            f"suspicious, {engines.get('harmless', 0)} harmless, "
            f"{engines.get('undetected', 0)} undetected"
        )
    for key, label in (
        ("reputation", "reputation"),
        ("confidence", "confidence %"),
        ("reports", "reports"),
        ("classification", "classification"),
        ("usage_type", "usage"),
        ("isp", "network"),
        ("as_owner", "network"),
        ("signature", "signature"),
        ("file_type", "type"),
        ("validation", "OTX notes"),
    ):
        value = values.get(key)
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            value = "; ".join(str(entry) for entry in value[:3])
        parts.append(f"{label}: {value}")
    return " · ".join(parts) or None


async def threat_sections(
    session: AsyncSession, entity: Entity, loaded: Loaded, visibility: Visibility
) -> list[Section]:
    verdicts = loaded.kind(VERDICT)
    current, older = newest_per_provider(verdicts)

    summary = Section(
        "threat_summary",
        "Verdicts by service",
        "Each service's newest answer, in its own terms. There is no combined score.",
    )
    answered = [item for item in current if attrs(item).get("status") != "no_record"]
    flagged = [item for item in current if attrs(item).get("status") == "flagged"]
    if current:
        summary.facts.append(
            Fact(
                "Services that flag it",
                f"{len(flagged)} of {len(current)} consulted"
                + (
                    f" ({len(current) - len(answered)} had no record)"
                    if len(answered) < len(current)
                    else ""
                ),
                ids(*current),
                derived="Counted from the verdicts below; services draw on different data.",
                tone="bad" if flagged else None,
            )
        )
        summary.table = Table(
            [
                ("provider", "Service"),
                ("status", "Verdict"),
                ("summary", "What it says"),
                ("details", "Details"),
                ("last_seen", "Last reported"),
                ("collected_at", "Checked"),
                ("link", "Source page"),
            ],
            [
                (
                    {
                        "provider": attrs(item).get("provider") or item.provider_id,
                        "status": STATUS_LABELS.get(str(attrs(item).get("status")), "Unknown"),
                        "summary": attrs(item).get("summary"),
                        "details": _details(attrs(item)),
                        "last_seen": str(attrs(item).get("last_seen") or "")[:10] or None,
                        "collected_at": isoformat(item.collected_at),
                        "link": attrs(item).get("link"),
                    },
                    ids(item),
                )
                for item in sorted(
                    current,
                    key=lambda item: (
                        list(STATUS_LABELS).index(str(attrs(item).get("status")))
                        if attrs(item).get("status") in STATUS_LABELS
                        else 9,
                        str(attrs(item).get("provider")),
                    ),
                )
            ],
        )
    else:
        summary.note = "No threat intelligence service has been consulted yet."

    reports = Section(
        "threat_reports",
        "Reports behind the verdicts",
        "Community pulses, IOC entries, listed URLs and payloads, as each service records them.",
    )
    rows: list[tuple[dict[str, Any], list[uuid.UUID]]] = []
    for item in current:
        rows += [(row, ids(item)) for row in _reports(item)]
    if rows:
        reports.table = Table(
            [
                ("provider", "Service"),
                ("report", "Report"),
                ("context", "Context"),
                ("date", "Date"),
                ("link", "Link"),
            ],
            rows[:MAX_ROWS],
        )
        notes = [str(attrs(item).get("note")) for item in current if attrs(item).get("note")]
        if notes:
            reports.note = " ".join(dict.fromkeys(notes))

    tags = Section("threat_tags", "Tags", "Labels the services attach, with who attached them.")
    by_tag: dict[str, list[Evidence]] = defaultdict(list)
    for item in current:
        for tag in attrs(item).get("tags") or []:
            by_tag[str(tag)].append(item)
    if by_tag:
        tags.table = Table(
            [("tag", "Tag"), ("providers", "Attached by")],
            [
                (
                    {
                        "tag": tag,
                        "providers": ", ".join(
                            sorted({str(attrs(item).get("provider")) for item in items})
                        ),
                    },
                    ids(*items),
                )
                for tag, items in sorted(by_tag.items())[:MAX_ROWS]
            ],
        )

    history = Section(
        "threat_history",
        "Earlier verdicts",
        "Answers from earlier checks, so a change in a service's view is visible.",
    )
    if older:
        history.table = Table(
            [
                ("provider", "Service"),
                ("status", "Verdict"),
                ("summary", "What it said"),
                ("collected_at", "Checked"),
            ],
            [
                (
                    {
                        "provider": attrs(item).get("provider") or item.provider_id,
                        "status": STATUS_LABELS.get(str(attrs(item).get("status")), "Unknown"),
                        "summary": attrs(item).get("summary"),
                        "collected_at": isoformat(item.collected_at),
                    },
                    ids(item),
                )
                for item in older[:MAX_ROWS]
            ],
        )
    return [summary, reports, tags, history]
