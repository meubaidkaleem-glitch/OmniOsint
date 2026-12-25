"""Checking the report's findings against the evidence (the verification step).

This is code, not a model: it cannot judge whether evidence means what a
finding says, but it decides what may be shown as a finding at all. A finding
is *supported* only when it cites at least one piece of evidence, every cited
identifier is real evidence the session's user may see, and every one was
returned by a tool during this session (so the model read it). Anything else
is *unsupported* and shown as a flagged claim, never as a finding. Findings
whose evidence is all simulated are marked so, and can never be promoted.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.ai.agents import ReportIn
from omniosint.cases.access import Visibility
from omniosint.database.models import Evidence, InvestigationEvidence


def _ids(values: Iterable[str]) -> tuple[list[uuid.UUID], list[str]]:
    good: list[uuid.UUID] = []
    bad: list[str] = []
    for value in values:
        try:
            good.append(uuid.UUID(str(value).strip().strip("[]")))
        except ValueError:
            bad.append(str(value)[:80])
    return list(dict.fromkeys(good)), bad


async def verify_report(
    session: AsyncSession,
    report: ReportIn,
    *,
    retrieved: set[str],
    visibility: Visibility,
    case_id: uuid.UUID,
) -> dict[str, Any]:
    """The report as stored: each finding with its verification."""
    findings: list[dict[str, Any]] = []
    for index, finding in enumerate(report.findings):
        ids, malformed = _ids(finding.evidence_ids)
        problems: list[str] = []
        if malformed:
            problems.append(
                f"Cites {len(malformed)} reference(s) that are not evidence identifiers."
            )
        rows: dict[uuid.UUID, Evidence] = {}
        attached: set[uuid.UUID] = set()
        if ids:
            rows = {
                row.id: row
                for row in (
                    await session.execute(
                        select(Evidence).where(Evidence.id.in_(ids), visibility.evidence())
                    )
                ).scalars()
            }
            attached = set(
                (
                    await session.execute(
                        select(InvestigationEvidence.evidence_id).where(
                            InvestigationEvidence.investigation_id == case_id,
                            InvestigationEvidence.evidence_id.in_(ids),
                        )
                    )
                ).scalars()
            )
        missing = [item for item in ids if item not in rows]
        unread = [item for item in ids if item in rows and str(item) not in retrieved]
        if not ids and not malformed:
            problems.append("Cites no evidence.")
        if missing:
            problems.append(
                f"Cites {len(missing)} identifier(s) that are not evidence you can see."
            )
        if unread:
            problems.append(
                f"Cites {len(unread)} piece(s) of evidence no tool returned in this session."
            )
        valid = [item for item in ids if item in rows and str(item) in retrieved]
        is_supported = bool(valid) and not problems
        simulated = bool(valid) and all(rows[item].is_simulated for item in valid)
        findings.append(
            {
                "index": index,
                "title": finding.title,
                "statement": finding.statement,
                "confidence": finding.confidence,
                "evidence_ids": [str(item) for item in valid],
                "cited": [str(value) for value in finding.evidence_ids][:50],
                "verification": {
                    "status": "supported" if is_supported else "unsupported",
                    "problems": problems,
                    "simulated": simulated,
                    "not_attached": [str(item) for item in valid if item not in attached],
                },
                "promoted_finding_id": None,
            }
        )
    supported = [item for item in findings if item["verification"]["status"] == "supported"]
    return {
        "summary": report.summary,
        "findings": findings,
        "open_questions": list(report.open_questions)[:30],
        "counts": {
            "findings": len(findings),
            "supported": len(supported),
            "unsupported": len(findings) - len(supported),
        },
    }
