"""How serious a detected change is, and how it is explained (Phase 11).

Fixed rules on the kind of observation, so the same change always gets the
same severity and the reason is stated. A change that only removes things is
one level lower: something no longer reported is usually less urgent than
something new, and sources drop data for many reasons.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from omniosint.history.diff import Comparison

LEVELS = ("low", "medium", "high")

# (prefix of the observation kind, severity, why)
RULES: tuple[tuple[str, str, str], ...] = (
    ("brand.lookalikes", "high", "a lookalike of the domain now resolves"),
    ("asset.", "high", "the services a source reports for the host changed"),
    ("dns.ns", "high", "the domain's name servers changed"),
    ("dns.mx", "high", "the domain's mail servers changed"),
    ("threat.", "high", "what a threat source reports changed"),
    ("vuln.kev", "high", "the known-exploited status changed"),
    ("ct.", "medium", "certificates were logged for the domain"),
    ("rdap.", "medium", "the registration record changed"),
    ("dns.", "medium", "the DNS records changed"),
    ("routing.", "medium", "the routing information changed"),
    ("vuln.", "medium", "what a vulnerability source reports changed"),
    ("feed.items", "low", "the feed has new items"),
)
DEFAULT = ("low", "what the source reports changed")


@dataclass(frozen=True, slots=True)
class Assessment:
    severity: str
    reason: str


def _lower(level: str) -> str:
    return LEVELS[max(0, LEVELS.index(level) - 1)]


def only_removals(comparison: Comparison) -> bool:
    return (
        not comparison.related_added
        and all(change.change == "removed" for change in comparison.changes)
        and bool(comparison.changes or comparison.related_removed)
    )


def assess(kind: str, comparison: Comparison) -> Assessment:
    severity, reason = next(
        ((level, why) for prefix, level, why in RULES if kind.startswith(prefix)), DEFAULT
    )
    if only_removals(comparison):
        return Assessment(_lower(severity), f"{reason} (only removals)")
    return Assessment(severity, reason)


def at_least(severity: str, minimum: str) -> bool:
    return LEVELS.index(severity) >= LEVELS.index(minimum)


def _short(value: Any, limit: int = 80) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def describe_changes(comparison: Comparison, limit: int = 6) -> list[str]:
    """Plain lines for the first few changes."""
    lines = []
    for change in comparison.changes[:limit]:
        if change.change == "added":
            lines.append(f"{change.path}: added {_short(change.after)}")
        elif change.change == "removed":
            lines.append(f"{change.path}: removed {_short(change.before)}")
        else:
            lines.append(f"{change.path}: {_short(change.before)} → {_short(change.after)}")
    for item in comparison.related_added[: max(0, limit - len(lines))]:
        lines.append(f"now {item.relation.replace('_', ' ')} {item.value}")
    for item in comparison.related_removed[: max(0, limit - len(lines))]:
        lines.append(f"no longer {item.relation.replace('_', ' ')} {item.value}")
    hidden = (
        len(comparison.changes) + len(comparison.related_added) + len(comparison.related_removed)
    ) - len(lines)
    if hidden > 0:
        lines.append(f"and {hidden} more")
    return lines
