"""Comparing two observations of the same thing (Phase 11).

An observation is the ``normalized`` document of a piece of evidence:
``kind``, ``entity``, ``related`` (other entities with their relation),
``original`` (the source's own words) and ``attributes``. Two observations
are compared on their attributes and related entities.

Some values differ on every collection without anything having changed: a
DNS answer's remaining TTL, the resolver that answered. They are reported
as *context*, never as changes, so a watch does not raise an alert each time
it runs. Lists are compared as sets, because sources do not promise an order.

Pure functions only: no database, no network.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal

# Attribute names whose value is about the act of collecting, not the thing
# observed. Matched at any depth.
VOLATILE = frozenset(
    {
        "ttl",
        "resolver",
        "elapsed_ms",
        "query_time",
        "fetched_at",
        "retrieved_at",
        "cached",
        "cache_age",
    }
)

ChangeType = Literal["added", "removed", "changed"]


@dataclass(frozen=True, slots=True)
class Change:
    path: str
    change: ChangeType
    before: Any = None
    after: Any = None

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "change": self.change,
            "before": self.before,
            "after": self.after,
        }


@dataclass(frozen=True, slots=True)
class Related:
    type: str
    value: str
    relation: str

    def to_json(self) -> dict[str, str]:
        return {"type": self.type, "value": self.value, "relation": self.relation}


@dataclass(slots=True)
class Comparison:
    changes: list[Change] = field(default_factory=list)
    context: list[Change] = field(default_factory=list)
    related_added: list[Related] = field(default_factory=list)
    related_removed: list[Related] = field(default_factory=list)

    @property
    def unchanged(self) -> bool:
        return not (self.changes or self.related_added or self.related_removed)

    def summary(self) -> str:
        if self.unchanged:
            return "No change."
        parts = []
        if self.changes:
            parts.append(f"{len(self.changes)} attribute change(s)")
        if self.related_added:
            parts.append(f"{len(self.related_added)} related entit(y/ies) added")
        if self.related_removed:
            parts.append(f"{len(self.related_removed)} related entit(y/ies) removed")
        return ", ".join(parts) + "."

    def to_json(self) -> dict[str, Any]:
        return {
            "unchanged": self.unchanged,
            "summary": self.summary(),
            "changes": [item.to_json() for item in self.changes],
            "context": [item.to_json() for item in self.context],
            "related_added": [item.to_json() for item in self.related_added],
            "related_removed": [item.to_json() for item in self.related_removed],
        }


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _strip(value: Any) -> Any:
    """The value without volatile keys, lists in a stable order."""
    if isinstance(value, dict):
        return {key: _strip(item) for key, item in value.items() if key not in VOLATILE}
    if isinstance(value, list):
        return sorted((_strip(item) for item in value), key=_canonical)
    return value


def _related(document: dict[str, Any]) -> set[Related]:
    found = set()
    for item in document.get("related") or []:
        if isinstance(item, dict):
            found.add(
                Related(
                    type=str(item.get("type", "")),
                    value=str(item.get("value", "")),
                    relation=str(item.get("relation", "")),
                )
            )
    return found


def fingerprint(document: dict[str, Any]) -> str:
    """A hash of what was observed, ignoring volatile values and order. Two
    observations with the same fingerprint say the same thing."""
    related = sorted(_canonical(item.to_json()) for item in _related(document))
    body = {"attributes": _strip(document.get("attributes") or {}), "related": related}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def _walk(before: Any, after: Any, path: str, out: Comparison, volatile: bool) -> None:
    target = out.context if volatile else out.changes
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            child = f"{path}.{key}" if path else key
            is_volatile = volatile or key in VOLATILE
            if key not in before:
                (out.context if is_volatile else out.changes).append(
                    Change(child, "added", after=after[key])
                )
            elif key not in after:
                (out.context if is_volatile else out.changes).append(
                    Change(child, "removed", before=before[key])
                )
            else:
                _walk(before[key], after[key], child, out, is_volatile)
        return
    if isinstance(before, list) and isinstance(after, list):
        old = {_canonical(_strip(item)): item for item in before}
        new = {_canonical(_strip(item)): item for item in after}
        for key in sorted(set(new) - set(old)):
            target.append(Change(f"{path}[]", "added", after=new[key]))
        for key in sorted(set(old) - set(new)):
            target.append(Change(f"{path}[]", "removed", before=old[key]))
        return
    if before != after:
        target.append(Change(path, "changed", before=before, after=after))


def compare(earlier: dict[str, Any], later: dict[str, Any]) -> Comparison:
    """What changed from ``earlier`` to ``later`` (two ``normalized`` documents)."""
    out = Comparison()
    _walk(earlier.get("attributes") or {}, later.get("attributes") or {}, "", out, False)
    old, new = _related(earlier), _related(later)
    key = lambda item: (item.relation, item.type, item.value)  # noqa: E731
    out.related_added = sorted(new - old, key=key)
    out.related_removed = sorted(old - new, key=key)
    return out
