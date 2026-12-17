"""How a relationship's status is derived.

The status is worked out each time from the evidence the reader may see, so
two readers with different access can see different statuses, and evidence
purged by retention stops counting at once. An analyst's recorded decision
takes precedence over what the evidence alone would say.

* ``derived``: follows from the identifiers themselves (an email address and
  its domain). Shown for orientation; nothing was observed.
* ``candidate``: nothing visible reports it (an analyst's hypothesis), or the
  only reports are a provider's inference.
* ``observed``: reported by evidence from one source, or from sources that
  share an upstream dataset.
* ``supported``: reported by two or more independent sources.
* ``needs_review``: evidence behind it was reviewed as disputed, or an
  analyst asked for review.
* ``verified``, ``conflicting``, ``rejected``: analyst decisions. Verified
  needs evidence behind the edge that was itself reviewed as verified.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

STATUSES = (
    "derived",
    "candidate",
    "observed",
    "supported",
    "verified",
    "needs_review",
    "conflicting",
    "rejected",
)
CONFIRMED = frozenset({"verified"})
STATUS_LABELS = {
    "derived": "Derived from the identifiers",
    "candidate": "Candidate",
    "observed": "Observed",
    "supported": "Supported by independent sources",
    "verified": "Verified",
    "needs_review": "Needs review",
    "conflicting": "Conflicting",
    "rejected": "Rejected",
}


def independent_groups(
    sources: Iterable[str], upstream: Mapping[str, Sequence[str]]
) -> list[set[str]]:
    """Group ``sources`` so that sources sharing lineage are one group.

    Two sources are dependent when one derives from the other or both derive
    from a common upstream (``evidence_sources.upstream_source_ids``).
    """
    groups: list[tuple[set[str], set[str]]] = []  # (members, lineage)
    for source in sorted(set(sources)):
        lineage = {source, *upstream.get(source, ())}
        joined = [group for group in groups if group[1] & lineage]
        members, roots = {source}, set(lineage)
        for group in joined:
            members |= group[0]
            roots |= group[1]
            groups.remove(group)
        groups.append((members, roots))
    return [members for members, _ in groups]


@dataclass(frozen=True, slots=True)
class Derivation:
    status: str
    reason: str
    independent_sources: int


def derive_status(
    *,
    decision: str | None,
    evidence_count: int,
    real_sources: Sequence[str],
    upstream: Mapping[str, Sequence[str]],
    inferred: bool,
    disputed: int,
    simulated_only: bool,
) -> Derivation:
    groups = independent_groups(real_sources, upstream)
    independent = len(groups)
    if decision:
        return Derivation(decision, "Recorded by an analyst.", independent)
    if evidence_count == 0:
        return Derivation(
            "candidate", "Asserted by an analyst; no evidence is linked yet.", independent
        )
    if disputed:
        return Derivation(
            "needs_review",
            f"{disputed} piece(s) of evidence behind it were reviewed as disputed.",
            independent,
        )
    if inferred:
        return Derivation(
            "candidate",
            "A provider's inference, not an observation: it stays a candidate until an "
            "analyst verifies it.",
            independent,
        )
    if simulated_only:
        return Derivation(
            "observed", "Reported only by the simulated provider: it describes nothing real.", 0
        )
    if independent >= 2:
        return Derivation(
            "supported", f"Reported by {independent} independent sources.", independent
        )
    if len(real_sources) >= 2:
        return Derivation(
            "observed",
            "Reported by sources that share an upstream dataset, so they count as one.",
            independent,
        )
    return Derivation("observed", "Reported by one source.", independent)
