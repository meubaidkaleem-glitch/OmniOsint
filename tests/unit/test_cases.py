"""Case rules that need no database."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from omniosint.audit.service import Actor
from omniosint.auth.permissions import Permission
from omniosint.cases.access import EVERYTHING, Caller, Visibility, allows
from omniosint.cases.service import COLLECTABLE, TRANSITIONS, WRITABLE, normalize_tags
from omniosint.cases.views import ResultRow, results_csv
from omniosint.core.errors import ValidationFailed
from omniosint.database.models.case import CASE_STATUSES


def test_tags_are_normalised() -> None:
    assert normalize_tags(["Phishing", " brand  abuse ", "phishing", ""]) == [
        "phishing",
        "brand-abuse",
    ]
    with pytest.raises(ValidationFailed):
        normalize_tags(["no/slashes"])
    with pytest.raises(ValidationFailed):
        normalize_tags([f"t{index}" for index in range(21)])


def test_status_rules_cover_every_status() -> None:
    assert set(TRANSITIONS) == set(CASE_STATUSES)
    for status, targets in TRANSITIONS.items():
        assert status not in targets
        assert "archived" not in targets, "archiving is its own action"
    assert not TRANSITIONS["completed"] and not TRANSITIONS["archived"], "reopen first"
    assert WRITABLE.isdisjoint({"completed", "archived"})
    assert COLLECTABLE <= WRITABLE and "paused" not in COLLECTABLE


def test_roles_rank() -> None:
    assert allows("owner", "manage") and allows("editor", "edit") and allows("viewer", "read")
    assert not allows("viewer", "edit") and not allows("editor", "manage")
    assert not allows(None, "read")


def test_callers() -> None:
    operator = Caller.local_operator()
    assert operator.operator and operator.manages_all_cases and operator.has("anything")
    auditor = Caller.of(
        Actor(uuid.uuid4(), "aud"), {Permission.CASES_READ.value, Permission.CASES_READ_ALL.value}
    )
    assert auditor.reads_all_cases and not auditor.manages_all_cases


def test_visibility_allows_only_readable_cases() -> None:
    mine = uuid.uuid4()
    limited = Visibility(all_cases=False, case_ids=frozenset({mine}))
    assert limited.allows_case(None), "records outside any case are not restricted"
    assert limited.allows_case(mine)
    assert not limited.allows_case(uuid.uuid4())
    assert EVERYTHING.allows_case(uuid.uuid4())


def test_csv_neutralises_formula_cells() -> None:
    evidence = SimpleNamespace(
        id=uuid.uuid4(),
        collected_at=datetime(2026, 11, 27, tzinfo=UTC),
        observed_at=None,
        observation_kind="=HYPERLINK(1)",
        source_id="simulated",
        provider_object_id="@risky",
        normalized={"attributes": {"note": "+1"}},
        is_simulated=True,
    )
    entity = SimpleNamespace(type="domain", display_name="-example.org")
    row = ResultRow(evidence, entity, "collected", datetime.now(UTC), "unverified")  # type: ignore[arg-type]
    parsed = list(csv.reader(io.StringIO(results_csv([row]))))
    assert parsed[0][0] == "evidence_id"
    values = parsed[1]
    assert values[4] == "'-example.org"
    assert values[5] == "'=HYPERLINK(1)"
    assert values[7] == "'@risky"
    assert values[9] == "yes"
