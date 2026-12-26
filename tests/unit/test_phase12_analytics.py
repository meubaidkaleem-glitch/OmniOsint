"""Graph measures and workflow definitions (Phase 12), without a database."""

from __future__ import annotations

import uuid

import pytest

from omniosint.analytics.service import betweenness
from omniosint.core.errors import ValidationFailed
from omniosint.workflows.definition import EXAMPLE_DEFINITION, parse_definition, stage_catalogue


def _graph(*edges: tuple[str, str]) -> tuple[dict[uuid.UUID, set[uuid.UUID]], dict[str, uuid.UUID]]:
    names: dict[str, uuid.UUID] = {}
    adjacency: dict[uuid.UUID, set[uuid.UUID]] = {}
    for left, right in edges:
        for name in (left, right):
            names.setdefault(name, uuid.uuid4())
            adjacency.setdefault(names[name], set())
        adjacency[names[left]].add(names[right])
        adjacency[names[right]].add(names[left])
    return adjacency, names


def test_betweenness_of_a_path_and_a_star() -> None:
    adjacency, names = _graph(("a", "b"), ("b", "c"))
    scores = betweenness(adjacency)
    assert scores[names["b"]] == pytest.approx(1.0)
    assert scores[names["a"]] == scores[names["c"]] == 0.0

    adjacency, names = _graph(("hub", "x"), ("hub", "y"), ("hub", "z"), ("hub", "w"))
    scores = betweenness(adjacency)
    assert scores[names["hub"]] == pytest.approx(1.0)
    assert all(scores[names[leaf]] == 0.0 for leaf in "xyzw")


def test_betweenness_splits_between_equal_paths() -> None:
    # A square: a-b-d and a-c-d are both shortest; b and c each carry half
    # of the a-d pair and half of nothing else.
    adjacency, names = _graph(("a", "b"), ("b", "d"), ("a", "c"), ("c", "d"))
    scores = betweenness(adjacency)
    # One pair of three (a-d) through b, shared with c: 0.5 / 3 pairs.
    assert scores[names["b"]] == pytest.approx(0.5 / 3)
    assert scores[names["b"]] == pytest.approx(scores[names["c"]])


def test_definitions_are_checked_and_completed() -> None:
    parsed = parse_definition(EXAMPLE_DEFINITION)
    assert [stage.key for stage in parsed.stages] == [
        "lookup",
        "servers",
        "servers_lookup",
        "summary",
    ]
    # Defaults are filled in and kept with the version.
    assert parsed.as_json()["stages"][0]["params"] == {"providers": None, "max_indicators": 10}
    with pytest.raises(ValidationFailed) as caught:
        parse_definition(
            {
                "stages": [
                    {"key": "one", "type": "collect"},
                    {"key": "one", "type": "filter", "source": "one"},
                    {
                        "key": "pick",
                        "type": "extract",
                        "source": "one",
                        "params": {"entity_types": ["password"]},
                    },
                    {"key": "x", "type": "watch", "params": {"max_watches": 99}},
                    {"key": "y", "type": "collect", "params": {"script": "rm -rf /"}},
                ]
            }
        )
    fields = {item["field"] for item in caught.value.details or []}
    assert "stages.1.key" in fields
    assert "stages.2.params.entity_types" in fields
    assert "stages.3.params.max_watches" in fields
    assert "stages.4.params.script" in fields
    with pytest.raises(ValidationFailed):
        parse_definition({"stages": []})
    with pytest.raises(ValidationFailed):
        parse_definition({"stages": [{"key": "Bad Key", "type": "note"}]})
    assert {item["type"] for item in stage_catalogue()} == {
        "collect",
        "extract",
        "filter",
        "watch",
        "note",
    }
