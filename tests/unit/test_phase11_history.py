"""Comparing observations (Phase 11): what counts as a change."""

from __future__ import annotations

from typing import Any

from omniosint.history.diff import compare, fingerprint


def dns(
    records: list[str], ttl: int = 300, resolver: str = "192.0.2.53", **extra: Any
) -> dict[str, Any]:
    return {
        "kind": "dns.a",
        "entity": {"type": "domain", "value": "example.com"},
        "related": [
            {
                "type": "ip_address",
                "value": value,
                "relation": "resolves_to",
                "entity_id": f"id-{value}",
            }
            for value in records
        ],
        "original": {"records": records},
        "attributes": {
            "name": "example.com",
            "records": records,
            "ttl": ttl,
            "resolver": resolver,
            **extra,
        },
    }


def test_a_new_ttl_or_resolver_is_context_not_a_change() -> None:
    result = compare(
        dns(["192.0.2.1"], ttl=300), dns(["192.0.2.1"], ttl=17, resolver="198.51.100.53")
    )
    assert result.unchanged
    assert result.summary() == "No change."
    assert {item.path for item in result.context} == {"ttl", "resolver"}
    assert fingerprint(dns(["192.0.2.1"], ttl=300)) == fingerprint(dns(["192.0.2.1"], ttl=5))


def test_record_order_is_not_a_change() -> None:
    first = dns(["192.0.2.1", "192.0.2.2"])
    second = dns(["192.0.2.2", "192.0.2.1"])
    assert compare(first, second).unchanged
    assert fingerprint(first) == fingerprint(second)


def test_a_new_address_is_reported_in_attributes_and_relations() -> None:
    result = compare(dns(["192.0.2.1"]), dns(["192.0.2.1", "203.0.113.7"]))
    assert not result.unchanged
    assert [(item.path, item.change, item.after) for item in result.changes] == [
        ("records[]", "added", "203.0.113.7")
    ]
    assert [item.value for item in result.related_added] == ["203.0.113.7"]
    assert result.related_removed == []
    assert fingerprint(dns(["192.0.2.1"])) != fingerprint(dns(["192.0.2.1", "203.0.113.7"]))


def test_changed_removed_and_nested_values() -> None:
    before = {
        "attributes": {
            "registrar": "Example Registrar",
            "status": ["active"],
            "nested": {"a": 1, "ttl": 5},
        }
    }
    after = {
        "attributes": {
            "registrar": "Other Registrar",
            "nested": {"a": 2, "ttl": 9},
            "expires": "2027-01-01",
        }
    }
    result = compare(before, after)
    found = {(item.path, item.change) for item in result.changes}
    assert found == {
        ("registrar", "changed"),
        ("status", "removed"),
        ("nested.a", "changed"),
        ("expires", "added"),
    }
    assert [item.path for item in result.context] == ["nested.ttl"]
    registrar = next(item for item in result.changes if item.path == "registrar")
    assert (registrar.before, registrar.after) == ("Example Registrar", "Other Registrar")


def test_entity_ids_of_related_entities_do_not_matter() -> None:
    first = dns(["192.0.2.1"])
    second = dns(["192.0.2.1"])
    second["related"][0]["entity_id"] = "another-id"
    assert compare(first, second).unchanged


def test_lists_of_objects_are_compared_as_sets() -> None:
    def ports(*items: tuple[int, str]) -> dict[str, Any]:
        return {"attributes": {"ports": [{"port": port, "service": name} for port, name in items]}}

    result = compare(ports((22, "ssh"), (80, "http")), ports((80, "http"), (443, "https")))
    assert {
        (item.change, item.after["port"] if item.after else item.before["port"])
        for item in result.changes
    } == {
        ("added", 443),
        ("removed", 22),
    }
    assert result.to_json()["summary"] == "2 attribute change(s)."
