"""SBOM import: reading CycloneDX and SPDX JSON, and the evidence it records."""

from __future__ import annotations

import json
from typing import Any

import pytest

from omniosint.core.errors import ValidationFailed
from omniosint.indicators.types import EntityType
from omniosint.software import sbom

SHA = "c" * 64


def cyclonedx(**extra: Any) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "timestamp": "2026-12-01T08:00:00Z",
            "tools": {"components": [{"name": "example-generator", "version": "2.0"}]},
            "component": {"bom-ref": "app", "name": "demo-app", "version": "1.0.0"},
        },
        "components": [
            {
                "bom-ref": "jinja",
                "type": "library",
                "name": "Jinja2",
                "version": "2.4.1",
                "purl": "pkg:pypi/Jinja2@2.4.1",
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
                "components": [
                    {
                        "bom-ref": "markupsafe",
                        "type": "library",
                        "name": "MarkupSafe",
                        "version": "2.1.5",
                        "purl": "pkg:pypi/markupsafe@2.1.5",
                    }
                ],
            },
            {"bom-ref": "internal", "type": "library", "name": "internal-lib"},
            {"bom-ref": "loose", "name": "unversioned", "purl": "pkg:npm/left-pad"},
            {"bom-ref": "bad", "name": "broken", "purl": "not a purl"},
        ],
        "dependencies": [
            {"ref": "app", "dependsOn": ["jinja", "internal"]},
            {"ref": "jinja", "dependsOn": ["markupsafe"]},
        ],
        **extra,
    }


def spdx() -> dict[str, Any]:
    def package(spdx_id: str, name: str, version: str, purl: str | None) -> dict[str, Any]:
        item: dict[str, Any] = {
            "SPDXID": spdx_id,
            "name": name,
            "versionInfo": version,
            "licenseConcluded": "MIT",
            "licenseDeclared": "NOASSERTION",
        }
        if purl:
            item["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": purl,
                }
            ]
        return item

    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo-image",
        "creationInfo": {
            "created": "2026-12-01T08:00:00Z",
            "creators": ["Tool: example-scanner-1.2", "Organization: Example"],
        },
        "packages": [
            package("SPDXRef-root", "demo-image", "1.0", None),
            package("SPDXRef-lodash", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20"),
            package("SPDXRef-express", "express", "4.18.2", "pkg:npm/express@4.18.2"),
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-root",
            },
            {
                "spdxElementId": "SPDXRef-root",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "SPDXRef-express",
            },
            {
                "spdxElementId": "SPDXRef-lodash",
                "relationshipType": "DEPENDENCY_OF",
                "relatedSpdxElement": "SPDXRef-express",
            },
        ],
    }


def encode(document: Any) -> bytes:
    return json.dumps(document).encode()


def test_cyclonedx_nested_components_licences_and_dependencies() -> None:
    parsed = sbom.parse_sbom(encode(cyclonedx()))
    assert parsed.format == "CycloneDX" and parsed.spec_version == "1.6"
    assert parsed.name == "demo-app 1.0.0" and parsed.tools == ["example-generator 2.0"]
    names = [item.name for item in parsed.components]
    assert names == ["Jinja2", "internal-lib", "unversioned", "broken", "MarkupSafe"]
    jinja = parsed.components[0]
    assert jinja.purl == "pkg:pypi/jinja2@2.4.1", "purls are kept in canonical form"
    assert jinja.licenses == ["BSD-3-Clause"]
    assert parsed.dependencies == {"app": ["jinja", "internal"], "jinja": ["markupsafe"]}
    assert parsed.checkable == ["pkg:pypi/jinja2@2.4.1", "pkg:pypi/markupsafe@2.1.5"]
    assert "pkg:npm/left-pad" in parsed.purls, "listed, but without a version it is not checked"
    assert any("broken" in warning for warning in parsed.warnings)


def test_spdx_packages_purls_and_relationships() -> None:
    parsed = sbom.parse_sbom(encode(spdx()))
    assert parsed.format == "SPDX" and parsed.spec_version == "SPDX-2.3"
    assert parsed.tools == ["example-scanner-1.2"]
    assert [item.name for item in parsed.components] == ["lodash", "express"], (
        "the package the document describes is the subject, not a component"
    )
    assert parsed.components[0].licenses == ["MIT"]
    assert parsed.dependencies == {
        "SPDXRef-root": ["SPDXRef-express"],
        "SPDXRef-express": ["SPDXRef-lodash"],
    }


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"\xff\xfe not json", "not JSON"),
        (b"[1, 2]", "not an SBOM"),
        (encode({"bomFormat": "Other"}), "Not a CycloneDX or SPDX"),
        (encode({"spdxVersion": "SPDX-3.0"}), "Not a CycloneDX or SPDX"),
        (encode(cyclonedx(components=[])), "lists no components"),
        (b"<bom xmlns='http://cyclonedx.org/schema/bom/1.6'/>", "JSON forms only"),
    ],
)
def test_invalid_documents_are_refused_with_a_reason(content: bytes, message: str) -> None:
    with pytest.raises(ValidationFailed, match=message):
        sbom.parse_sbom(content)


def test_oversized_documents_are_refused_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sbom, "MAX_BYTES", 100)
    with pytest.raises(ValidationFailed, match="larger than"):
        sbom.parse_sbom(b" " * 101)


def test_component_limit_is_stated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sbom, "MAX_COMPONENTS", 2)
    parsed = sbom.parse_sbom(encode(cyclonedx()))
    assert len(parsed.components) == 2
    assert any("first 2 components" in warning for warning in parsed.warnings)


def test_observations_record_the_document_components_and_dependency_map() -> None:
    parsed = sbom.parse_sbom(encode(cyclonedx()))
    document, *components = sbom.observations(parsed, SHA, "bom.json")
    assert document.kind == sbom.SBOM and document.entity_type is EntityType.DOCUMENT
    assert document.entity_value == SHA and document.entity_display == "demo-app 1.0.0 (SBOM)"
    attributes = document.attributes
    assert attributes["component_count"] == 5 and attributes["checkable"] == 2
    assert attributes["direct"] == ["pkg:pypi/jinja2@2.4.1"]
    assert attributes["dependencies"] == [
        {"from": "pkg:pypi/jinja2@2.4.1", "to": ["pkg:pypi/markupsafe@2.1.5"]}
    ]
    listed = {item["name"]: item for item in attributes["components"]}
    assert listed["Jinja2"]["direct"] is True and listed["MarkupSafe"]["direct"] is False
    assert "may be incomplete" in attributes["note"]
    by_purl = {item.entity_value: item for item in components}
    assert set(by_purl) == {
        "pkg:pypi/jinja2@2.4.1",
        "pkg:pypi/markupsafe@2.1.5",
        "pkg:npm/left-pad",
    }, "components without a package URL are listed on the document only"
    jinja = by_purl["pkg:pypi/jinja2@2.4.1"]
    assert jinja.kind == sbom.COMPONENT
    related = {(item.type, item.value, item.relation) for item in jinja.related}
    assert (EntityType.DOCUMENT, SHA, "listed_in_sbom") in related
    assert (EntityType.PACKAGE, "pkg:pypi/markupsafe@2.1.5", "depends_on") in related


def test_without_a_dependency_graph_directness_is_unknown() -> None:
    parsed = sbom.parse_sbom(encode(cyclonedx(dependencies=[])))
    document = sbom.observations(parsed, SHA, None)[0]
    assert document.attributes["direct"] == []
    assert all(item["direct"] is None for item in document.attributes["components"])
