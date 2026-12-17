"""SBOM ingestion (Phase 6): read a software bill of materials, keep it as
evidence, map its components and dependencies, and check them against OSV.

Formats read (JSON only):

* CycloneDX 1.2 to 1.6: ``bomFormat: "CycloneDX"``, ``specVersion``,
  ``metadata`` (``timestamp``, ``component``, ``tools``), ``components[]``
  (``bom-ref``, ``type``, ``name``, ``version``, ``purl``, ``licenses``),
  nested ``components``, and ``dependencies[]`` (``ref``, ``dependsOn``).
* SPDX 2.2 and 2.3: ``spdxVersion``, ``name``, ``creationInfo``,
  ``packages[]`` (``SPDXID``, ``name``, ``versionInfo``, ``externalRefs`` with
  a ``purl`` of category ``PACKAGE-MANAGER``/``PACKAGE_MANAGER``,
  ``licenseConcluded``/``licenseDeclared``) and ``relationships[]``
  (``DEPENDS_ON``, ``DEPENDENCY_OF``, ``CONTAINS``, ``DESCRIBES``).

An SBOM is its author's statement of what a product contains. It is stored
byte for byte (encrypted, like every raw response), attributed to the "SBOM
import" source, and never executed or fetched from anywhere. Components are
identified by package URL; those without one are counted but cannot be checked.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from omniosint.audit.service import Actor, RequestInfo, record
from omniosint.cases.access import Caller
from omniosint.cases.service import attach_collected, ensure_writable, open_case
from omniosint.collection import service as collection
from omniosint.collection.planner import PlanOptions
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import Conflict, ValidationFailed
from omniosint.core.timeutil import utcnow
from omniosint.database.models import CollectionRequest, RawObject
from omniosint.evidence.objectstore import ENCRYPTION, sha256_hex
from omniosint.evidence.service import Provenance, record_observation, register_entities_in_order
from omniosint.indicators.software import parse_purl
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.providers.assets import mapping
from omniosint.providers.base import Indicator, Observation, RelatedEntity

SOURCE_ID = "omniosint.sbom"
SBOM = "software.sbom"
COMPONENT = "software.component"
MAX_BYTES = 20 * 1024 * 1024
MAX_COMPONENTS = 5000
MAX_PURLS = 2000  # what OSV's batch check takes in one request (osv.MAX_PURLS)
MAX_DEPENDS = 200
COLLECTABLE = ("draft", "planned", "running")


@dataclass(slots=True)
class Component:
    ref: str
    name: str
    version: str | None
    purl: str | None  # canonical, as the classifier writes it
    kind: str | None
    licenses: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ParsedSbom:
    format: str  # "CycloneDX" or "SPDX"
    spec_version: str | None
    name: str | None
    created: str | None
    tools: list[str]
    components: list[Component]
    # ref -> the refs it depends on
    dependencies: dict[str, list[str]]
    warnings: list[str]

    def purl_of(self, ref: str) -> str | None:
        return next((item.purl for item in self.components if item.ref == ref), None)

    @property
    def purls(self) -> list[str]:
        return list(dict.fromkeys(item.purl for item in self.components if item.purl))

    @property
    def checkable(self) -> list[str]:
        """Package URLs with a version: the ones OSV can check."""
        return [purl for purl in self.purls if "@" in purl.split("/", 1)[-1]]


def _refused(message: str) -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": "file", "message": message}])


def _text(value: Any, limit: int = 300) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = " ".join(str(value).split())
    return text[:limit] or None


def _purl(value: Any) -> str | None:
    text = _text(value, 1000)
    if not text:
        return None
    found = parse_purl(text)
    return found[0].value if found else None


def _cyclonedx_licenses(item: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for entry in item.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        license_ = mapping(entry.get("license"))
        value = (
            _text(entry.get("expression"))
            or _text(license_.get("id"))
            or _text(license_.get("name"))
        )
        if value and value not in found:
            found.append(value)
    return found[:10]


def _cyclonedx(document: dict[str, Any]) -> ParsedSbom:
    warnings: list[str] = []
    metadata = mapping(document.get("metadata"))
    tools: list[str] = []
    raw_tools = metadata.get("tools")
    if isinstance(raw_tools, dict):  # CycloneDX 1.5+: {"components": [...], "services": [...]}
        raw_tools = [*(raw_tools.get("components") or []), *(raw_tools.get("services") or [])]
    for tool in raw_tools or []:
        if isinstance(tool, dict):
            tool_name = " ".join(
                part for part in (_text(tool.get("name")), _text(tool.get("version"))) if part
            )
            if tool_name:
                tools.append(tool_name)
    subject = mapping(metadata.get("component"))
    components: list[Component] = []
    pending = [item for item in document.get("components") or [] if isinstance(item, dict)]
    while pending and len(components) < MAX_COMPONENTS:
        item = pending.pop(0)
        pending += [child for child in item.get("components") or [] if isinstance(child, dict)]
        name = _text(item.get("name"))
        if not name:
            continue
        purl = _purl(item.get("purl"))
        if item.get("purl") and purl is None:
            warnings.append(f"Unrecognised package URL for {name}; not checked.")
        components.append(
            Component(
                ref=_text(item.get("bom-ref"), 500) or purl or name,
                name=name,
                version=_text(item.get("version"), 120),
                purl=purl,
                kind=_text(item.get("type"), 40),
                licenses=_cyclonedx_licenses(item),
            )
        )
    if pending:
        warnings.append(f"Only the first {MAX_COMPONENTS} components were read.")
    dependencies: dict[str, list[str]] = {}
    for entry in document.get("dependencies") or []:
        if isinstance(entry, dict) and _text(entry.get("ref"), 500):
            dependencies[str(entry["ref"])[:500]] = [
                str(ref)[:500] for ref in entry.get("dependsOn") or [] if isinstance(ref, str)
            ][:MAX_DEPENDS]
    return ParsedSbom(
        format="CycloneDX",
        spec_version=_text(document.get("specVersion"), 16),
        name=_text(subject.get("name"))
        and " ".join(
            part for part in (_text(subject.get("name")), _text(subject.get("version"))) if part
        ),
        created=_text(metadata.get("timestamp"), 40),
        tools=tools[:20],
        components=components,
        dependencies=dependencies,
        warnings=warnings[:50],
    )


def _spdx(document: dict[str, Any]) -> ParsedSbom:
    warnings: list[str] = []
    creation = mapping(document.get("creationInfo"))
    tools = [
        str(creator)[5:].strip()[:120]
        for creator in creation.get("creators") or []
        if isinstance(creator, str) and creator.startswith("Tool:")
    ]
    described = {
        str(item.get("relatedSpdxElement"))
        for item in document.get("relationships") or []
        if isinstance(item, dict) and item.get("relationshipType") == "DESCRIBES"
    } | {str(item) for item in document.get("documentDescribes") or []}
    components: list[Component] = []
    for item in document.get("packages") or []:
        if not isinstance(item, dict) or len(components) >= MAX_COMPONENTS:
            continue
        name = _text(item.get("name"))
        ref = _text(item.get("SPDXID"), 500)
        if not name or not ref or ref in described:
            continue
        purl = None
        for external in item.get("externalRefs") or []:
            if (
                isinstance(external, dict)
                and str(external.get("referenceCategory")).replace("_", "-") == "PACKAGE-MANAGER"
                and external.get("referenceType") == "purl"
            ):
                purl = _purl(external.get("referenceLocator"))
                if purl is None:
                    warnings.append(f"Unrecognised package URL for {name}; not checked.")
                break
        licenses = [
            value
            for value in (_text(item.get("licenseConcluded")), _text(item.get("licenseDeclared")))
            if value and value not in ("NOASSERTION", "NONE")
        ]
        components.append(
            Component(
                ref=ref,
                name=name,
                version=_text(item.get("versionInfo"), 120),
                purl=purl,
                kind=_text(item.get("primaryPackagePurpose"), 40),
                licenses=list(dict.fromkeys(licenses)),
            )
        )
    if len(document.get("packages") or []) > MAX_COMPONENTS:
        warnings.append(f"Only the first {MAX_COMPONENTS} packages were read.")
    dependencies: dict[str, list[str]] = {}
    for item in document.get("relationships") or []:
        if not isinstance(item, dict):
            continue
        kind = item.get("relationshipType")
        source, target = str(item.get("spdxElementId")), str(item.get("relatedSpdxElement"))
        if kind == "DEPENDENCY_OF":
            source, target = target, source
        elif kind not in ("DEPENDS_ON", "CONTAINS"):
            continue
        listed = dependencies.setdefault(source[:500], [])
        if len(listed) < MAX_DEPENDS and target[:500] not in listed:
            listed.append(target[:500])
    return ParsedSbom(
        format="SPDX",
        spec_version=_text(document.get("spdxVersion"), 16),
        name=_text(document.get("name")),
        created=_text(creation.get("created"), 40),
        tools=tools[:20],
        components=components,
        dependencies=dependencies,
        warnings=warnings[:50],
    )


def parse_sbom(content: bytes) -> ParsedSbom:
    """Read a CycloneDX or SPDX JSON document. Raises ``ValidationFailed``."""
    if len(content) > MAX_BYTES:
        raise _refused(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    try:
        document = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _refused(
            "The file is not JSON. CycloneDX and SPDX are read in their JSON forms only."
        ) from None
    if not isinstance(document, dict):
        raise _refused("The file is not an SBOM document.")
    if document.get("bomFormat") == "CycloneDX":
        parsed = _cyclonedx(document)
    elif str(document.get("spdxVersion") or "").startswith("SPDX-2."):
        parsed = _spdx(document)
    else:
        raise _refused("Not a CycloneDX or SPDX 2.x JSON document.")
    if not parsed.components:
        raise _refused("The SBOM lists no components.")
    return parsed


# ---------------------------------------------------------------- observations
def observations(parsed: ParsedSbom, sha256: str, file_name: str | None) -> list[Observation]:
    """The SBOM as evidence: the document, and each component with a purl."""
    label = parsed.name or file_name or "SBOM"
    by_ref = {item.ref: item for item in parsed.components}

    def purls(refs: Sequence[str]) -> list[str]:
        found = [by_ref[ref].purl for ref in refs if ref in by_ref]
        return list(dict.fromkeys(purl for purl in found if purl is not None))

    edges: dict[str, list[str]] = {}
    for ref, targets in parsed.dependencies.items():
        source = by_ref[ref].purl if ref in by_ref else None
        if source and purls(targets):
            edges[source] = purls(targets)
    roots = [
        purl
        for ref, targets in parsed.dependencies.items()
        if ref not in by_ref
        for purl in purls(targets)
    ]
    document = Observation(
        kind=SBOM,
        entity_type=EntityType.DOCUMENT,
        entity_value=sha256,
        entity_display=f"{label} (SBOM)",
        attributes={
            "format": parsed.format,
            "spec_version": parsed.spec_version,
            "name": parsed.name,
            "file_name": file_name,
            "created": parsed.created,
            "tools": parsed.tools,
            "component_count": len(parsed.components),
            "with_purl": len(parsed.purls),
            "checkable": len(parsed.checkable),
            "components": [
                {
                    "name": item.name,
                    "version": item.version,
                    "purl": item.purl,
                    "type": item.kind,
                    "licenses": item.licenses,
                    "direct": item.purl in roots if roots else None,
                }
                for item in parsed.components
            ],
            "dependencies": [{"from": key, "to": value} for key, value in edges.items()],
            "direct": list(dict.fromkeys(roots)),
            "warnings": parsed.warnings,
            "note": "What the SBOM's author listed; it may be incomplete or out of date.",
        },
        related=tuple(
            RelatedEntity(type=EntityType.PACKAGE, value=purl, relation="component")
            for purl in parsed.purls[:MAX_PURLS]
        ),
        raw_pointer="/",
    )
    sbom = RelatedEntity(
        type=EntityType.DOCUMENT,
        value=sha256,
        relation="listed_in_sbom",
        display=f"{label} (SBOM)",
    )
    components: list[Observation] = []
    dependency_map = edges
    for item in parsed.components:
        if item.purl is None or len(components) >= MAX_PURLS:
            continue
        components.append(
            Observation(
                kind=COMPONENT,
                entity_type=EntityType.PACKAGE,
                entity_value=item.purl,
                attributes={
                    "name": item.name,
                    "version": item.version,
                    "type": item.kind,
                    "licenses": item.licenses,
                    "sbom": label,
                    "depends_on": dependency_map.get(item.purl, []),
                },
                related=(
                    sbom,
                    *(
                        RelatedEntity(type=EntityType.PACKAGE, value=target, relation="depends_on")
                        for target in dependency_map.get(item.purl, [])
                    ),
                ),
                raw_pointer="/",
            )
        )
    return [document, *components]


# ---------------------------------------------------------------- import
@dataclass(frozen=True, slots=True)
class ImportResult:
    sha256: str
    document_entity_id: uuid.UUID
    evidence_ids: list[uuid.UUID]
    parsed: ParsedSbom
    check_request: CollectionRequest | None
    check_message: str | None


async def import_sbom(
    session: AsyncSession,
    runtime: IntelRuntime,
    content: bytes,
    *,
    file_name: str | None,
    actor: Actor,
    caller: Caller,
    check: bool = True,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> ImportResult:
    """Store an SBOM as evidence and, if asked, queue its OSV check. Commits."""
    parsed = parse_sbom(content)
    if investigation_id is not None:
        case = (await open_case(session, investigation_id, caller, "edit", lock=True)).case
        ensure_writable(case)
        if case.status not in COLLECTABLE:
            raise Conflict(
                "Evidence is added to a case only while it is draft, planned or running."
            )
    sha256 = sha256_hex(content)
    stored = runtime.store.put(content)
    try:
        now = utcnow()
        raw = insert(RawObject).values(
            sha256=stored.sha256,
            size=stored.size,
            content_type="application/json",
            encryption=ENCRYPTION,
            retain_until=now + timedelta(days=runtime.settings.collection.raw_retention_days),
        )
        await session.execute(
            raw.on_conflict_do_update(
                index_elements=[RawObject.sha256],
                set_={
                    "retain_until": func.greatest(RawObject.retain_until, raw.excluded.retain_until)
                },
            )
        )
        items = observations(parsed, sha256, (file_name or "")[:200] or None)
        await register_entities_in_order(session, [(item, now) for item in items], simulated=False)
        provenance = Provenance(
            source_id=SOURCE_ID,
            provider_id=SOURCE_ID,
            adapter_version="1.0",
            capability="sbom.import",
            job_id=None,
            result_id=None,
            raw_sha256=sha256,
            collected_at=now,
            simulated=False,
            investigation_id=investigation_id,
        )
        recorded = [await record_observation(session, item, provenance) for item in items]
        if investigation_id is not None:
            await attach_collected(
                session, investigation_id, [item.id for item in recorded], "collected"
            )
        record(
            session,
            action="software.sbom_imported",
            actor=actor,
            target_type="evidence",
            target_id=recorded[0].id,
            request=request,
            details={
                "format": parsed.format,
                "components": len(parsed.components),
                "with_purl": len(parsed.purls),
                "sha256": sha256,
            },
            investigation_id=investigation_id,
        )
        await session.commit()
    except Exception:
        if stored.created:
            runtime.store.delete(stored.sha256)
        raise
    check_request, message = None, None
    if check:
        purls = parsed.checkable[:MAX_PURLS]
        if not purls:
            message = "No component has a package URL with a version, so nothing can be checked."
        else:
            indicator = Indicator(
                type=IndicatorType.DOCUMENT,
                value=sha256,
                display=f"{parsed.name or file_name or 'SBOM'} (SBOM)",
                entity_type=EntityType.DOCUMENT,
            )
            try:
                check_request = await collection.submit(
                    session,
                    runtime,
                    indicator=indicator,
                    input_text=f"SBOM {sha256}",
                    options=PlanOptions(
                        providers=("osv",),
                        provider_options={"purls": purls},
                        investigation_id=investigation_id,
                    ),
                    actor=actor,
                    request=request,
                )
            except ValidationFailed as error:
                # The plan's own reasons (offline mode, OSV disabled) say why.
                reasons = [
                    str(item["message"])
                    for item in error.details or []
                    if isinstance(item, dict) and item.get("message")
                ]
                message = (
                    "The OSV check was not queued: " + " ".join(dict.fromkeys(reasons))
                    if reasons
                    else error.message
                )
            if len(parsed.checkable) > MAX_PURLS:
                message = f"Only the first {MAX_PURLS} components are checked."
    return ImportResult(
        sha256=sha256,
        document_entity_id=recorded[0].entity_id,
        evidence_ids=[item.id for item in recorded],
        parsed=parsed,
        check_request=check_request,
        check_message=message,
    )
