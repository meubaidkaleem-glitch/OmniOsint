"""The tools agents may call, and nothing else (ARCHITECTURE section 9).

Each tool runs the same services the interface uses, as the user who started
the session: their permissions and case role are checked on every call, and
evidence they could not see is never returned. Tools that make provider
requests wait for an analyst's approval. There is no shell, no file access and
no direct network access; the only way to reach a provider is to submit a
passive collection request for the case, which the collection planner and
queue then handle like any other.

Inputs are validated with Pydantic before a tool runs; a call that does not
match is answered with an error the model can correct.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from omniosint.ai.model import ToolSpec
from omniosint.ai.redaction import mask_text
from omniosint.auth.permissions import Permission
from omniosint.cases import service as cases
from omniosint.cases.access import Caller, allows, effective_role, visibility_for
from omniosint.cases.views import case_entities
from omniosint.collection import service as collection
from omniosint.collection.inputs import resolve
from omniosint.collection.planner import PlanOptions
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.errors import OmniError
from omniosint.database.engine import Database
from omniosint.database.models import (
    CollectionJob,
    Entity,
    Evidence,
    InvestigationEvidence,
    RelationshipEvidence,
)
from omniosint.database.models.collection import FINISHED_JOB_STATUSES
from omniosint.evidence import entities as entity_registry
from omniosint.evidence import service as evidence_service
from omniosint.graph_engine import service as graph_service
from omniosint.graph_engine.service import GraphQuery
from omniosint.indicators import classify
from omniosint.indicators.types import IndicatorType
from omniosint.intelligence.modules import module_named
from omniosint.intelligence.profile import as_dict, build_profile

MAX_LIST = 25


@dataclass(frozen=True, slots=True)
class ToolContext:
    db: Database
    runtime: IntelRuntime
    settings: Settings
    caller: Caller
    case_id: uuid.UUID


@dataclass(slots=True)
class ToolOutcome:
    """What a tool gives back: data for the model, the evidence it returned
    (which claims may then cite), and references to records it created."""

    content: Any
    evidence_ids: list[str] = field(default_factory=list)
    is_error: bool = False
    refs: dict[str, Any] = field(default_factory=dict)


class ToolFailed(Exception):
    """A tool could not do what was asked; the message goes to the model."""


Runner = Callable[[ToolContext, Any], Awaitable[ToolOutcome]]


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    description: str
    arguments: type[BaseModel]
    permission: Permission
    case_need: Literal["read", "edit"]
    needs_approval: bool
    run: Runner

    def spec(self) -> ToolSpec:
        return ToolSpec(self.name, self.description, schema_of(self.arguments))


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


_LIMITS = (
    ("minimum", "minimum"),
    ("maximum", "maximum"),
    ("minLength", "at least characters:"),
    ("maxLength", "at most characters:"),
    ("minItems", "at least items:"),
    ("maxItems", "at most items:"),
)


def _clean_schema(node: Any, defs: dict[str, Any]) -> Any:
    if isinstance(node, list):
        return [_clean_schema(item, defs) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:  # inline the definition: strict modes take no references
        target = defs[str(node["$ref"]).rsplit("/", 1)[-1]]
        merged = {**target, **{key: value for key, value in node.items() if key != "$ref"}}
        return _clean_schema(merged, defs)
    item = {key: value for key, value in node.items() if key not in ("$defs", "title", "default")}
    if "anyOf" in item:  # X | None: keep X and let the property be optional
        choices = [choice for choice in item.pop("anyOf") if choice.get("type") != "null"]
        if len(choices) == 1:
            item = {**choices[0], **item}
        else:
            item["anyOf"] = choices
    # Limits are checked by Pydantic; strict schema modes may not accept them.
    limits = [f"{label} {item.pop(key)}" for key, label in _LIMITS if key in item]
    if limits:
        item["description"] = f"{item.get('description', '')} ({', '.join(limits)})".strip()
    if "properties" in item:
        item["properties"] = {
            name: _clean_schema(value, defs) for name, value in item["properties"].items()
        }
    for key in ("items", "anyOf"):
        if key in item:
            item[key] = _clean_schema(item[key], defs)
    if item.get("type") == "object":
        item["additionalProperties"] = False
        item.setdefault("properties", {})
        item.setdefault("required", [])
    return item


def schema_of(model: type[BaseModel]) -> dict[str, Any]:
    """A JSON Schema the strict tool modes of providers accept: plain types,
    no references, every object closed."""
    schema = model.model_json_schema()
    cleaned: dict[str, Any] = _clean_schema(schema, schema.get("$defs", {}))
    return cleaned


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _uuid(value: str, name: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as error:
        raise ToolFailed(f"{name} must be an identifier (a UUID), not {value[:80]!r}.") from error


def _clip(value: Any, limit: int) -> Any:
    text = json.dumps(value, default=str, ensure_ascii=False)
    if len(text) <= limit:
        return value
    return {"truncated": True, "first_characters": text[:limit]}


# --------------------------------------------------------------------------- reading
class NoArgs(_Args):
    pass


async def _case_overview(context: ToolContext, _args: NoArgs) -> ToolOutcome:
    async with context.db.session() as session:
        case = (await cases.open_case(session, context.case_id, context.caller, "read")).case
        indicators = await cases.list_indicators(session, case)
        found = await case_entities(session, case)
        counts = await cases.case_counts(session, case.id)
    return ToolOutcome(
        {
            "case": {
                "reference": case.case_ref,
                "title": case.title,
                "status": case.status,
                "description": mask_text(case.description or "")[:2000],
            },
            "counts": {
                "indicators": counts.indicators,
                "evidence": counts.evidence,
                "findings": counts.findings,
            },
            "indicators": [
                {
                    "type": row.type,
                    "value": row.display,
                    "entity_id": str(row.entity_id) if row.entity_id else None,
                }
                for row in indicators[:50]
            ],
            "entities": [
                _entity(item.entity, item.evidence, item.only_simulated) for item in found[:50]
            ],
            "entities_total": len(found),
        }
    )


def _entity(entity: Entity, evidence: int | None = None, simulated: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "entity_id": str(entity.id),
        "type": entity.type,
        "value": entity.display_name,
    }
    if evidence is not None:
        out["evidence_count"] = evidence
    if simulated:
        out["only_simulated_evidence"] = True
    return out


class ProfileArgs(_Args):
    entity_id: str = Field(description="The entity's identifier, from case_overview.")
    module: str | None = Field(
        default=None,
        description="Optional module key (for example 'exposure' for an IP's internet "
        "exposure); the entity's main module by default.",
    )


async def _profile(context: ToolContext, args: ProfileArgs) -> ToolOutcome:
    entity_id = _uuid(args.entity_id, "entity_id")
    module = None
    if args.module:
        module = module_named(args.module)
        if module is None:
            raise ToolFailed(f"There is no module {args.module!r}.")
    async with context.db.session() as session:
        visibility = await visibility_for(session, context.caller)
        entity = await entity_registry.get_entity(session, entity_id, visibility=visibility)
        profile = await build_profile(
            session, entity, visibility=visibility, registry=context.runtime.registry, module=module
        )
    if profile is None:
        raise ToolFailed("No intelligence module covers this kind of entity.")
    data = as_dict(profile)
    cited: list[str] = []
    for section in data["sections"]:
        for fact in section["facts"]:
            cited.extend(fact["evidence_ids"])
        if section["table"]:
            for row in section["table"]["rows"]:
                cited.extend(row["evidence_ids"])
    data.pop("coverage", None)
    return ToolOutcome(data, evidence_ids=list(dict.fromkeys(cited)))


class ListEvidenceArgs(_Args):
    entity_id: str = Field(description="The entity whose evidence to list.")
    limit: int = Field(default=10, ge=1, le=MAX_LIST, description="At most 25.")


def _evidence_row(item: Evidence, attributes_chars: int) -> dict[str, Any]:
    return {
        "evidence_id": str(item.id),
        "kind": item.observation_kind,
        "source": item.source_id,
        "provider": item.provider_id,
        "observed_at": _iso(item.observed_at),
        "collected_at": _iso(item.collected_at),
        "verification": item.verification_status,
        "simulated": item.is_simulated,
        "attributes": _clip(item.normalized.get("attributes", item.normalized), attributes_chars),
    }


async def _list_evidence(context: ToolContext, args: ListEvidenceArgs) -> ToolOutcome:
    entity_id = _uuid(args.entity_id, "entity_id")
    async with context.db.session() as session:
        visibility = await visibility_for(session, context.caller)
        await entity_registry.get_entity(session, entity_id, visibility=visibility)
        page = await evidence_service.list_evidence(
            session, entity_id=entity_id, limit=args.limit, visibility=visibility
        )
    rows = [_evidence_row(item, 1500) for item in page.items]
    return ToolOutcome(
        {"evidence": rows, "more": page.next_cursor is not None},
        evidence_ids=[row["evidence_id"] for row in rows],
    )


class EvidenceArgs(_Args):
    evidence_id: str = Field(description="The evidence identifier.")


async def _get_evidence(context: ToolContext, args: EvidenceArgs) -> ToolOutcome:
    evidence_id = _uuid(args.evidence_id, "evidence_id")
    async with context.db.session() as session:
        visibility = await visibility_for(session, context.caller)
        item = await evidence_service.get_evidence(session, evidence_id, visibility=visibility)
        entity = await session.get(Entity, item.entity_id)
        attached = await cases.is_attached(session, context.case_id, item.id)
    row = _evidence_row(item, context.settings.ai.tool_result_chars // 2)
    row["entity"] = _entity(entity) if entity is not None else None
    row["source_url"] = item.source_url
    row["attached_to_case"] = attached
    return ToolOutcome(row, evidence_ids=[row["evidence_id"]])


class RelationshipArgs(_Args):
    entity_id: str = Field(description="The entity whose relationships to list.")


async def _relationships(context: ToolContext, args: RelationshipArgs) -> ToolOutcome:
    entity_id = _uuid(args.entity_id, "entity_id")
    async with context.db.session() as session:
        graph = await graph_service.entity_graph(
            session, context.caller, entity_id, GraphQuery(depth=1, max_nodes=60)
        )
        relationship_ids = [rid for edge in graph.edges.values() for rid in edge.relationship_ids]
        evidence: dict[uuid.UUID, list[str]] = {}
        if relationship_ids:
            visibility = await visibility_for(session, context.caller)
            rows = await session.execute(
                select(RelationshipEvidence.relationship_id, RelationshipEvidence.evidence_id)
                .join(Evidence, Evidence.id == RelationshipEvidence.evidence_id)
                .where(
                    RelationshipEvidence.relationship_id.in_(relationship_ids),
                    visibility.evidence(),
                )
            )
            for relationship_id, item in rows.all():
                evidence.setdefault(relationship_id, []).append(str(item))
    nodes = {node.id: node for node in graph.nodes.values()}
    edges = []
    cited: list[str] = []
    for edge in list(graph.edges.values())[: MAX_LIST * 2]:
        ids = [item for rid in edge.relationship_ids for item in evidence.get(rid, [])][:10]
        cited.extend(ids)
        source, target = nodes.get(edge.source), nodes.get(edge.target)
        edges.append(
            {
                "type": edge.type,
                "source": source.label if source else str(edge.source),
                "source_entity_id": str(edge.source),
                "target": target.label if target else str(edge.target),
                "target_entity_id": str(edge.target),
                "status": edge.status,
                "inferred": edge.inferred,
                "independent_sources": edge.independent_sources,
                "evidence_ids": ids,
            }
        )
    return ToolOutcome(
        {"relationships": edges, "truncated": graph.truncated, "notes": graph.notes},
        evidence_ids=list(dict.fromkeys(cited)),
    )


# --------------------------------------------------------------------------- collection
class ClassifyArgs(_Args):
    text: str = Field(max_length=2048, description="An indicator as written, e.g. example.com.")


async def _classify(_context: ToolContext, args: ClassifyArgs) -> ToolOutcome:
    result = classify(args.text)
    return ToolOutcome(
        {
            "status": result.status,
            "message": result.message,
            "readings": [
                {"type": item.type.value, "value": item.value, "rank": item.rank}
                for item in result.candidates[:8]
            ],
        }
    )


class CollectArgs(_Args):
    indicator: str = Field(max_length=2048, description="The indicator to collect about.")
    type: str | None = Field(
        default=None, description="The indicator type when the text is ambiguous."
    )


def _indicator(context: ToolContext, args: CollectArgs) -> tuple[Any, Any]:
    wanted = None
    if args.type:
        try:
            wanted = IndicatorType(args.type)
        except ValueError as error:
            raise ToolFailed(f"Unknown indicator type {args.type!r}.") from error
    return resolve(
        args.indicator, wanted, default_region=context.settings.collection.default_phone_region
    )


def _options(context: ToolContext) -> PlanOptions:
    # The AI only ever asks for passive collection, in its case.
    return PlanOptions(mode="passive", strategy="free_first", investigation_id=context.case_id)


async def _preview(context: ToolContext, args: CollectArgs) -> ToolOutcome:
    indicator, _result = _indicator(context, args)
    async with context.db.session() as session:
        await cases.check_case_scope(session, context.case_id, context.caller, None)
        plan = await collection.preview(session, context.runtime, indicator, _options(context))
    data = plan.as_dict()
    steps = [
        {
            "provider": step.get("provider_name"),
            "capability": step.get("capability_name"),
            "status": step.get("status"),
            "message": step.get("message"),
            "simulated": step.get("simulated"),
        }
        for step in data.get("steps", [])
    ]
    return ToolOutcome(
        {
            "indicator": {"type": indicator.type.value, "value": indicator.value},
            "steps": steps[:40],
            "warnings": data.get("warnings", []),
        }
    )


async def _start_collection(context: ToolContext, args: CollectArgs) -> ToolOutcome:
    indicator, result = _indicator(context, args)
    async with context.db.session() as session:
        _case, case_indicator = await cases.prepare_collection(
            session,
            context.case_id,
            indicator,
            result,
            caller=context.caller,
            scope_id=None,
        )
        created = await collection.submit(
            session,
            context.runtime,
            indicator=indicator,
            input_text=result.input,
            options=_options(context),
            actor=context.caller.actor,
            indicator_id=case_indicator.id,
        )
        jobs = list(
            (
                await session.execute(
                    select(CollectionJob).where(CollectionJob.request_id == created.id)
                )
            ).scalars()
        )
    return ToolOutcome(
        {
            "request_id": str(created.id),
            "status": created.status,
            "simulated": created.is_simulated,
            "jobs": [
                {"provider": job.provider_id, "capability": job.capability, "status": job.status}
                for job in jobs
            ],
            "next": "Call collection_status with the request_id to wait for the results.",
        },
        refs={"collection_request_id": str(created.id)},
    )


class StatusArgs(_Args):
    request_id: str = Field(description="The request_id start_collection returned.")
    wait_seconds: int = Field(
        default=30, ge=0, le=600, description="How long to wait for unfinished jobs."
    )


async def _status(context: ToolContext, args: StatusArgs) -> ToolOutcome:
    request_id = _uuid(args.request_id, "request_id")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + min(args.wait_seconds, context.settings.ai.collection_wait_seconds)
    while True:
        async with context.db.session() as session:
            visibility = await visibility_for(session, context.caller)
            detail = await collection.get_request(session, request_id, visibility=visibility)
            if detail.request.investigation_id != context.case_id:
                raise ToolFailed("That collection request belongs to another case.")
            jobs = detail.jobs
            finished = all(job.status in FINISHED_JOB_STATUSES for job in jobs)
            waiting = any(job.status == "awaiting_approval" for job in jobs)
            if finished or waiting or loop.time() >= deadline:
                job_ids = [job.id for job in jobs]
                # An alias: the visibility filter correlates on the table itself.
                link = aliased(InvestigationEvidence)
                rows = (
                    await session.execute(
                        select(Evidence)
                        .join(link, link.evidence_id == Evidence.id)
                        .where(
                            Evidence.job_id.in_(job_ids),
                            link.investigation_id == context.case_id,
                            visibility.evidence(),
                        )
                        .order_by(Evidence.id)
                        .limit(MAX_LIST)
                    )
                ).scalars()
                evidence = [_evidence_row(item, 600) for item in rows]
                return ToolOutcome(
                    {
                        "status": detail.request.status,
                        "finished": finished,
                        "jobs": [
                            {
                                "provider": job.provider_id,
                                "capability": job.capability,
                                "status": job.status,
                                "error": (job.error or {}).get("message"),
                            }
                            for job in jobs
                        ],
                        "evidence": evidence,
                        "note": "Jobs waiting for approval need an administrator."
                        if waiting
                        else None,
                    },
                    evidence_ids=[row["evidence_id"] for row in evidence],
                )
        await asyncio.sleep(1.0)


# --------------------------------------------------------------------------- registry
TOOLS: dict[str, Tool] = {
    tool.name: tool
    for tool in (
        Tool(
            "case_overview",
            "The case: its title, status, indicators and the entities its evidence is about, "
            "with their identifiers. Start here.",
            NoArgs,
            Permission.CASES_READ,
            "read",
            False,
            _case_overview,
        ),
        Tool(
            "get_profile",
            "What the evidence says about one entity, section by section. Every fact lists "
            "the evidence_ids it rests on.",
            ProfileArgs,
            Permission.EVIDENCE_READ,
            "read",
            False,
            _profile,
        ),
        Tool(
            "list_evidence",
            "The most recent evidence about an entity: kind, source, when it was observed "
            "and its attributes.",
            ListEvidenceArgs,
            Permission.EVIDENCE_READ,
            "read",
            False,
            _list_evidence,
        ),
        Tool(
            "get_evidence",
            "One piece of evidence in full, and whether it is attached to the case.",
            EvidenceArgs,
            Permission.EVIDENCE_READ,
            "read",
            False,
            _get_evidence,
        ),
        Tool(
            "get_relationships",
            "Relationships of an entity in the graph, with their status (confirmed, "
            "probable, possible, unverified, disputed) and evidence_ids.",
            RelationshipArgs,
            Permission.EVIDENCE_READ,
            "read",
            False,
            _relationships,
        ),
        Tool(
            "classify_input",
            "How a piece of text is read as an indicator (domain, IP address, email...).",
            ClassifyArgs,
            Permission.COLLECTION_READ,
            "read",
            False,
            _classify,
        ),
        Tool(
            "preview_collection",
            "Which providers a passive collection for an indicator would use, and why "
            "others would not. Nothing is collected.",
            CollectArgs,
            Permission.COLLECTION_READ,
            "read",
            False,
            _preview,
        ),
        Tool(
            "start_collection",
            "Submit a passive collection request for an indicator in this case. An analyst "
            "must approve the call before it runs; the request is then planned and queued "
            "like any other.",
            CollectArgs,
            Permission.COLLECTION_RUN,
            "edit",
            True,
            _start_collection,
        ),
        Tool(
            "collection_status",
            "The state of a collection request and the evidence it has produced so far; "
            "waits up to wait_seconds for it to finish.",
            StatusArgs,
            Permission.COLLECTION_READ,
            "read",
            False,
            _status,
        ),
    )
}


def specs(names: Iterable[str]) -> tuple[ToolSpec, ...]:
    return tuple(TOOLS[name].spec() for name in names)


@dataclass(frozen=True, slots=True)
class Check:
    allowed: bool
    reason: str = ""


async def check(session: AsyncSession, tool: Tool, caller: Caller, case_id: uuid.UUID) -> Check:
    """Whether ``caller`` may use ``tool`` in the case, now."""
    if not caller.has(tool.permission.value):
        return Check(
            False, f"The session's user does not have the {tool.permission.value} permission."
        )
    role = await effective_role(session, caller, case_id)
    if not allows(role, tool.case_need):
        need = "edit" if tool.case_need == "edit" else "read"
        return Check(False, f"The session's user may not {need} this case.")
    return Check(True)


def validate(tool: Tool, arguments: dict[str, Any]) -> BaseModel:
    try:
        return tool.arguments.model_validate(arguments)
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in item['loc']) or 'input'}: {item['msg']}"
            for item in error.errors()[:5]
        )
        raise ToolFailed(f"The arguments do not match the tool's schema: {problems}") from error


async def execute(tool: Tool, context: ToolContext, arguments: BaseModel) -> ToolOutcome:
    """Run a checked, validated call. Expected failures become error results."""
    try:
        return await tool.run(context, arguments)
    except ToolFailed as error:
        return ToolOutcome({"error": str(error)}, is_error=True)
    except OmniError as error:
        return ToolOutcome({"error": error.message}, is_error=True)
