"""Network topology and inventory (Phase 8).

Reading needs ``evidence:read`` (a case's topology needs ``cases:read`` and
access to the case); importing network data needs ``collection:run`` and an
active discovery scope. Every answer shows only what the caller may see.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, Field

from omniosint.api.deps import (
    IntelDep,
    RequestInfoDep,
    SessionDep,
    caller_of,
    permission_doc,
    require,
)
from omniosint.api.schemas.common import ERROR_RESPONSES
from omniosint.api.schemas.graph import GraphOut
from omniosint.auth.permissions import Permission
from omniosint.auth.service import Principal
from omniosint.graph_engine.builder import MAX_NODES
from omniosint.topology import service as topology
from omniosint.topology.imports import FORMAT_LABELS, FORMATS, import_network_data

router = APIRouter(prefix="/topology", tags=["topology"])

IMPORT_PATH = "/api/v1/topology/networks/{scope_id}/imports"
CanRead = Annotated[Principal, Depends(require(Permission.EVIDENCE_READ))]
CanReadCases = Annotated[Principal, Depends(require(Permission.CASES_READ))]
CanRun = Annotated[Principal, Depends(require(Permission.COLLECTION_RUN))]
_ONE: dict[int | str, dict[str, Any]] = {code: ERROR_RESPONSES[code] for code in (401, 403, 404)}


class NetworkOut(BaseModel):
    scope_id: uuid.UUID
    context: str = Field(description="The network context in entity keys: `scope:<id>`.")
    name: str | None
    mode: str | None
    evidence: int
    devices: int
    hosts: int
    last_seen: datetime | None


class NetworkList(BaseModel):
    items: list[NetworkOut]
    formats: dict[str, str] = Field(description="Import formats and what each is.")


class InventoryItemOut(BaseModel):
    model_config = {"extra": "allow"}

    entity_id: uuid.UUID
    type: str
    key: str
    label: str
    first_seen: datetime | None
    last_seen: datetime | None
    sources: list[str]
    evidence: int
    simulated: bool


class ScanOut(BaseModel):
    evidence_id: uuid.UUID
    target: str
    technique: str | None
    hosts_up: int | None
    ports: str | None
    at: datetime
    simulated: bool


class InventoryOut(BaseModel):
    scope_id: uuid.UUID
    context: str
    name: str
    devices: list[InventoryItemOut]
    hosts: list[InventoryItemOut]
    segments: list[InventoryItemOut]
    scans: list[ScanOut]
    truncated: bool
    notes: list[str]


class ZoneOut(BaseModel):
    id: str
    kind: Literal["internet", "internal", "unplaced"]
    context: str | None
    label: str
    nodes: int


class TopologyOut(BaseModel):
    graph: GraphOut
    zones: list[ZoneOut]
    node_zones: dict[str, str | None] = Field(
        description="The zone of each node; null for entities outside any network."
    )


class ImportOut(BaseModel):
    sha256: str
    format: str
    evidence_count: int
    entity_count: int
    devices: int
    hosts: int
    neighbours: int
    warnings: list[str]


def _topology_out(found: topology.Topology) -> dict[str, Any]:
    return {
        "graph": found.graph.as_dict(found.filters),
        "zones": found.zones,
        "node_zones": found.node_zones,
    }


@router.get(
    "/networks",
    response_model=NetworkList,
    summary="Internal networks with discovery data",
    description=(
        "The internal networks (one per discovery scope) that discovery jobs or imports have "
        "recorded something in, and what you may see of each."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses={code: ERROR_RESPONSES[code] for code in (401, 403)},
)
async def list_networks(principal: CanRead, session: SessionDep) -> NetworkList:
    found = await topology.networks(session, caller_of(principal))
    return NetworkList(
        items=[NetworkOut(**vars_of(item)) for item in found],
        formats={name: FORMAT_LABELS[name] for name in FORMATS},
    )


def vars_of(item: topology.NetworkSummary) -> dict[str, Any]:
    return {name: getattr(item, name) for name in NetworkOut.model_fields}


@router.get(
    "/networks/{scope_id}/inventory",
    response_model=InventoryOut,
    summary="A network's inventory",
    description=(
        "The devices, hosts and segments recorded in the network. Each value is the latest a "
        "source reported (open ports are those of the latest scan of the host); nothing is "
        "combined into a claim no source made."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def network_inventory(
    scope_id: uuid.UUID, principal: CanRead, session: SessionDep
) -> dict[str, Any]:
    found = await topology.inventory(session, caller_of(principal), scope_id)
    return {
        "scope_id": found.scope_id,
        "context": found.context,
        "name": found.name,
        "devices": [item.as_dict() for item in found.devices],
        "hosts": [item.as_dict() for item in found.hosts],
        "segments": [item.as_dict() for item in found.segments],
        "scans": found.scans,
        "truncated": found.truncated,
        "notes": found.notes,
    }


@router.get(
    "/networks/{scope_id}",
    response_model=TopologyOut,
    summary="A network's topology",
    description=(
        "The network's devices, hosts and segments, the links sources reported between them "
        "(addresses, attachments, ARP, LLDP and CDP neighbours) and, with `include_public`, "
        "the public infrastructure they connect to. Only relationships backed by evidence at "
        "the status observed, supported or verified are drawn."
    ),
    openapi_extra=permission_doc(Permission.EVIDENCE_READ),
    responses=_ONE,
)
async def network_topology(
    scope_id: uuid.UUID,
    principal: CanRead,
    session: SessionDep,
    include_public: bool = True,
    max_nodes: Annotated[int, Query(ge=1, le=MAX_NODES)] = MAX_NODES,
) -> dict[str, Any]:
    found = await topology.network_topology(
        session,
        caller_of(principal),
        scope_id,
        include_public=include_public,
        max_nodes=max_nodes,
    )
    return _topology_out(found)


@router.get(
    "/investigations/{case}",
    response_model=TopologyOut,
    summary="An investigation's infrastructure",
    description=(
        "The case's addresses, networks, domains, hosts and devices, and the relationships "
        "evidence attached to the case reports between them, grouped by zone: the public "
        "Internet, each internal network, and private addresses that name no network."
    ),
    openapi_extra=permission_doc(Permission.CASES_READ),
    responses=_ONE,
)
async def case_topology(
    case: str,
    principal: CanReadCases,
    session: SessionDep,
    include_public: bool = True,
    max_nodes: Annotated[int, Query(ge=1, le=MAX_NODES)] = MAX_NODES,
) -> dict[str, Any]:
    found = await topology.case_topology(
        session, caller_of(principal), case, include_public=include_public, max_nodes=max_nodes
    )
    return _topology_out(found)


@router.post(
    "/networks/{scope_id}/imports",
    response_model=ImportOut,
    status_code=status.HTTP_201_CREATED,
    summary="Import network data",
    description=(
        "The request body is the file itself: lldpd JSON (`lldpcli -f json show neighbors "
        "details`, optionally after `show chassis`), Nmap XML, or Cisco `show cdp neighbors "
        "detail` / `show lldp neighbors detail` text. It is stored encrypted as evidence in the "
        "scope's network. Nothing is contacted. When the file does not identify the device it "
        "came from, give `device_name` (and `device_type` if known). Hosts in an Nmap file "
        "that the scope does not cover are left out."
    ),
    openapi_extra={
        **permission_doc(Permission.COLLECTION_RUN),
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        },
    },
    responses={
        **{code: ERROR_RESPONSES[code] for code in (401, 403, 404, 409, 422)},
        413: {"description": "The file is larger than server.max_upload_bytes."},
    },
)
async def import_file(
    scope_id: uuid.UUID,
    request: Request,
    principal: CanRun,
    intel: IntelDep,
    session: SessionDep,
    info: RequestInfoDep,
    format: Annotated[
        Literal["lldpd_json", "nmap_xml", "cisco_cdp", "cisco_lldp"] | None,
        Query(description="Detected from the content when omitted."),
    ] = None,
    file_name: Annotated[str | None, Query(max_length=200)] = None,
    device_name: Annotated[str | None, Query(max_length=200)] = None,
    device_type: Annotated[
        Literal["router", "switch", "firewall", "server", "access_point", "endpoint"] | None,
        Query(),
    ] = None,
    investigation_id: uuid.UUID | None = None,
) -> ImportOut:
    content = await request.body()
    result = await import_network_data(
        session,
        intel,
        content,
        scope_id=scope_id,
        actor=principal.actor,
        caller=caller_of(principal),
        format_name=format,
        file_name=file_name,
        device_name=device_name,
        device_kind=device_type,
        investigation_id=investigation_id,
        request=info,
    )
    return ImportOut(
        sha256=result.sha256,
        format=result.format,
        evidence_count=len(result.evidence_ids),
        entity_count=len(result.entity_ids),
        devices=result.devices,
        hosts=result.hosts,
        neighbours=result.neighbours,
        warnings=result.warnings,
    )
