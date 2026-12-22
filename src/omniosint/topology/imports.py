"""Importing network data exported from devices and tools (Phase 8).

Nothing is contacted: the user supplies a file, and it is stored encrypted as
evidence within an approved scope (the network the data belongs to). Formats:

* ``lldpd`` JSON: the output of ``lldpcli -f json show neighbors details``,
  optionally preceded by ``lldpcli -f json show chassis`` in the same file
  (which identifies the local device). Recorded from lldpd 1.0.
* Nmap XML: the output of ``nmap ... -oX``, from a scan the user ran.
* Cisco ``show cdp neighbors detail`` and ``show lldp neighbors detail`` text
  (IOS and NX-OS layout). Read from Cisco's documented layout, not checked
  against a live device: such imports say so.

A neighbour table describes the device it was exported from. When the file
does not identify that device (the text formats, or lldpd JSON without the
chassis), the person importing names it, and its kind if they know it; that
is recorded as their statement.
"""

from __future__ import annotations

import ipaddress
import json
import re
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
from omniosint.cases.service import (
    attach_collected,
    case_scope_ids,
    ensure_writable,
    open_case,
)
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.errors import Conflict, ValidationFailed
from omniosint.core.timeutil import utcnow
from omniosint.database.models import RawObject, ScopeRule
from omniosint.evidence.objectstore import ENCRYPTION, sha256_hex
from omniosint.evidence.service import Provenance, record_observation, register_entities_in_order
from omniosint.evidence.sources import TOPOLOGY_IMPORT
from omniosint.indicators.types import EntityType
from omniosint.net.context import DEVICE_TYPES, context_for_scope
from omniosint.providers.base import Observation
from omniosint.providers.errors import ProviderError
from omniosint.providers.nmap import observations as nmap_observations
from omniosint.providers.nmap import parse_nmap_xml
from omniosint.scopes.rules import Target, covers, touches
from omniosint.scopes.service import get_scope, scope_status
from omniosint.topology.devices import (
    DeviceRef,
    Neighbour,
    capability_names,
    chassis_identifier,
    device_type,
    name_identifier,
    neighbour_observations,
    normalize_mac,
)

MAX_BYTES = 20 * 1024 * 1024
FORMATS = ("lldpd_json", "nmap_xml", "cisco_cdp", "cisco_lldp")
FORMAT_LABELS = {
    "lldpd_json": "lldpd neighbours (JSON)",
    "nmap_xml": "Nmap scan (XML)",
    "cisco_cdp": "Cisco show cdp neighbors detail",
    "cisco_lldp": "Cisco show lldp neighbors detail",
}
DOCUMENTED_ONLY = frozenset({"cisco_cdp", "cisco_lldp"})
NOT_VERIFIED = (
    "Read from Cisco's documented output layout; OmniOSINT has not checked this format "
    "against a live device."
)
COLLECTABLE = ("draft", "planned", "running")
DEVICE_TYPE_NAMES = {item.value: item for item in DEVICE_TYPES}


def _refused(message: str, field_name: str = "file") -> ValidationFailed:
    return ValidationFailed(message, details=[{"field": field_name, "message": message}])


@dataclass(slots=True)
class ParsedImport:
    format: str
    local: DeviceRef | None
    neighbours: list[Neighbour] = field(default_factory=list)
    nmap: Any = None
    warnings: list[str] = field(default_factory=list)


# ----------------------------------------------------------------------------- detection
def detect_format(content: bytes) -> str:
    head = content[:4096].lstrip().lower()
    if head.startswith(b"<?xml") or head.startswith(b"<nmaprun") or b"<nmaprun" in head:
        return "nmap_xml"
    if head.startswith(b"{"):
        return "lldpd_json"
    text = content[:65536].decode("utf-8", "replace")
    if "Device ID:" in text:
        return "cisco_cdp"
    if "Chassis id:" in text or "Chassis id :" in text:
        return "cisco_lldp"
    raise _refused(
        "Not a recognised format: lldpd JSON, Nmap XML, or Cisco show cdp/lldp neighbors detail."
    )


def _text(content: bytes) -> str:
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("latin-1")


# ----------------------------------------------------------------------------- lldpd JSON
def _json_documents(text: str) -> list[Any]:
    decoder = json.JSONDecoder()
    found, index = [], 0
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        try:
            document, index = decoder.raw_decode(text, index)
        except ValueError as error:
            raise _refused("The file is not valid lldpd JSON output.") from error
        found.append(document)
        if len(found) > 4:
            raise _refused("Expected at most the chassis and the neighbours output.")
    return found


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _named(value: Any) -> tuple[str | None, dict[str, Any]]:
    """lldpd writes ``{"name": {...}}`` for named objects, or the object itself."""
    if isinstance(value, dict) and "id" not in value and len(value) == 1:
        name, inner = next(iter(value.items()))
        if isinstance(inner, dict):
            return str(name), inner
    return None, value if isinstance(value, dict) else {}


def _lldpd_chassis(value: Any) -> tuple[DeviceRef | None, dict[str, Any]]:
    name, chassis = _named(value)
    identity = _dict(chassis.get("id"))
    identifier = chassis_identifier(identity.get("type"), str(identity.get("value") or ""))
    capabilities = capability_names(
        str(item.get("type") or "")
        for item in _as_list(chassis.get("capability"))
        if isinstance(item, dict) and item.get("enabled") is True
    )
    kind, basis = device_type(capabilities)
    if identifier is None and name:
        identifier = name_identifier(name)
    if identifier is None:
        return None, chassis
    return DeviceRef(identifier, kind, name or str(identity.get("value")), basis), {
        "name": name,
        "description": chassis.get("descr"),
        "capabilities": capabilities,
        "management": [str(item) for item in _as_list(chassis.get("mgmt-ip"))],
    }


def parse_lldpd(content: bytes) -> ParsedImport:
    parsed = ParsedImport(format="lldpd_json", local=None)
    for document in _json_documents(_text(content)):
        if not isinstance(document, dict):
            continue
        local = document.get("local-chassis")
        if isinstance(local, dict):
            parsed.local, _details = _lldpd_chassis(local.get("chassis"))
        lldp = document.get("lldp")
        if not isinstance(lldp, dict):
            continue
        for wrapper in _as_list(lldp.get("interface")):
            local_port, entry = _named(wrapper)
            if not entry:
                continue
            device, details = _lldpd_chassis(entry.get("chassis"))
            if device is None:
                parsed.warnings.append("A neighbour without a chassis identifier was skipped.")
                continue
            port = _dict(entry.get("port"))
            port_id = _dict(port.get("id"))
            via = str(entry.get("via") or "LLDP").lower()
            parsed.neighbours.append(
                Neighbour(
                    protocol="cdp" if via.startswith("cdp") else "lldp",
                    local_port=local_port or entry.get("name"),
                    device=device,
                    port_id=str(port_id.get("value")) if port_id.get("value") else None,
                    port_description=port.get("descr"),
                    system_name=details.get("name"),
                    description=details.get("description"),
                    capabilities=details.get("capabilities") or [],
                    management_addresses=details.get("management") or [],
                )
            )
    if not parsed.neighbours and parsed.local is None:
        raise _refused("The lldpd output lists no neighbours.")
    return parsed


# ----------------------------------------------------------------------------- Cisco text
_PROMPT = re.compile(r"^\s*([A-Za-z0-9][\w.\-]{0,62})[#>]\s*show\s+(cdp|lldp)\s", re.MULTILINE)


def _field(block: str, label: str) -> str | None:
    match = re.search(rf"^\s*{label}\s*:\s*(.*?)\s*$", block, re.MULTILINE | re.IGNORECASE)
    return match.group(1).strip() or None if match else None


_ADDRESS = re.compile(
    r"^\s*(?:IP(?:v4)? [Aa]ddress|IP)\s*:\s*(\d{1,3}(?:\.\d{1,3}){3})\b", re.MULTILINE
)


def _addresses(block: str) -> list[str]:
    return list(dict.fromkeys(_ADDRESS.findall(block)))


def _entries(text: str, marker: str) -> list[str]:
    """The entries of a Cisco neighbour listing: the blocks between dashed lines
    when each holds one entry, or else the text cut before each ``marker``."""
    pattern = re.compile(rf"^\s*{marker}\s*:", re.MULTILINE | re.IGNORECASE)
    blocks = [
        block
        for block in re.split(r"^\s*-{10,}\s*$", text, flags=re.MULTILINE)
        if pattern.search(block)
    ]
    if blocks and all(len(pattern.findall(block)) == 1 for block in blocks):
        return blocks
    starts = [match.start() for match in pattern.finditer(text)]
    return [text[start:end] for start, end in zip(starts, [*starts[1:], len(text)], strict=True)]


def _prompt_device(text: str) -> str | None:
    match = _PROMPT.search(text)
    return match.group(1) if match else None


def parse_cisco_cdp(content: bytes) -> ParsedImport:
    text = _text(content)
    parsed = ParsedImport(format="cisco_cdp", local=None)
    prompt = _prompt_device(text)
    if prompt:
        parsed.local = DeviceRef(name_identifier(prompt), EntityType.ENDPOINT, prompt, "")
    for block in _entries(text, "Device ID"):
        device_id = _field(block, "Device ID")
        if not device_id:
            continue
        platform_line = _field(block, "Platform") or ""
        platform, _sep, caps_text = platform_line.partition("Capabilities:")
        capabilities = capability_names(caps_text.split())
        kind, basis = device_type(capabilities)
        interface_line = _field(block, "Interface") or ""
        local_port, _sep, remote = interface_line.partition(",")
        port_match = re.search(r"Port ID \(outgoing port\)\s*:\s*(.+)", remote)
        version = re.search(r"^\s*Version\s*:\s*\n(.+)$", block, re.MULTILINE)
        parsed.neighbours.append(
            Neighbour(
                protocol="cdp",
                local_port=local_port.strip() or None,
                device=DeviceRef(name_identifier(device_id), kind, device_id, basis),
                port_id=port_match.group(1).strip() if port_match else None,
                system_name=device_id,
                platform=platform.strip().rstrip(",").strip() or None,
                description=version.group(1).strip()[:512] if version else None,
                capabilities=capabilities,
                management_addresses=_addresses(block),
            )
        )
    if not parsed.neighbours:
        raise _refused("No CDP neighbour (no 'Device ID:' entry) was found.")
    parsed.warnings.append(NOT_VERIFIED)
    return parsed


def parse_cisco_lldp(content: bytes) -> ParsedImport:
    text = _text(content)
    parsed = ParsedImport(format="cisco_lldp", local=None)
    prompt = _prompt_device(text)
    if prompt:
        parsed.local = DeviceRef(name_identifier(prompt), EntityType.ENDPOINT, prompt, "")
    for block in _entries(text, "Chassis id"):
        chassis = _field(block, "Chassis id")
        if not chassis:
            continue
        local_port = _field(block, "Local Intf") or _field(block, "Local Port id")
        name = _field(block, "System Name")
        enabled = _field(block, "Enabled Capabilities") or ""
        capabilities = capability_names(re.split(r"[,\s]+", enabled))
        kind, basis = device_type(capabilities)
        mac = normalize_mac(chassis)
        identifier = chassis_identifier("mac" if mac else "local", mac or chassis)
        if identifier is None:
            continue
        description = re.search(r"System Description\s*:\s*\n?(.+)$", block, re.MULTILINE)
        parsed.neighbours.append(
            Neighbour(
                protocol="lldp",
                local_port=local_port,
                device=DeviceRef(identifier, kind, name or mac or chassis, basis),
                port_id=_field(block, "Port id"),
                port_description=_field(block, "Port Description"),
                system_name=name,
                description=description.group(1).strip()[:512] if description else None,
                capabilities=capabilities,
                management_addresses=_addresses(block),
            )
        )
    if not parsed.neighbours:
        raise _refused("No LLDP neighbour (no 'Chassis id:' entry) was found.")
    parsed.warnings.append(NOT_VERIFIED)
    return parsed


def parse_import(content: bytes, format_name: str | None = None) -> ParsedImport:
    if not content.strip():
        raise _refused("The file is empty.")
    if len(content) > MAX_BYTES:
        raise _refused(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    chosen = format_name or detect_format(content)
    if chosen not in FORMATS:
        raise _refused(f"The format must be one of: {', '.join(FORMATS)}.", "format")
    if chosen == "nmap_xml":
        try:
            run = parse_nmap_xml(content)
        except ProviderError as error:
            raise _refused(error.message) from error
        return ParsedImport(format=chosen, local=None, nmap=run)
    if chosen == "lldpd_json":
        return parse_lldpd(content)
    if chosen == "cisco_cdp":
        return parse_cisco_cdp(content)
    return parse_cisco_lldp(content)


# ----------------------------------------------------------------------------- observations
def import_observations(
    parsed: ParsedImport,
    context: str,
    *,
    device_name: str | None = None,
    device_kind: str | None = None,
) -> list[Observation]:
    if parsed.format == "nmap_xml":
        return nmap_observations(parsed.nmap, network_context=context, target=None)
    local = parsed.local
    if device_name:
        local = DeviceRef(
            name_identifier(device_name), EntityType.ENDPOINT, device_name, "not stated"
        )
    if local is None:
        raise _refused(
            "The file does not say which device the table came from; give its name.", "device"
        )
    if device_kind:
        kind = DEVICE_TYPE_NAMES.get(device_kind)
        if kind is None:
            raise _refused(
                f"The device type must be one of: {', '.join(sorted(DEVICE_TYPE_NAMES))}.",
                "device_type",
            )
        local = DeviceRef(local.identifier, kind, local.display, "stated at import")
    elif local.type_basis == "":
        local = DeviceRef(local.identifier, local.type, local.display, "not stated")
    note = FORMAT_LABELS[parsed.format] + " imported by a user."
    if parsed.format in DOCUMENTED_ONLY:
        note += " " + NOT_VERIFIED
    return neighbour_observations(
        local, parsed.neighbours, context, source_note=note, pointer="/pages/0"
    )


@dataclass(slots=True)
class ImportResult:
    sha256: str
    format: str
    evidence_ids: list[uuid.UUID]
    entity_ids: list[uuid.UUID]
    devices: int
    hosts: int
    neighbours: int
    warnings: list[str]


async def import_network_data(
    session: AsyncSession,
    runtime: IntelRuntime,
    content: bytes,
    *,
    scope_id: uuid.UUID,
    actor: Actor,
    caller: Caller,
    format_name: str | None = None,
    file_name: str | None = None,
    device_name: str | None = None,
    device_kind: str | None = None,
    investigation_id: uuid.UUID | None = None,
    request: RequestInfo | None = None,
) -> ImportResult:
    """Store a network data file as evidence in the scope's network. Commits."""
    scope, rules = await get_scope(session, scope_id)
    status = scope_status(scope)
    if status != "active":
        raise Conflict(
            f"Network data is imported only into an active scope (this one is {status})."
        )
    if scope.mode == "passive":
        raise Conflict("A passive scope does not cover internal networks; use a discovery scope.")
    parsed = parse_import(content, format_name)
    name = " ".join((device_name or "").split())[:200] or None
    context = context_for_scope(scope.id)
    items = import_observations(parsed, context, device_name=name, device_kind=device_kind)
    warnings = list(parsed.warnings)
    if parsed.format == "nmap_xml":
        # A scan file is attributed to the scope's network: hosts the scope does
        # not cover (or excludes) are left out rather than placed in it.
        kept = [
            item
            for item in items
            if item.kind != "network.host" or _covered(rules, str(item.entity_display))
        ]
        if dropped := len(items) - len(kept):
            warnings.append(
                f"{dropped} host(s) in the file are outside the scope and were not recorded."
            )
        items = kept
    if not items:
        raise _refused("Nothing in the file describes a host or a neighbour.")
    if investigation_id is not None:
        case = (await open_case(session, investigation_id, caller, "edit", lock=True)).case
        ensure_writable(case)
        if case.status not in COLLECTABLE:
            raise Conflict(
                "Evidence is added to a case only while it is draft, planned or running."
            )
        if scope.id not in await case_scope_ids(session, case.id):
            raise _refused("The scope is not attached to this investigation.", "scope_id")
    sha256 = sha256_hex(content)
    stored = runtime.store.put(content)
    try:
        now = utcnow()
        raw = insert(RawObject).values(
            sha256=stored.sha256,
            size=stored.size,
            content_type="application/xml" if parsed.format == "nmap_xml" else "text/plain",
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
        await register_entities_in_order(session, [(item, now) for item in items], simulated=False)
        provenance = Provenance(
            source_id=TOPOLOGY_IMPORT,
            provider_id=TOPOLOGY_IMPORT,
            adapter_version="1.0",
            capability=f"topology.import.{parsed.format}",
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
        devices = {item.entity_value for item in items if item.entity_type in DEVICE_TYPES}
        hosts = sum(1 for item in items if item.kind == "network.host")
        record(
            session,
            action="topology.imported",
            actor=actor,
            target_type="scope",
            target_id=scope.id,
            request=request,
            details={
                "format": parsed.format,
                "file_name": (file_name or "")[:200] or None,
                "sha256": sha256,
                "observations": len(items),
                "devices": len(devices),
                "hosts": hosts,
                "device_named": name,
            },
            investigation_id=investigation_id,
        )
        await session.commit()
    except Exception:
        if stored.created:
            runtime.store.delete(stored.sha256)
        raise
    return ImportResult(
        sha256=sha256,
        format=parsed.format,
        evidence_ids=[item.id for item in recorded],
        entity_ids=list(dict.fromkeys(item.entity_id for item in recorded)),
        devices=len(devices),
        hosts=hosts,
        neighbours=len(parsed.neighbours),
        warnings=warnings,
    )


def _covered(rules: Sequence[ScopeRule], address: str) -> bool:
    try:
        target = Target("ip", address, address=ipaddress.ip_address(address))
    except ValueError:
        return False
    if any(rule.is_exclusion and touches(rule.kind, rule.value, target) for rule in rules):
        return False
    return any(not rule.is_exclusion and covers(rule.kind, rule.value, target) for rule in rules)
