"""What an SNMP agent's answers say about its device.

The objects read, all standard except CDP:

* SNMPv2-MIB (RFC 3418): sysDescr, sysObjectID, sysUpTime, sysName,
  sysLocation, sysServices. sysContact is deliberately not read: it is
  usually a person's name or address and adds nothing to a topology.
* IF-MIB (RFC 2863): ifDescr, ifType, ifPhysAddress, ifOperStatus, ifName.
* IP-MIB (RFC 4293, the IPv4 tables): ipAdEntIfIndex, ipAdEntNetMask, and the
  ARP cache (ipNetToMediaPhysAddress, ipNetToMediaType).
* LLDP-MIB (IEEE 802.1AB): the local chassis and ports, the remote systems
  table and the remote management addresses.
* CISCO-CDP-MIB: the CDP cache (device ID, port, platform, capabilities,
  address), for Cisco devices that run CDP.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from omniosint.net.snmp import parse_oid
from omniosint.providers.base import Observation, RelatedEntity
from omniosint.providers.common import compact
from omniosint.topology.devices import (
    DEVICE,
    MAX_ADDRESSES,
    DeviceRef,
    Neighbour,
    address_entity,
    capabilities_from_bits,
    capability_names,
    chassis_identifier,
    device_type,
    mac_from_hex,
    name_identifier,
    neighbour_observations,
    segment_entity,
    services_layers,
    text_from_hex,
    usable_address,
)

SYS = "1.3.6.1.2.1.1"
IF_TABLE = "1.3.6.1.2.1.2.2.1"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IP_ADDR = "1.3.6.1.2.1.4.20.1"
ARP = "1.3.6.1.2.1.4.22.1"
LLDP_LOCAL = "1.0.8802.1.1.2.1.3"
LLDP_LOCAL_PORTS = "1.0.8802.1.1.2.1.3.7.1"
LLDP_REMOTE = "1.0.8802.1.1.2.1.4.1.1"
LLDP_REMOTE_ADDRESSES = "1.0.8802.1.1.2.1.4.2.1"
CDP_CACHE = "1.3.6.1.4.1.9.9.23.1.2.1.1"

# The subtrees walked, in order (each is one GETBULK walk).
WALKED = (
    f"{SYS}.1",
    f"{SYS}.2",
    f"{SYS}.3",
    f"{SYS}.5",
    f"{SYS}.6",
    f"{SYS}.7",
    f"{IF_TABLE}.2",
    f"{IF_TABLE}.3",
    f"{IF_TABLE}.6",
    f"{IF_TABLE}.8",
    IF_NAME,
    f"{IP_ADDR}.2",
    f"{IP_ADDR}.3",
    f"{ARP}.2",
    f"{ARP}.4",
    f"{LLDP_LOCAL}.1",
    f"{LLDP_LOCAL}.2",
    f"{LLDP_LOCAL}.3",
    f"{LLDP_LOCAL}.6",
    LLDP_LOCAL_PORTS,
    LLDP_REMOTE,
    f"{LLDP_REMOTE_ADDRESSES}.3",
    CDP_CACHE,
)
MAX_ARP = 512
OPER_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not present"}
CDP_BITS = (
    (0x01, "router"),
    (0x02, "bridge"),
    (0x04, "bridge"),
    (0x08, "bridge"),
    (0x10, "station"),
    (0x40, "repeater"),
    (0x80, "telephone"),
)
MAX_INTERFACES = 512


@dataclass(slots=True)
class SnmpReport:
    values: dict[tuple[int, ...], tuple[str, Any]]
    pointers: dict[tuple[int, ...], int] = field(default_factory=dict)

    def under(self, root: str) -> list[tuple[tuple[int, ...], str, Any]]:
        prefix = parse_oid(root)
        return [
            (oid[len(prefix) :], kind, value)
            for oid, (kind, value) in self.values.items()
            if oid[: len(prefix)] == prefix
        ]

    def scalar(self, root: str) -> tuple[str, Any] | None:
        found = self.under(root)
        return (found[0][1], found[0][2]) if found else None


def report_of(varbinds: list[list[Any]]) -> SnmpReport:
    values: dict[tuple[int, ...], tuple[str, Any]] = {}
    pointers: dict[tuple[int, ...], int] = {}
    for index, item in enumerate(varbinds):
        if not isinstance(item, list) or len(item) != 3 or not isinstance(item[0], str):
            continue
        try:
            oid = parse_oid(item[0])
        except ValueError:
            continue
        values[oid] = (str(item[1]), item[2])
        pointers[oid] = index
    return SnmpReport(values, pointers)


def _text(entry: tuple[str, Any] | None, limit: int = 512) -> str | None:
    if entry is None or entry[0] != "octets" or not isinstance(entry[1], str):
        return None
    return text_from_hex(entry[1], limit)


def _int(entry: tuple[str, Any] | None) -> int | None:
    if entry is None or not isinstance(entry[1], int):
        return None
    return entry[1]


def _identifier_text(subtype: int | None, hex_value: str) -> str | None:
    """How an LLDP chassis or port ID reads: a MAC address, or text, or hex."""
    if subtype in (3, 4) and (mac := mac_from_hex(hex_value)):
        return mac
    if subtype == 5 and len(hex_value) == 10 and hex_value.startswith("01"):
        return str(ipaddress.IPv4Address(bytes.fromhex(hex_value[2:])))
    return text_from_hex(hex_value, 200) or hex_value[:200]


def _columns(report: SnmpReport, root: str) -> dict[tuple[int, ...], dict[int, tuple[str, Any]]]:
    """A table as rows: index -> column -> (type, value)."""
    rows: dict[tuple[int, ...], dict[int, tuple[str, Any]]] = defaultdict(dict)
    for suffix, kind, value in report.under(root):
        if len(suffix) >= 2:
            rows[suffix[1:]][suffix[0]] = (kind, value)
    return rows


@dataclass(slots=True)
class Interface:
    index: int
    name: str | None = None
    description: str | None = None
    kind: int | None = None
    mac: str | None = None
    status: str | None = None
    addresses: list[str] = field(default_factory=list)

    def record(self) -> dict[str, Any]:
        return compact(
            {
                "index": self.index,
                "name": self.name,
                "description": self.description,
                "if_type": self.kind,
                "mac": self.mac,
                "status": self.status,
                "addresses": self.addresses,
            }
        )


def interfaces_of(report: SnmpReport) -> dict[int, Interface]:
    found: dict[int, Interface] = {}
    for index, columns in _columns(report, IF_TABLE).items():
        if len(index) != 1 or len(found) >= MAX_INTERFACES:
            continue
        item = Interface(index=index[0])
        item.description = _text(columns.get(2), 200)
        item.kind = _int(columns.get(3))
        physical = columns.get(6)
        if physical and isinstance(physical[1], str):
            item.mac = mac_from_hex(physical[1])
        item.status = OPER_STATUS.get(_int(columns.get(8)) or 0)
        found[item.index] = item
    for suffix, _kind, value in report.under(IF_NAME):
        if len(suffix) == 1 and suffix[0] in found and isinstance(value, str):
            found[suffix[0]].name = text_from_hex(value, 200)
    return found


def addresses_of(report: SnmpReport) -> list[tuple[int | None, ipaddress.IPv4Interface]]:
    found = []
    for index, columns in _columns(report, IP_ADDR).items():
        if len(index) != 4:
            continue
        address = ".".join(str(part) for part in index)
        mask = columns.get(3)
        try:
            interface = ipaddress.IPv4Interface(
                f"{address}/{mask[1]}" if mask and isinstance(mask[1], str) else address
            )
        except ValueError:
            continue
        found.append((_int(columns.get(2)), interface))
    return found


def arp_of(report: SnmpReport) -> list[tuple[str, str | None]]:
    found = []
    for index, columns in _columns(report, ARP).items():
        if len(index) != 5 or _int(columns.get(4)) == 2:  # 2: invalid entry
            continue
        address = ".".join(str(part) for part in index[1:])
        physical = columns.get(2)
        mac = mac_from_hex(physical[1]) if physical and isinstance(physical[1], str) else None
        found.append((address, mac))
        if len(found) >= MAX_ARP:
            break
    return found


def local_device(report: SnmpReport, agent: str) -> DeviceRef:
    """The device the agent speaks for: by its LLDP chassis ID, else its name,
    else the address that answered."""
    name = _text(report.scalar(f"{SYS}.5.0"), 200)
    layers = services_layers(_int(report.scalar(f"{SYS}.7.0")))
    caps_entry = report.scalar(f"{LLDP_LOCAL}.6")
    capabilities = (
        capabilities_from_bits(caps_entry[1])
        if caps_entry and isinstance(caps_entry[1], str)
        else []
    )
    kind, basis = device_type(capabilities, layers)
    subtype = _int(report.scalar(f"{LLDP_LOCAL}.1"))
    chassis = report.scalar(f"{LLDP_LOCAL}.2")
    identifier = None
    if chassis and isinstance(chassis[1], str):
        text = _identifier_text(subtype, chassis[1])
        if text:
            identifier = chassis_identifier(subtype, text)
    if identifier is None:
        identifier = name_identifier(name) if name else f"agent:{agent}"
    return DeviceRef(identifier, kind, name or agent, basis)


def neighbours_of(report: SnmpReport) -> list[Neighbour]:
    ports: dict[int, str] = {}
    for index, columns in _columns(report, LLDP_LOCAL_PORTS).items():
        if len(index) == 1:
            port = _text(columns.get(4), 200)
            if port is None and (entry := columns.get(3)) and isinstance(entry[1], str):
                port = _identifier_text(_int(columns.get(2)), entry[1])
            if port:
                ports[index[0]] = port
    addresses: dict[tuple[int, ...], list[str]] = defaultdict(list)
    for suffix, _kind, _value in report.under(f"{LLDP_REMOTE_ADDRESSES}.3"):
        # timeMark.localPort.remIndex.addrSubtype.addrLength.address...
        if len(suffix) >= 9 and suffix[3] == 1 and suffix[4] == 4:
            addresses[suffix[:3]].append(".".join(str(part) for part in suffix[5:9]))
    found: list[Neighbour] = []
    for index, columns in _columns(report, LLDP_REMOTE).items():
        if len(index) != 3:
            continue
        subtype = _int(columns.get(4))
        chassis = columns.get(5)
        if not chassis or not isinstance(chassis[1], str):
            continue
        text = _identifier_text(subtype, chassis[1])
        identifier = chassis_identifier(subtype, text) if text else None
        if identifier is None:
            continue
        name = _text(columns.get(9), 200)
        caps_entry = columns.get(12)
        capabilities = (
            capabilities_from_bits(caps_entry[1])
            if caps_entry and isinstance(caps_entry[1], str)
            else []
        )
        kind, basis = device_type(capabilities)
        port_entry = columns.get(7)
        found.append(
            Neighbour(
                protocol="lldp",
                local_port=ports.get(index[1]) or str(index[1]),
                device=DeviceRef(identifier, kind, name or text or identifier, basis),
                port_id=_identifier_text(_int(columns.get(6)), port_entry[1])
                if port_entry and isinstance(port_entry[1], str)
                else None,
                port_description=_text(columns.get(8), 200),
                system_name=name,
                description=_text(columns.get(10), 512),
                capabilities=capabilities,
                management_addresses=addresses.get(index, []),
            )
        )
    interfaces = interfaces_of(report)
    for index, columns in _columns(report, CDP_CACHE).items():
        if len(index) != 2:
            continue
        device_id = _text(columns.get(6), 200)
        if not device_id:
            continue
        bits_entry = columns.get(9)
        cdp_capabilities: list[str] = []
        if bits_entry and isinstance(bits_entry[1], str) and bits_entry[1]:
            value = int(bits_entry[1][-8:], 16)
            cdp_capabilities = capability_names(name for bit, name in CDP_BITS if value & bit)
        kind, basis = device_type(cdp_capabilities)
        address_entry = columns.get(4)
        management = []
        if address_entry and isinstance(address_entry[1], str) and len(address_entry[1]) == 8:
            management.append(str(ipaddress.IPv4Address(bytes.fromhex(address_entry[1]))))
        local = interfaces.get(index[0])
        found.append(
            Neighbour(
                protocol="cdp",
                local_port=(local.name or local.description) if local else str(index[0]),
                device=DeviceRef(name_identifier(device_id), kind, device_id, basis),
                port_id=_text(columns.get(7), 200),
                system_name=device_id,
                platform=_text(columns.get(8), 200),
                capabilities=cdp_capabilities,
                management_addresses=management,
            )
        )
    return found


def snmp_observations(varbinds: list[list[Any]], agent: str, context: str) -> list[Observation]:
    """The device the agent describes, its addresses, segments and ARP cache,
    and its LLDP and CDP neighbours."""
    report = report_of(varbinds)
    if not report.values:
        return []
    device = local_device(report, agent)
    interfaces = interfaces_of(report)
    addresses = addresses_of(report)
    related: list[RelatedEntity] = []
    seen: set[tuple[str, str]] = set()

    def add(item: RelatedEntity) -> None:
        marker = (item.value, item.relation)
        if marker not in seen and len(related) < MAX_ADDRESSES * 2:
            seen.add(marker)
            related.append(item)

    for if_index, interface in addresses:
        usable = usable_address(str(interface.ip))
        if usable is None:
            continue
        if if_index in interfaces:
            interfaces[if_index].addresses.append(interface.with_prefixlen)
        add(address_entity(usable, context, "has_address"))
        if (segment := segment_entity(interface, context)) is not None:
            add(segment)
    if (agent_address := usable_address(agent)) is not None:
        add(address_entity(agent_address, context, "has_address"))
    arp = [(address, mac) for address, mac in arp_of(report) if usable_address(address)]
    own = {str(interface.ip) for _index, interface in addresses}
    for address, _mac in arp:
        if address not in own:
            add(address_entity(address, context, "arp_neighbor"))
    caps_entry = report.scalar(f"{LLDP_LOCAL}.6")
    object_id = report.scalar(f"{SYS}.2.0")
    uptime = _int(report.scalar(f"{SYS}.3.0"))
    attributes = compact(
        {
            "network_context": context,
            "system_name": _text(report.scalar(f"{SYS}.5.0"), 200),
            "description": _text(report.scalar(f"{SYS}.1.0"), 1024),
            "object_id": object_id[1] if object_id else None,
            "location": _text(report.scalar(f"{SYS}.6.0"), 256),
            "uptime_seconds": uptime // 100 if uptime is not None else None,
            "services_layers": services_layers(_int(report.scalar(f"{SYS}.7.0"))),
            "capabilities": capabilities_from_bits(caps_entry[1])
            if caps_entry and isinstance(caps_entry[1], str)
            else None,
            "type_basis": device.type_basis,
            "identifier": device.identifier,
            "agent_address": agent,
            "interfaces": [item.record() for item in interfaces.values()],
            "arp": [compact({"address": a, "mac": m}) for a, m in arp],
            "note": "As the device's SNMP agent reported it. ARP entries are addresses "
            "recently seen on a shared segment, not physical links.",
        }
    )
    found = [
        Observation(
            kind=DEVICE,
            entity_type=device.type,
            entity_value=device.key(context),
            entity_display=device.display,
            attributes=attributes,
            related=tuple(related),
            raw_pointer="/pages/0/varbinds",
        )
    ]
    found += neighbour_observations(
        device,
        neighbours_of(report),
        context,
        source_note="Neighbours from the device's own LLDP and CDP tables, read over SNMP.",
        pointer="/pages/0/varbinds",
    )
    return found
