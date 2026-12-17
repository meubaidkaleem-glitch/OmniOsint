"""Network devices and their neighbours, as the devices themselves report them.

Shared by the SNMP adapter and by imports of LLDP and CDP neighbour tables.
Everything here becomes observations on entities keyed in one network
context (ADR-040): a device is identified by what it advertises (its LLDP
chassis identifier, or its name), never by guesswork.

The kind of device comes from what it says it does: the LLDP or CDP
capabilities it has enabled, or the layers of its SNMP ``sysServices``.
Without either, it is an ``endpoint``. The basis is kept with the observation.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from omniosint.indicators.types import EntityType
from omniosint.net.addresses import AddressScope, classify_address
from omniosint.net.context import address_key, device_key, network_key
from omniosint.providers.base import Observation, RelatedEntity
from omniosint.providers.common import compact

DEVICE = "network.device"
NEIGHBOURS = "network.neighbors"
ADVERTISED = "network.advertised"
MAX_NEIGHBOURS = 512
MAX_ADDRESSES = 256

# LLDP-MIB LldpSystemCapabilitiesMap bit order (IEEE 802.1AB).
LLDP_CAPABILITY_BITS = (
    "other",
    "repeater",
    "bridge",
    "wlan_access_point",
    "router",
    "telephone",
    "docsis_cable_device",
    "station",
)
_CAPABILITY_WORDS = {
    "other": "other",
    "repeater": "repeater",
    "bridge": "bridge",
    "switch": "bridge",
    "trans-bridge": "bridge",
    "source-route-bridge": "bridge",
    "wlan": "wlan_access_point",
    "wlanaccesspoint": "wlan_access_point",
    "router": "router",
    "telephone": "telephone",
    "phone": "telephone",
    "docsis": "docsis_cable_device",
    "station": "station",
    "host": "station",
    # One-letter codes of Cisco's "show lldp neighbors" (R, B, T, C, W, P, S, O).
    "r": "router",
    "b": "bridge",
    "t": "telephone",
    "c": "docsis_cable_device",
    "w": "wlan_access_point",
    "p": "repeater",
    "s": "station",
    "o": "other",
}
_MAC = re.compile(r"^[0-9a-f]{12}$")


def capability_names(words: Iterable[str]) -> list[str]:
    """Canonical capability names from LLDP or CDP wording."""
    found = []
    for word in words:
        name = _CAPABILITY_WORDS.get(word.strip().lower())
        if name and name not in found:
            found.append(name)
    return found


def capabilities_from_bits(hex_value: str) -> list[str]:
    """The capabilities set in an LLDP-MIB BITS value (hex octets)."""
    try:
        data = bytes.fromhex(hex_value)
    except ValueError:
        return []
    return [
        name
        for index, name in enumerate(LLDP_CAPABILITY_BITS)
        if index // 8 < len(data) and data[index // 8] & (0x80 >> (index % 8))
    ]


def services_layers(value: int | None) -> list[int]:
    """The OSI layers set in SNMP ``sysServices`` (RFC 3418)."""
    if value is None or value < 0:
        return []
    return [layer for layer in range(1, 8) if value & (1 << (layer - 1))]


def device_type(capabilities: Iterable[str], layers: Iterable[int] = ()) -> tuple[EntityType, str]:
    """The entity type of a device and the basis for it."""
    caps = set(capabilities)
    if caps:
        if "router" in caps:
            return EntityType.ROUTER, "advertised capabilities"
        if "bridge" in caps:
            return EntityType.SWITCH, "advertised capabilities"
        if "wlan_access_point" in caps:
            return EntityType.ACCESS_POINT, "advertised capabilities"
        return EntityType.ENDPOINT, "advertised capabilities"
    found = set(layers)
    if 3 in found:
        return EntityType.ROUTER, "SNMP sysServices (network layer)"
    if 2 in found:
        return EntityType.SWITCH, "SNMP sysServices (data link layer)"
    if 7 in found:
        return EntityType.SERVER, "SNMP sysServices (application layer)"
    return EntityType.ENDPOINT, "nothing advertised"


def normalize_mac(value: str) -> str | None:
    """``02:77:00:00:00:03`` from any common spelling, or ``None``."""
    text = re.sub(r"[^0-9a-fA-F]", "", value)
    if not _MAC.match(text.lower()):
        return None
    return ":".join(text[i : i + 2] for i in range(0, 12, 2)).upper()


def mac_from_hex(hex_value: str) -> str | None:
    return normalize_mac(hex_value) if len(hex_value) == 12 else None


def text_from_hex(hex_value: str, limit: int = 512) -> str | None:
    """A printable string from SNMP octets, or ``None`` for binary content."""
    try:
        text = bytes.fromhex(hex_value).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    text = text.replace("\x00", "").strip()
    if not text or any(not char.isprintable() and char not in "\t\r\n" for char in text):
        return None
    return " ".join(text.split())[:limit]


def chassis_identifier(subtype: str | int | None, value: str) -> str | None:
    """A device identifier from an LLDP chassis ID: ``mac:...`` for MAC
    addresses, ``addr:...`` for network addresses, ``chassis:...`` otherwise.

    ``subtype`` is an LLDP-MIB number (4 = MAC address, 5 = network address)
    or an lldpd word (``mac``, ``ip``, ``local``, ``ifname``...)."""
    text = value.strip()
    if not text:
        return None
    if subtype in (4, "mac"):
        mac = normalize_mac(text)
        return f"mac:{mac}" if mac else None
    if subtype in (5, "ip"):
        return f"addr:{text}"
    return f"chassis:{' '.join(text.split())[:200]}"


def name_identifier(name: str) -> str:
    return f"name:{' '.join(name.split())[:200]}"


@dataclass(slots=True)
class DeviceRef:
    """A device as an entity: its typed identifier, type and display name."""

    identifier: str
    type: EntityType
    display: str
    type_basis: str = ""

    def key(self, context: str) -> str:
        return device_key(self.identifier, context)

    def related(self, context: str, relation: str) -> RelatedEntity:
        return RelatedEntity(
            type=self.type, value=self.key(context), display=self.display, relation=relation
        )


@dataclass(slots=True)
class Neighbour:
    protocol: str  # "lldp" or "cdp"
    local_port: str | None
    device: DeviceRef
    port_id: str | None = None
    port_description: str | None = None
    system_name: str | None = None
    description: str | None = None
    platform: str | None = None
    capabilities: list[str] = field(default_factory=list)
    management_addresses: list[str] = field(default_factory=list)

    def record(self) -> dict[str, Any]:
        return compact(
            {
                "protocol": self.protocol,
                "local_port": self.local_port,
                "device": self.device.display,
                "device_identifier": self.device.identifier,
                "port_id": self.port_id,
                "port_description": self.port_description,
                "system_name": self.system_name,
                "description": self.description,
                "platform": self.platform,
                "capabilities": self.capabilities,
                "management_addresses": self.management_addresses,
            }
        )


def usable_address(value: str) -> str | None:
    """An address worth recording for a device: not loopback, unspecified,
    multicast or link-local."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    scope = classify_address(address).scope
    if scope in (
        AddressScope.LOOPBACK,
        AddressScope.UNSPECIFIED,
        AddressScope.MULTICAST,
        AddressScope.LINK_LOCAL,
        AddressScope.BROADCAST,
    ):
        return None
    return address.compressed


def address_entity(value: str, context: str, relation: str) -> RelatedEntity:
    return RelatedEntity(
        type=EntityType.IP_ADDRESS,
        value=address_key(value, context),
        display=value,
        relation=relation,
    )


def segment_entity(interface: ipaddress.IPv4Interface | ipaddress.IPv6Interface,
                   context: str) -> RelatedEntity | None:  # fmt: skip
    """The segment an interface address sits in, or ``None`` for host routes."""
    network = interface.network
    if network.prefixlen >= network.max_prefixlen - 1:
        return None
    return RelatedEntity(
        type=EntityType.NETWORK_PREFIX,
        value=network_key(network.with_prefixlen, context),
        display=network.with_prefixlen,
        relation="attached_to",
    )


def neighbour_observations(
    local: DeviceRef,
    neighbours: list[Neighbour],
    context: str,
    *,
    source_note: str,
    pointer: str,
) -> list[Observation]:
    """The local device's neighbour table, and what each neighbour advertised."""
    kept = neighbours[:MAX_NEIGHBOURS]
    if not kept:
        return []
    related: list[RelatedEntity] = []
    seen: set[tuple[str, str]] = set()
    for item in kept:
        relation = f"{item.protocol}_neighbor"
        if item.device.identifier == local.identifier or (item.device.identifier, relation) in seen:
            continue
        seen.add((item.device.identifier, relation))
        related.append(item.device.related(context, relation))
    found = [
        Observation(
            kind=NEIGHBOURS,
            entity_type=local.type,
            entity_value=local.key(context),
            entity_display=local.display,
            attributes={
                "neighbors": [item.record() for item in kept],
                "count": len(kept),
                "network_context": context,
                "note": source_note,
            },
            related=tuple(related),
            raw_pointer=pointer,
        )
    ]
    for index, item in enumerate(kept):
        if item.device.identifier == local.identifier:
            continue
        addresses = [a for a in (usable_address(v) for v in item.management_addresses) if a]
        found.append(
            Observation(
                kind=ADVERTISED,
                entity_type=item.device.type,
                entity_value=item.device.key(context),
                entity_display=item.device.display,
                attributes=compact(
                    {
                        "protocol": item.protocol,
                        "system_name": item.system_name,
                        "description": item.description,
                        "platform": item.platform,
                        "capabilities": item.capabilities,
                        "type_basis": item.device.type_basis,
                        "management_addresses": addresses,
                        "heard_by": local.display,
                        "heard_on_port": item.local_port,
                        "port_id": item.port_id,
                        "port_description": item.port_description,
                        "network_context": context,
                        "note": "What the neighbour advertised about itself, as heard by "
                        f"{local.display}.",
                    }
                ),
                related=tuple(
                    address_entity(address, context, "has_address")
                    for address in addresses[:MAX_ADDRESSES]
                ),
                raw_pointer=f"{pointer}/{index}",
            )
        )
    return found
