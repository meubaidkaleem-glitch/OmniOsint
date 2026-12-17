"""Network contexts: where a non-public address or a device belongs (ADR-040).

A public Internet address names one host for everyone, so it is one entity
however it was found. A private, shared, link-local or otherwise non-public
address names a host only inside one network: ``192.168.1.1`` in one office is
not ``192.168.1.1`` in another. Addresses and devices found by authorised
internal discovery, or imported from an internal device, therefore carry the
network they were found in, written after ``@`` in their registry key:

    10.0.0.5@scope:0190a1b2-...      a private address in one scope's network
    10.0.0.0/24@scope:0190a1b2-...   a segment of that network
    mac:00:11:22:33:44:55@scope:...  a device that identified itself there

The context is the scope under which the data was collected or imported: the
scope records the authority to look at that network. Public addresses never
take a context, so a public asset found from inside is the same entity as the
one public sources describe, and a private device can never be mistaken for it.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from dataclasses import dataclass

from omniosint.indicators.types import EntityType
from omniosint.net.addresses import AddressScope, classify_address, classify_network

CONTEXT_SEPARATOR = "@"
# The key in ``Indicator.details`` that carries an active job's network context.
NETWORK_CONTEXT = "network_context"
_CONTEXT = re.compile(r"^scope:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Devices exist only inside a network; their keys always carry a context.
DEVICE_TYPES = frozenset(
    {
        EntityType.ROUTER,
        EntityType.SWITCH,
        EntityType.FIREWALL,
        EntityType.SERVER,
        EntityType.ACCESS_POINT,
        EntityType.ENDPOINT,
    }
)
DEVICE_TYPE_VALUES = frozenset(item.value for item in DEVICE_TYPES)
MAX_DEVICE_IDENTIFIER = 256


def context_for_scope(scope_id: uuid.UUID) -> str:
    return f"scope:{scope_id}"


def scope_of_context(context: str) -> uuid.UUID | None:
    if not _CONTEXT.match(context):
        return None
    return uuid.UUID(context.removeprefix("scope:"))


def valid_context(context: str) -> bool:
    return bool(_CONTEXT.match(context))


def is_public_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return classify_address(address).scope is AddressScope.GLOBAL


def is_public_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return classify_network(network) is AddressScope.GLOBAL


def split_key(key: str) -> tuple[str, str | None]:
    """``(identifier, context)`` of a registry key; the context is ``None`` when absent."""
    head, separator, tail = key.rpartition(CONTEXT_SEPARATOR)
    if separator and valid_context(tail):
        return head, tail
    return key, None


def address_key(address: str, context: str | None) -> str:
    """The registry key of an IP address found in ``context``. Raises ``ValueError``."""
    parsed = ipaddress.ip_address(address)
    if context is None or is_public_address(parsed):
        return parsed.compressed
    if not valid_context(context):
        raise ValueError("invalid network context")
    return f"{parsed.compressed}{CONTEXT_SEPARATOR}{context}"


def network_key(network: str, context: str | None) -> str:
    parsed = ipaddress.ip_network(network, strict=False)
    if context is None or is_public_network(parsed):
        return parsed.with_prefixlen
    if not valid_context(context):
        raise ValueError("invalid network context")
    return f"{parsed.with_prefixlen}{CONTEXT_SEPARATOR}{context}"


def device_key(identifier: str, context: str) -> str:
    """The registry key of a device: a typed identifier (``mac:...``, ``name:...``)
    in its network. Raises ``ValueError``."""
    text = " ".join(identifier.split()).lower()
    if not text or len(text) > MAX_DEVICE_IDENTIFIER or ":" not in text:
        raise ValueError("a device identifier is written kind:value")
    if not valid_context(context):
        raise ValueError("invalid network context")
    return f"{text}{CONTEXT_SEPARATOR}{context}"


def address_of(key: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address in an IP address entity's key, with or without a context."""
    try:
        return ipaddress.ip_address(split_key(key)[0])
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class Zone:
    """Where an entity sits in the topology."""

    kind: str  # "internet", "internal" or "unplaced"
    context: str | None = None

    @property
    def id(self) -> str:
        return f"internal:{self.context}" if self.kind == "internal" else self.kind

    def as_dict(self) -> dict[str, str | None]:
        return {"id": self.id, "kind": self.kind, "context": self.context}


INTERNET = Zone("internet")
UNPLACED = Zone("unplaced")


def zone_of(entity_type: str, key: str) -> Zone | None:
    """The zone of a network entity, or ``None`` for entities that are not part
    of a network (people, documents...).

    * ``internet``: public addresses and networks, domains, autonomous systems;
    * ``internal``: anything with a network context;
    * ``unplaced``: a non-public address with no context, as typed into a
      search; it names no particular network.
    """
    identifier, context = split_key(key)
    if context is not None:
        return Zone("internal", context)
    if entity_type == EntityType.IP_ADDRESS.value:
        try:
            public = is_public_address(ipaddress.ip_address(identifier))
        except ValueError:
            return None
        return INTERNET if public else UNPLACED
    if entity_type == EntityType.NETWORK_PREFIX.value:
        try:
            public = is_public_network(ipaddress.ip_network(identifier, strict=False))
        except ValueError:
            return None
        return INTERNET if public else UNPLACED
    if entity_type in (
        EntityType.DOMAIN.value,
        EntityType.SUBDOMAIN.value,
        EntityType.ASN.value,
        EntityType.URL.value,
        EntityType.CERTIFICATE.value,
        EntityType.CLOUD_ASSET.value,
    ):
        return INTERNET
    if entity_type in DEVICE_TYPE_VALUES:
        return UNPLACED
    return None
