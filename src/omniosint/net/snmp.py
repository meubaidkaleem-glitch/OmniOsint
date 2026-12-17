"""A read-only SNMPv2c client: GETBULK walks of fixed subtrees, nothing else.

Only reads exist here. There is no SET, no trap handling and no guessing of
community strings: the community is the one an administrator stored for the
devices they manage. SNMPv2c sends the community in clear text, as the
protocol defines; SNMPv3 is not supported (docs/ARCHITECTURE.md, ADR-043).

The encoding follows RFC 3416 (PDUs) and the BER subset that SNMP uses
(X.690): INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER, SEQUENCE, the
application types of RFC 2578 (IpAddress, Counter32, Gauge32, TimeTicks,
Opaque, Counter64) and the three exception values.
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
from dataclasses import dataclass
from typing import Any

MAX_DATAGRAM = 65_507
# Answers are bounded: a walk stops at this many variables in total.
MAX_VARBINDS = 20_000
MAX_REPETITIONS = 25

INTEGER, OCTETS, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW = 0x80, 0x81, 0x82
GET_BULK, RESPONSE = 0xA5, 0xA2
END_TYPES = frozenset({"no_such_object", "no_such_instance", "end_of_mib_view"})

TYPE_NAMES = {
    INTEGER: "integer",
    OCTETS: "octets",
    NULL: "null",
    OID: "oid",
    IPADDRESS: "ipaddress",
    COUNTER32: "counter32",
    GAUGE32: "gauge32",
    TIMETICKS: "timeticks",
    OPAQUE: "opaque",
    COUNTER64: "counter64",
    NO_SUCH_OBJECT: "no_such_object",
    NO_SUCH_INSTANCE: "no_such_instance",
    END_OF_MIB_VIEW: "end_of_mib_view",
}
ERROR_STATUS = {
    1: "tooBig",
    2: "noSuchName",
    3: "badValue",
    4: "readOnly",
    5: "genErr",
    6: "noAccess",
    16: "authorizationError",
}


class SnmpError(Exception):
    """The agent's answer could not be used (malformed, an error status, or none)."""


class SnmpTimeout(SnmpError):
    pass


# ----------------------------------------------------------------------------- BER
def _length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    encoded = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length(len(value)) + value


def encode_integer(value: int) -> bytes:
    size = max(1, (value.bit_length() + 8) // 8)
    return _tlv(INTEGER, value.to_bytes(size, "big", signed=True))


def parse_oid(text: str) -> tuple[int, ...]:
    parts = tuple(int(part) for part in text.strip(".").split("."))
    if len(parts) < 2 or parts[0] > 2 or (parts[0] < 2 and parts[1] > 39):
        raise ValueError(f"not an object identifier: {text!r}")
    return parts


def format_oid(parts: tuple[int, ...]) -> str:
    return ".".join(str(part) for part in parts)


def encode_oid(parts: tuple[int, ...]) -> bytes:
    body = bytearray()
    for arc in [parts[0] * 40 + parts[1], *parts[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(chunk))
    return _tlv(OID, bytes(body))


def _read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """(tag, value, next offset) of the element at ``offset``."""
    if offset + 2 > len(data):
        raise SnmpError("truncated answer")
    tag = data[offset]
    size = data[offset + 1]
    offset += 2
    if size & 0x80:
        count = size & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise SnmpError("bad length in answer")
        size = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + size
    if end > len(data):
        raise SnmpError("truncated answer")
    return tag, data[offset:end], end


def _items(data: bytes) -> list[tuple[int, bytes]]:
    found, offset = [], 0
    while offset < len(data):
        tag, value, offset = _read(data, offset)
        found.append((tag, value))
    return found


def decode_oid(value: bytes) -> tuple[int, ...]:
    if not value:
        raise SnmpError("empty object identifier")
    arcs: list[int] = []
    current = 0
    for byte in value:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(current)
            current = 0
    if current:
        raise SnmpError("truncated object identifier")
    first = arcs[0]
    head = (min(first // 40, 2), first - 40 * min(first // 40, 2))
    return (*head, *arcs[1:])


def decode_value(tag: int, value: bytes) -> Any:
    if tag == INTEGER:
        return int.from_bytes(value, "big", signed=True) if value else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(value, "big", signed=False) if value else 0
    if tag in (OCTETS, OPAQUE):
        return value.hex()
    if tag == IPADDRESS:
        return ".".join(str(byte) for byte in value) if len(value) == 4 else value.hex()
    if tag == OID:
        return format_oid(decode_oid(value))
    return None


@dataclass(frozen=True, slots=True)
class VarBind:
    oid: tuple[int, ...]
    type: str
    value: Any

    def as_list(self) -> list[Any]:
        return [format_oid(self.oid), self.type, self.value]


def encode_get_bulk(community: bytes, request_id: int, oids: list[tuple[int, ...]]) -> bytes:
    bindings = b"".join(_tlv(SEQUENCE, encode_oid(oid) + _tlv(NULL, b"")) for oid in oids)
    pdu = _tlv(
        GET_BULK,
        encode_integer(request_id)
        + encode_integer(0)  # non-repeaters
        + encode_integer(MAX_REPETITIONS)
        + _tlv(SEQUENCE, bindings),
    )
    return _tlv(SEQUENCE, encode_integer(1) + _tlv(OCTETS, community) + pdu)


def decode_response(data: bytes) -> tuple[int, list[VarBind]]:
    """(request id, variable bindings) of a Response PDU. Raises ``SnmpError``."""
    tag, message, _end = _read(data, 0)
    if tag != SEQUENCE:
        raise SnmpError("not an SNMP message")
    parts = _items(message)
    if len(parts) != 3 or parts[0][0] != INTEGER or parts[2][0] != RESPONSE:
        raise SnmpError("not an SNMPv2c response")
    if int.from_bytes(parts[0][1], "big") != 1:
        raise SnmpError("not an SNMPv2c response")
    fields = _items(parts[2][1])
    if len(fields) != 4 or fields[3][0] != SEQUENCE:
        raise SnmpError("malformed response PDU")
    request_id = int.from_bytes(fields[0][1], "big", signed=True)
    status = int.from_bytes(fields[1][1], "big", signed=True)
    if status:
        raise SnmpError(f"the agent answered {ERROR_STATUS.get(status, f'error {status}')}")
    bindings = []
    for kind, binding in _items(fields[3][1]):
        if kind != SEQUENCE:
            raise SnmpError("malformed variable binding")
        pair = _items(binding)
        if len(pair) != 2 or pair[0][0] != OID:
            raise SnmpError("malformed variable binding")
        value_tag, raw = pair[1]
        bindings.append(
            VarBind(
                decode_oid(pair[0][1]),
                TYPE_NAMES.get(value_tag, f"tag_{value_tag:#x}"),
                decode_value(value_tag, raw),
            )
        )
    return request_id, bindings


# ----------------------------------------------------------------------------- transport
class _Receiver(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.queue.put_nowait(data)


@dataclass(slots=True)
class WalkResult:
    varbinds: list[VarBind]
    truncated: bool
    requests: int


class SnmpClient:
    """Walks subtrees of one agent. The community is held only in memory."""

    def __init__(
        self,
        address: str,
        community: str,
        *,
        port: int = 161,
        timeout: float = 3.0,
        retries: int = 1,
    ) -> None:
        self._address = address
        self._port = port
        self._community = community.encode("utf-8")
        self._timeout = timeout
        self._retries = retries
        self.requests = 0

    async def _exchange(
        self, transport: asyncio.DatagramTransport, receiver: _Receiver, oid: tuple[int, ...]
    ) -> list[VarBind]:
        for _attempt in range(self._retries + 1):
            request_id = secrets.randbelow(2**31 - 1) + 1
            transport.sendto(encode_get_bulk(self._community, request_id, [oid]))
            self.requests += 1
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self._timeout
            while (remaining := deadline - loop.time()) > 0:
                try:
                    data = await asyncio.wait_for(receiver.queue.get(), timeout=remaining)
                except TimeoutError:
                    break
                answered, bindings = decode_response(data)
                if answered == request_id:
                    return bindings
                # A late answer to an earlier attempt: keep waiting for this one.
        raise SnmpTimeout(
            f"No answer from {self._address}:{self._port} (the address, the community or a "
            "filter may be wrong)."
        )

    async def walk(self, roots: list[str], *, limit: int = MAX_VARBINDS) -> WalkResult:
        loop = asyncio.get_running_loop()
        transport, receiver = await loop.create_datagram_endpoint(
            _Receiver, remote_addr=(self._address, self._port)
        )
        found: list[VarBind] = []
        truncated = False
        try:
            for text in roots:
                root = parse_oid(text)
                current = root
                done = False
                while not done:
                    bindings = await self._exchange(transport, receiver, current)
                    done = not bindings
                    for binding in bindings:
                        # Past the subtree, at the end of the agent's view, or not
                        # moving forward (a faulty agent): this subtree is finished.
                        if (
                            binding.type in END_TYPES
                            or binding.oid[: len(root)] != root
                            or binding.oid <= current
                        ):
                            done = True
                            break
                        found.append(binding)
                        current = binding.oid
                        if len(found) >= limit:
                            truncated = done = True
                            break
                if truncated:
                    break
        finally:
            with contextlib.suppress(Exception):
                transport.close()
        return WalkResult(found, truncated, self.requests)
