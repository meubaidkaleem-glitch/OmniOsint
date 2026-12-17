"""Phase 8: authorised internal discovery (Nmap, SNMP) and LLDP/CDP ingestion.

The fixtures in ``tests/fixtures/network`` were produced in a throwaway lab of
network namespaces (docs/DEVELOPER_GUIDE.md, "Discovery test lab"): the Nmap
XML is real Nmap output, the SNMP record is what the read-only client read
from a real net-snmp agent, and the lldpd JSON is real ``lldpcli`` output.
The two Cisco files are built from Cisco's documented layout and say so.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import uuid
from pathlib import Path
from typing import Any

import pytest

from omniosint.core.config import DiscoverySettings
from omniosint.core.errors import ValidationFailed
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net import snmp
from omniosint.net.context import NETWORK_CONTEXT, context_for_scope
from omniosint.providers import nmap
from omniosint.providers.base import (
    CollectionContext,
    Indicator,
    RawPage,
    RawResult,
    contacted_ports,
)
from omniosint.providers.errors import ProviderRejectedInput
from omniosint.providers.manager import ProviderManager
from omniosint.providers.snmp import DEVICE, SnmpProvider
from omniosint.topology import imports
from omniosint.topology.devices import capabilities_from_bits, capability_names, device_type
from tests.replay import indicator

NETWORK = Path(__file__).parent.parent / "fixtures" / "network"
SCOPE = uuid.UUID("01900000-0000-7000-8000-000000000001")
HERE = context_for_scope(SCOPE)


def fixture(name: str) -> bytes:
    return (NETWORK / name).read_bytes()


def in_scope(value: str, wanted: IndicatorType | None = None) -> Indicator:
    if wanted is None and "/" in value:
        wanted = IndicatorType.NETWORK_PREFIX
    base = indicator(value, wanted)
    return Indicator(
        type=base.type,
        value=base.value,
        display=base.display,
        entity_type=base.entity_type,
        details={NETWORK_CONTEXT: HERE},
    )


@pytest.fixture
def fake_nmap(tmp_path: Path) -> Path:
    """A stand-in executable that prints a recorded Nmap run: the subprocess
    plumbing is exercised without scanning anything."""
    script = tmp_path / "nmap"
    recorded = NETWORK / "nmap_lab_ports.xml"
    script.write_text(f'#!/bin/sh\necho "$@" > {tmp_path / "argv"}\ncat {recorded}\n')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


# ----------------------------------------------------------------------------- ports
def test_contacted_ports_are_the_capability_defaults_or_a_validated_narrowing() -> None:
    assert contacted_ports(nmap.HOSTS, {}) == nmap.DISCOVERY_PORTS
    assert contacted_ports(nmap.PORTS, {}) == nmap.DEFAULT_PORTS
    assert contacted_ports(nmap.PORTS, {"ports": [443, 22, 22]}) == (22, 443)
    # Host discovery does not take a port list: an option is ignored, not obeyed.
    assert contacted_ports(nmap.HOSTS, {"ports": [1]}) == nmap.DISCOVERY_PORTS
    for bad in ([0], [65536], ["22"], [True], "22", list(range(1, 2000))):
        with pytest.raises(ValueError, match="port"):
            contacted_ports(nmap.PORTS, {"ports": bad})
    assert contacted_ports(DEVICE, {}) == (161,)


# ----------------------------------------------------------------------------- Nmap
def test_nmap_is_reported_not_installed_rather_than_installed(tmp_path: Path) -> None:
    adapter = nmap.NmapProvider(DiscoverySettings(nmap_path=str(tmp_path / "missing")))
    reason = adapter.unavailable_reason()
    assert reason is not None and reason.startswith("Not installed")
    assert "does not install" in reason


def test_nmap_command_is_a_fixed_argument_list(fake_nmap: Path) -> None:
    adapter = nmap.NmapProvider(DiscoverySettings(nmap_path=str(fake_nmap), max_rate=50))
    assert adapter.unavailable_reason() is None
    hosts = adapter.command(in_scope("10.77.0.0/24"), nmap.HOSTS, {})
    assert hosts == [
        str(fake_nmap), "-sn", "-n", "-PS22,80,135,443,445,3389", "--max-retries", "1",
        "--host-timeout", "60s", "--max-rate", "50", "-oX", "-", "--no-stylesheet",
        "10.77.0.0/24",
    ]  # fmt: skip
    ports = adapter.command(
        in_scope("10.77.0.3"), nmap.PORTS, {"ports": [80, 22], "service_detection": True}
    )
    assert ports[1:7] == ["-sT", "-Pn", "-n", "-p", "22,80", "-sV"]
    assert ports[-1] == "10.77.0.3"
    # No scripts, OS detection, UDP or traceroute; no shell to interpret anything.
    for argv in (hosts, ports):
        assert not {"-sC", "--script", "-O", "-A", "-sU", "--traceroute"} & set(argv)
    v6 = adapter.command(in_scope("fd00::1"), nmap.PORTS, {})
    assert "-6" in v6


def test_nmap_refuses_targets_over_the_configured_limits(fake_nmap: Path) -> None:
    adapter = nmap.NmapProvider(
        DiscoverySettings(nmap_path=str(fake_nmap), max_port_scan_addresses=16)
    )
    reason = adapter.not_applicable(in_scope("10.0.0.0/24"), nmap.PORTS)
    assert reason is not None and "256 addresses" in reason
    assert adapter.not_applicable(in_scope("10.0.0.0/24"), nmap.HOSTS) is None
    with pytest.raises(ProviderRejectedInput):
        adapter.command(in_scope("10.0.0.0/24"), nmap.PORTS, {})
    with pytest.raises(ProviderRejectedInput):
        adapter.command(in_scope("10.0.0.1"), nmap.PORTS, {"ports": [70000]})


def test_nmap_host_discovery_output_is_read_into_contextual_hosts() -> None:
    run = nmap.parse_nmap_xml(fixture("nmap_lab_hosts.xml"))
    found = nmap.observations(
        run,
        network_context=HERE,
        target=(EntityType.NETWORK_PREFIX, f"10.77.0.0/24@{HERE}"),
    )
    hosts = [item for item in found if item.kind == nmap.HOST]
    assert sorted(str(item.entity_display) for item in hosts) == [
        "10.77.0.1",
        "10.77.0.2",
        "10.77.0.3",
    ]
    assert all(item.entity_value.endswith(f"@{HERE}") for item in hosts)
    r1 = next(item for item in hosts if item.entity_display == "10.77.0.2")
    assert r1.attributes["mac"] == "02:77:00:00:00:02"
    scan = found[-1]
    assert scan.kind == nmap.SCAN
    assert scan.attributes["hosts_up"] == 3
    assert scan.attributes["note"] == nmap.ABSENCE


def test_nmap_port_scan_separates_probed_services_from_table_guesses() -> None:
    run = nmap.parse_nmap_xml(fixture("nmap_lab_ports.xml"))
    found = nmap.observations(run, network_context=HERE, target=None)
    host = next(item for item in found if item.entity_display == "10.77.0.3")
    ports = {item["port"]: item for item in host.attributes["ports"]}
    assert ports[22]["service_basis"] == "guessed"
    assert ports[80]["service_basis"] == "probed"
    assert host.attributes["note"] == nmap.TABLE_GUESS
    assert {22, 80} <= set(host.attributes["open_ports"])


def test_nmap_xml_with_entities_is_refused() -> None:
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>'
        b"<nmaprun>&b;</nmaprun>"
    )
    with pytest.raises(Exception, match="not valid XML"):
        nmap.parse_nmap_xml(bomb)


def test_nmap_collect_runs_the_executable_and_keeps_its_output(
    fake_nmap: Path, tmp_path: Path
) -> None:
    adapter = nmap.NmapProvider(DiscoverySettings(nmap_path=str(fake_nmap)))
    target = in_scope("10.77.0.3")

    async def progress(_: dict[str, Any]) -> None:
        return None

    raw = asyncio.run(
        adapter.collect(
            target,
            CollectionContext(
                capability=nmap.PORTS,
                http=None,
                credentials={},
                options={"ports": [22, 80]},
                progress=progress,
            ),
        )
    )
    assert raw.pages[0].content == fixture("nmap_lab_ports.xml")
    assert (tmp_path / "argv").read_text().split()[-1] == "10.77.0.3"
    found, error, _ = ProviderManager.normalize(adapter, target, nmap.PORTS, raw)
    assert error is None and found is not None
    assert found[-1].entity_value == f"10.77.0.3@{HERE}"


# ----------------------------------------------------------------------------- SNMP codec
def test_ber_round_trips_object_identifiers_and_integers() -> None:
    for text in ("1.3.6.1.2.1.1.5.0", "1.0.8802.1.1.2.1.4.1.1", "2.999.3"):
        parts = snmp.parse_oid(text)
        encoded = snmp.encode_oid(parts)
        assert snmp.decode_oid(encoded[2:]) == parts
    for value in (0, 1, 127, 128, 255, 256, -1, 2**31 - 1):
        encoded = snmp.encode_integer(value)
        assert snmp.decode_value(snmp.INTEGER, encoded[2:]) == value
    with pytest.raises(ValueError, match="not an object identifier"):
        snmp.parse_oid("1.40.1")


def _encode_value(kind: str, value: Any) -> bytes:
    if kind == "integer":
        return snmp.encode_integer(value)
    if kind in ("counter32", "gauge32", "timeticks"):
        tag = {"counter32": snmp.COUNTER32, "gauge32": snmp.GAUGE32}.get(kind, snmp.TIMETICKS)
        return snmp._tlv(tag, int(value).to_bytes(5, "big").lstrip(b"\0") or b"\0")
    if kind == "octets":
        return snmp._tlv(snmp.OCTETS, bytes.fromhex(value))
    if kind == "ipaddress":
        return snmp._tlv(snmp.IPADDRESS, bytes(int(part) for part in value.split(".")))
    if kind == "oid":
        return snmp.encode_oid(snmp.parse_oid(value))
    raise AssertionError(kind)


class RecordedAgent(asyncio.DatagramProtocol):
    """Answers GETBULK requests from the recorded variables, like an agent would."""

    def __init__(self, community: bytes, varbinds: list[list[Any]]) -> None:
        self.community = community
        self.table = sorted((snmp.parse_oid(oid), kind, value) for oid, kind, value in varbinds)
        self.transport: asyncio.DatagramTransport | None = None
        self.requests = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.requests += 1
        _tag, message, _ = snmp._read(data, 0)
        _version, community, pdu = snmp._items(message)
        if community[1] != self.community:
            return  # a wrong community gets no answer, as real agents do
        assert pdu[0] == snmp.GET_BULK
        request_id, _non, repetitions, bindings = snmp._items(pdu[1])
        start = snmp.decode_oid(snmp._items(snmp._items(bindings[1])[0][1])[0][1])
        after = [row for row in self.table if row[0] > start][: int.from_bytes(repetitions[1])]
        encoded = b"".join(
            snmp._tlv(snmp.SEQUENCE, snmp.encode_oid(oid) + _encode_value(kind, value))
            for oid, kind, value in after
        ) or snmp._tlv(snmp.SEQUENCE, snmp.encode_oid(start) + snmp._tlv(snmp.END_OF_MIB_VIEW, b""))
        body = (
            snmp._tlv(snmp.INTEGER, request_id[1])
            + snmp.encode_integer(0)
            + snmp.encode_integer(0)
            + snmp._tlv(snmp.SEQUENCE, encoded)
        )
        reply = snmp._tlv(
            snmp.SEQUENCE,
            snmp.encode_integer(1)
            + snmp._tlv(snmp.OCTETS, self.community)
            + snmp._tlv(snmp.RESPONSE, body),
        )
        assert self.transport is not None
        self.transport.sendto(reply, addr)


def _recorded() -> dict[str, Any]:
    return dict(json.loads(fixture("snmp_lab_r1.json")))


def test_snmp_client_walks_subtrees_and_stops_at_their_end() -> None:
    recorded = _recorded()

    async def scenario() -> tuple[snmp.WalkResult, int]:
        loop = asyncio.get_running_loop()
        transport, agent = await loop.create_datagram_endpoint(
            lambda: RecordedAgent(b"lab-ro", recorded["varbinds"]), local_addr=("127.0.0.1", 0)
        )
        port = transport.get_extra_info("sockname")[1]
        try:
            client = snmp.SnmpClient("127.0.0.1", "lab-ro", port=port, timeout=2, retries=0)
            result = await client.walk(recorded["walked"])
        finally:
            transport.close()
        return result, agent.requests

    result, requests = asyncio.run(scenario())
    assert [item.as_list() for item in result.varbinds] == recorded["varbinds"]
    assert not result.truncated
    assert result.requests == requests


def test_snmp_client_times_out_on_a_wrong_community() -> None:
    async def scenario() -> None:
        loop = asyncio.get_running_loop()
        transport, _agent = await loop.create_datagram_endpoint(
            lambda: RecordedAgent(b"right", _recorded()["varbinds"]),
            local_addr=("127.0.0.1", 0),
        )
        port = transport.get_extra_info("sockname")[1]
        try:
            client = snmp.SnmpClient("127.0.0.1", "wrong", port=port, timeout=0.2, retries=1)
            await client.walk(["1.3.6.1.2.1.1"])
        finally:
            transport.close()

    with pytest.raises(snmp.SnmpTimeout):
        asyncio.run(scenario())


def test_snmp_responses_with_errors_or_garbage_are_refused() -> None:
    with pytest.raises(snmp.SnmpError):
        snmp.decode_response(b"\x30\x03\x02\x01")
    with pytest.raises(snmp.SnmpError):
        snmp.decode_response(snmp._tlv(snmp.SEQUENCE, snmp.encode_integer(1)))
    body = (
        snmp.encode_integer(7)
        + snmp.encode_integer(5)  # genErr
        + snmp.encode_integer(1)
        + snmp._tlv(snmp.SEQUENCE, b"")
    )
    message = snmp._tlv(
        snmp.SEQUENCE,
        snmp.encode_integer(1) + snmp._tlv(snmp.OCTETS, b"x") + snmp._tlv(snmp.RESPONSE, body),
    )
    with pytest.raises(snmp.SnmpError, match="genErr"):
        snmp.decode_response(message)


def test_the_snmp_request_carries_no_set_and_only_getbulk() -> None:
    request = snmp.encode_get_bulk(b"c", 5, [snmp.parse_oid("1.3.6.1.2.1.1")])
    _tag, message, _ = snmp._read(request, 0)
    assert snmp._items(message)[2][0] == snmp.GET_BULK


# ----------------------------------------------------------------------------- SNMP records
def _snmp_raw() -> RawResult:
    return RawResult(
        pages=(
            RawPage(
                content=fixture("snmp_lab_r1.json"),
                content_type="application/json",
                received_at=None,  # type: ignore[arg-type]
            ),
        )
    )


def test_the_snmp_record_never_holds_the_community() -> None:
    assert b"omni-lab-ro" not in fixture("snmp_lab_r1.json")
    assert "1.3.6.1.2.1.1.4" not in _recorded()["walked"]  # sysContact is not read


def test_snmp_record_describes_the_device_and_its_neighbours() -> None:
    adapter = SnmpProvider()
    found = adapter.normalize(in_scope("10.77.0.2"), DEVICE, _snmp_raw())
    device = found[0]
    assert device.entity_type is EntityType.ROUTER
    assert device.entity_display == "lab-r1"
    assert device.entity_value.endswith(f"@{HERE}")
    relations = {(item.relation, item.type) for item in device.related}
    assert ("has_address", EntityType.IP_ADDRESS) in relations
    assert ("attached_to", EntityType.NETWORK_PREFIX) in relations
    addresses = {item.value for item in device.related if item.relation == "has_address"}
    assert f"10.77.0.2@{HERE}" in addresses
    assert all(item.value.endswith(f"@{HERE}") for item in device.related)
    neighbours = next(item for item in found if item.kind == "network.neighbors")
    heard = {(item.relation, item.type, item.value) for item in neighbours.related}
    assert any(rel == "lldp_neighbor" for rel, _type, _v in heard)


def test_snmp_records_are_refused_outside_a_scope() -> None:
    with pytest.raises(ProviderRejectedInput):
        SnmpProvider().normalize(indicator("10.77.0.2"), DEVICE, _snmp_raw())


def test_device_types_follow_advertised_capabilities() -> None:
    assert device_type(["router", "bridge"])[0] is EntityType.ROUTER
    assert device_type(["bridge"])[0] is EntityType.SWITCH
    assert device_type(capability_names(["W"]))[0] is EntityType.ACCESS_POINT
    assert device_type([])[0] is EntityType.ENDPOINT
    assert device_type([], [2])[0] is EntityType.SWITCH
    # LLDP's BITS: bit 4 (bridge) and bit 5 (router) of the first octet.
    assert set(capabilities_from_bits("28")) == {"bridge", "router"}


# ----------------------------------------------------------------------------- imports
def test_formats_are_detected_from_content() -> None:
    assert imports.detect_format(fixture("lldpd_lab_h1.json")) == "lldpd_json"
    assert imports.detect_format(fixture("nmap_lab_hosts.xml")) == "nmap_xml"
    assert imports.detect_format(fixture("cisco_cdp_documented.txt")) == "cisco_cdp"
    assert imports.detect_format(fixture("cisco_lldp_documented.txt")) == "cisco_lldp"


def test_lldpd_import_records_the_local_chassis_and_its_neighbour() -> None:
    parsed = imports.parse_import(fixture("lldpd_lab_h1.json"))
    assert parsed.local is not None and parsed.local.display == "lab-h1"
    assert not parsed.warnings
    found = imports.import_observations(parsed, HERE)
    table = found[0]
    assert table.entity_value == f"mac:02:77:00:00:00:03@{HERE}"
    assert [(item.relation, item.type, item.value) for item in table.related] == [
        ("lldp_neighbor", EntityType.ROUTER, f"mac:02:77:00:00:00:02@{HERE}")
    ]
    advertised = [item for item in found if item.kind == "network.advertised"]
    assert advertised and all(item.related[0].value == f"10.77.0.2@{HERE}" for item in advertised)


def test_a_neighbour_table_without_its_chassis_needs_the_device_named() -> None:
    parsed = imports.parse_import(fixture("lldpd_lab_h1_neighbors_only.json"))
    assert parsed.local is None
    with pytest.raises(ValidationFailed):
        imports.import_observations(parsed, HERE)
    found = imports.import_observations(parsed, HERE, device_name="lab-h1")
    assert found[0].entity_value == f"name:lab-h1@{HERE}"


def test_cisco_text_is_read_but_marked_as_not_checked_against_a_device() -> None:
    cdp = imports.parse_import(fixture("cisco_cdp_documented.txt"))
    assert cdp.warnings == [imports.NOT_VERIFIED]
    found = imports.import_observations(cdp, HERE)
    assert {(item.relation, item.type, item.value) for item in found[0].related} == {
        ("cdp_neighbor", EntityType.SWITCH, f"name:access-sw2.example.net@{HERE}"),
        ("cdp_neighbor", EntityType.ROUTER, f"name:edge-r1@{HERE}"),
    }
    lldp = imports.parse_import(fixture("cisco_lldp_documented.txt"))
    found = imports.import_observations(lldp, HERE, device_kind="switch")
    assert found[0].entity_type is EntityType.SWITCH
    assert {item.value for item in found[0].related} == {
        f"mac:0c:11:67:02:3b:80@{HERE}",
        f"mac:6c:41:0e:22:91:aa@{HERE}",
    }


def test_imports_refuse_what_they_cannot_read() -> None:
    for content in (b"", b"hello world", b"{not json", b"\x00\x01\x02"):
        with pytest.raises(ValidationFailed):
            imports.import_observations(imports.parse_import(content), HERE)
    with pytest.raises(ValidationFailed):
        imports.parse_import(b"x", "pcap")


def test_imported_nmap_runs_use_the_same_reader_as_live_scans() -> None:
    parsed = imports.parse_import(fixture("nmap_lab_hosts.xml"))
    found = imports.import_observations(parsed, HERE)
    assert sorted(item.entity_value for item in found if item.kind == nmap.HOST) == sorted(
        f"10.77.0.{n}@{HERE}" for n in (1, 2, 3)
    )


def test_fixtures_hold_no_private_lab_secrets() -> None:
    for name in os.listdir(NETWORK):
        assert b"omni-lab-ro" not in fixture(name)
