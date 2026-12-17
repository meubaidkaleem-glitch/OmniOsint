"""Nmap: authorised host and port discovery inside an approved scope (ADR-041).

Nmap is a separate program the user installs (ADR-016); OmniOSINT finds it on
the PATH or at ``discovery.nmap_path`` and never installs or bundles it. Each
run is an active operation: it is planned only in active mode, against a
scope that permits discovery and covers the whole target and every port
contacted, waits for someone to approve it, and is checked against the scope
again just before it starts.

Only these command lines are ever run (no shell; the target is a validated
address or network):

* host discovery: ``nmap -sn -n -PS<ports> --max-retries 1 --host-timeout 60s
  --max-rate <rate> -oX - --no-stylesheet [-6] <targets>``: which addresses
  answer a TCP connection attempt to a few common ports (and, when Nmap has
  the privileges, ARP on the local segment);
* port scan: ``nmap -sT -Pn -n -p <ports> [-sV --version-light] --max-retries 2
  --host-timeout 300s --max-rate <rate> -oX - --no-stylesheet [-6] <targets>``:
  a full TCP connection to each listed port, nothing else.

Never: scripts (NSE), operating system detection, UDP, traceroute, timing
above the configured rate, or anything that sends exploit or brute-force
traffic. Names are not resolved (``-n``), so no DNS server learns which
internal addresses were scanned.

The XML Nmap writes is the raw record. ``parse_nmap_xml`` reads it (with
``defusedxml``: the file can carry text that came from the network) for this
adapter and for importing a scan the user ran themselves.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from defusedxml import ElementTree

from omniosint.core.config import DiscoverySettings, Settings
from omniosint.core.timeutil import utcnow
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.addresses import IPNetwork
from omniosint.net.context import NETWORK_CONTEXT, address_key, network_key
from omniosint.providers.base import (
    Capability,
    CollectionContext,
    HealthResult,
    Indicator,
    IntelligenceProvider,
    Observation,
    Operation,
    ProviderMetadata,
    RateLimit,
    RawPage,
    RawResult,
    contacted_ports,
)
from omniosint.providers.common import compact
from omniosint.providers.errors import (
    ProviderMalformedResponse,
    ProviderRejectedInput,
    ProviderTimeout,
    ProviderUnavailable,
)

NAME = "Nmap"
HOST = "network.host"
SCAN = "network.scan"
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 1024
# TCP ports host discovery tries: remote administration and common services,
# so Windows and Unix hosts that drop ICMP still answer.
DISCOVERY_PORTS = (22, 80, 135, 443, 445, 3389)
# What a port scan contacts unless the request lists its own ports.
DEFAULT_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
    636, 873, 993, 995, 1433, 1521, 1723, 2049, 3000, 3306, 3389, 5000, 5432, 5900,
    5985, 5986, 6379, 8000, 8080, 8443, 9000, 9090, 9100, 9200, 27017,
)  # fmt: skip
TARGETS = frozenset(
    {
        IndicatorType.IPV4,
        IndicatorType.IPV6,
        IndicatorType.NETWORK_PREFIX,
        IndicatorType.IP_RANGE,
    }
)
TABLE_GUESS = (
    "Service names marked as guessed come from Nmap's table of usual ports, not from what answered."
)
ABSENCE = (
    "An address that did not answer may be switched off, filtered or not in use; "
    "absence is not proof that nothing is there."
)

HOSTS = Capability(
    id="nmap.hosts",
    name="Which addresses answer (Nmap host discovery)",
    description=(
        "Which addresses in an approved scope answer a TCP connection attempt on a few "
        "common ports (and ARP on the local segment when Nmap has the privileges). No "
        "ports are scanned and no names are resolved."
    ),
    accepts=TARGETS,
    operation=Operation.DISCOVERY,
    cache_ttl_seconds=0,
    timeout_seconds=900.0,
    max_pages=1,
    max_results=MAX_HOSTS,
    ports=DISCOVERY_PORTS,
)
PORTS = Capability(
    id="nmap.ports",
    name="Open TCP ports (Nmap connect scan)",
    description=(
        "A full TCP connection to each listed port of each address in an approved scope; "
        "optionally a light service-version probe on the open ones. No scripts, no "
        "operating system detection, no UDP."
    ),
    accepts=TARGETS,
    operation=Operation.DISCOVERY,
    cache_ttl_seconds=0,
    timeout_seconds=1800.0,
    max_pages=1,
    max_results=MAX_HOSTS,
    options=frozenset({"ports", "service_detection"}),
    ports=DEFAULT_PORTS,
)


# ----------------------------------------------------------------------------- targets
def target_networks(indicator: Indicator) -> list[IPNetwork]:
    """The networks an indicator names. Raises ``ProviderRejectedInput``."""
    value = indicator.value.strip()
    try:
        if indicator.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            return [ipaddress.ip_network(value)]
        if indicator.type is IndicatorType.NETWORK_PREFIX:
            return [ipaddress.ip_network(value, strict=False)]
        if indicator.type is IndicatorType.IP_RANGE:
            first, last = (ipaddress.ip_address(part.strip()) for part in value.split("-", 1))
            return list(ipaddress.summarize_address_range(first, last))
    except ValueError as error:
        raise ProviderRejectedInput("Not an address, network or range Nmap can take.") from error
    raise ProviderRejectedInput("Nmap takes addresses, networks and ranges only.")


def address_count(networks: Sequence[IPNetwork]) -> int:
    return sum(network.num_addresses for network in networks)


# ----------------------------------------------------------------------------- the XML
@dataclass(slots=True)
class NmapPort:
    port: int
    protocol: str
    state: str
    reason: str | None
    service: str | None
    method: str | None
    product: str | None
    version: str | None
    extra: str | None


@dataclass(slots=True)
class NmapHost:
    address: str
    state: str
    reason: str | None
    mac: str | None = None
    vendor: str | None = None
    hostnames: list[dict[str, str]] = field(default_factory=list)
    ports: list[NmapPort] = field(default_factory=list)
    index: int = 0


@dataclass(slots=True)
class NmapRun:
    version: str | None
    args: str | None
    started: datetime | None
    technique: str | None
    scanned_ports: str | None
    hosts: list[NmapHost]
    summary: str | None
    hosts_up: int | None
    hosts_total: int | None


def _text(value: str | None, limit: int = 256) -> str | None:
    if value is None:
        return None
    cleaned = " ".join(value.split())
    return cleaned[:limit] or None


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def parse_nmap_xml(content: bytes) -> NmapRun:
    """Read Nmap's XML output (``-oX``). Raises ``ProviderMalformedResponse``."""
    if len(content) > MAX_OUTPUT_BYTES:
        raise ProviderMalformedResponse("The Nmap output is larger than OmniOSINT reads.")
    try:
        root = ElementTree.fromstring(content, forbid_dtd=False)
    except (ElementTree.ParseError, ValueError) as error:  # defusedxml's refusals are ValueErrors
        raise ProviderMalformedResponse("The Nmap output is not valid XML.") from error
    if root.tag != "nmaprun":
        raise ProviderMalformedResponse("Not Nmap XML output (no nmaprun element).")
    started = _int(root.get("start"))
    scaninfo = root.find("scaninfo")
    hosts: list[NmapHost] = []
    for index, element in enumerate(root.findall("host")):
        if len(hosts) >= MAX_HOSTS:
            break
        status = element.find("status")
        address, mac, vendor = None, None, None
        for item in element.findall("address"):
            kind = item.get("addrtype")
            if kind in ("ipv4", "ipv6") and address is None:
                address = item.get("addr")
            elif kind == "mac":
                mac = _text(item.get("addr"), 32)
                vendor = _text(item.get("vendor"), 128)
        if address is None:
            continue
        try:
            address = ipaddress.ip_address(address).compressed
        except ValueError:
            continue
        host = NmapHost(
            address=address,
            state=(status.get("state") if status is not None else None) or "unknown",
            reason=_text(status.get("reason") if status is not None else None, 64),
            mac=mac.upper() if mac else None,
            vendor=vendor,
            index=index,
        )
        names = element.find("hostnames")
        for name in names.findall("hostname") if names is not None else []:
            if (text := _text(name.get("name"))) is not None:
                host.hostnames.append({"name": text, "type": _text(name.get("type"), 16) or ""})
        ports = element.find("ports")
        for port in ports.findall("port") if ports is not None else []:
            if len(host.ports) >= MAX_PORTS_PER_HOST:
                break
            number = _int(port.get("portid"))
            if number is None:
                continue
            state = port.find("state")
            service = port.find("service")
            host.ports.append(
                NmapPort(
                    port=number,
                    protocol=_text(port.get("protocol"), 8) or "tcp",
                    state=(state.get("state") if state is not None else None) or "unknown",
                    reason=_text(state.get("reason") if state is not None else None, 64),
                    service=_text(service.get("name") if service is not None else None, 64),
                    method=_text(service.get("method") if service is not None else None, 16),
                    product=_text(service.get("product") if service is not None else None),
                    version=_text(service.get("version") if service is not None else None, 128),
                    extra=_text(service.get("extrainfo") if service is not None else None),
                )
            )
        hosts.append(host)
    finished = root.find("runstats/finished")
    counts = root.find("runstats/hosts")
    return NmapRun(
        version=_text(root.get("version"), 32),
        args=_text(root.get("args"), 2048),
        started=datetime.fromtimestamp(started, UTC) if started else None,
        technique=_text(scaninfo.get("type") if scaninfo is not None else None, 32),
        scanned_ports=_text(scaninfo.get("services") if scaninfo is not None else None, 8192),
        hosts=hosts,
        summary=_text(finished.get("summary") if finished is not None else None, 512),
        hosts_up=_int(counts.get("up")) if counts is not None else None,
        hosts_total=_int(counts.get("total")) if counts is not None else None,
    )


def _port_record(port: NmapPort) -> dict[str, Any]:
    return compact(
        {
            "port": port.port,
            "protocol": port.protocol,
            "state": port.state,
            "reason": port.reason,
            "service": port.service,
            "service_basis": "guessed" if port.method == "table" else port.method,
            "product": port.product,
            "version": port.version,
            "extra": port.extra,
        }
    )


def observations(
    run: NmapRun,
    *,
    network_context: str | None,
    target: tuple[EntityType, str] | None,
    page: int = 0,
) -> list[Observation]:
    """One observation per host that answered, and one for the scan as a whole
    (on ``target``: what was scanned, so a scan that found nothing is recorded)."""
    found: list[Observation] = []
    for host in run.hosts:
        if host.state != "up":
            continue
        ports = [_port_record(port) for port in host.ports]
        attributes = compact(
            {
                "address": host.address,
                "state": host.state,
                "reason": host.reason,
                "mac": host.mac,
                "mac_vendor": host.vendor,
                "hostnames": host.hostnames,
                "ports": ports,
                "open_ports": sorted(item["port"] for item in ports if item["state"] == "open"),
                "technique": run.technique,
                "nmap_version": run.version,
                "network_context": network_context,
            }
        )
        if any(item.get("service_basis") == "guessed" for item in ports):
            attributes["note"] = TABLE_GUESS
        found.append(
            Observation(
                kind=HOST,
                entity_type=EntityType.IP_ADDRESS,
                entity_value=address_key(host.address, network_context),
                entity_display=host.address,
                attributes=attributes,
                observed_at=run.started,
                raw_pointer=f"/pages/{page}/host/{host.index}",
            )
        )
    if target is not None:
        found.append(
            Observation(
                kind=SCAN,
                entity_type=target[0],
                entity_value=target[1],
                attributes=compact(
                    {
                        "technique": run.technique,
                        "ports": run.scanned_ports,
                        "hosts_up": sum(1 for host in run.hosts if host.state == "up"),
                        "hosts_total": run.hosts_total,
                        "summary": run.summary,
                        "nmap_version": run.version,
                        "arguments": run.args,
                        "network_context": network_context,
                        "note": ABSENCE,
                    }
                ),
                observed_at=run.started,
                raw_pointer=f"/pages/{page}",
            )
        )
    return found


def target_entity(indicator: Indicator, network_context: str | None) -> tuple[EntityType, str]:
    networks = target_networks(indicator)
    if indicator.type in (IndicatorType.IPV4, IndicatorType.IPV6):
        return EntityType.IP_ADDRESS, address_key(indicator.value, network_context)
    if len(networks) == 1:
        return EntityType.NETWORK_PREFIX, network_key(networks[0].with_prefixlen, network_context)
    # A range that is not one network: the scan is recorded on its first block.
    return EntityType.NETWORK_PREFIX, network_key(networks[0].with_prefixlen, network_context)


# ----------------------------------------------------------------------------- the adapter
def find_nmap(configured: str | None) -> str | None:
    if configured:
        return configured if os.path.isfile(configured) else None
    return shutil.which("nmap")


class NmapProvider(IntelligenceProvider):
    metadata = ProviderMetadata(
        id="nmap",
        name=NAME,
        category="network_tools",
        version="1.0",
        description=(
            "Host discovery and TCP connect scans with the Nmap installed on this computer, "
            "inside an approved scope only."
        ),
        capabilities=(HOSTS, PORTS),
        rate_limit=RateLimit(requests=1, per_seconds=5.0, burst=2),
        homepage_url="https://nmap.org/book/man.html",
        terms_note=(
            "Nmap Public Source License; installed by the user, never bundled. Scan only "
            "networks you are authorised to scan: OmniOSINT runs it only inside an approved "
            "scope, after approval."
        ),
        source_kind="tool",
        verified_live=True,
    )

    def __init__(self, settings: DiscoverySettings | None = None) -> None:
        self._settings = settings or DiscoverySettings()

    @classmethod
    def from_settings(cls, settings: Settings) -> NmapProvider:
        return cls(settings.discovery)

    @property
    def executable(self) -> str | None:
        return find_nmap(self._settings.nmap_path)

    def unavailable_reason(self) -> str | None:
        if self.executable is None:
            where = self._settings.nmap_path or "on the PATH"
            return (
                f"Not installed — Nmap was not found ({where}). Install it from nmap.org to "
                "use authorised discovery; OmniOSINT does not install it."
            )
        return None

    def not_applicable(self, indicator: Indicator, capability: Capability) -> str | None:
        try:
            networks = target_networks(indicator)
        except ProviderRejectedInput as error:
            return error.message
        limit = (
            self._settings.max_port_scan_addresses
            if capability.id == PORTS.id
            else self._settings.max_host_addresses
        )
        count = address_count(networks)
        if count > limit:
            return (
                f"Covers {count} addresses; one {capability.name.lower()} job takes at most "
                f"{limit} (discovery.max_{'port_scan' if capability.id == PORTS.id else 'host'}"
                "_addresses)."
            )
        return None

    def command(
        self, indicator: Indicator, capability: Capability, options: dict[str, Any]
    ) -> list[str]:
        """The exact command line for a job. Raises ``ProviderRejectedInput``."""
        executable = self.executable
        if executable is None:
            raise ProviderUnavailable("Nmap is not installed on this computer.")
        networks = target_networks(indicator)
        if reason := self.not_applicable(indicator, capability):
            raise ProviderRejectedInput(reason)
        try:
            ports = contacted_ports(capability, options)
        except ValueError as error:
            raise ProviderRejectedInput(str(error)) from error
        port_list = ",".join(str(port) for port in ports)
        rate = str(self._settings.max_rate)
        if capability.id == HOSTS.id:
            argv = [executable, "-sn", "-n", f"-PS{port_list}", "--max-retries", "1"]
            argv += ["--host-timeout", "60s"]
        elif capability.id == PORTS.id:
            argv = [executable, "-sT", "-Pn", "-n", "-p", port_list]
            if options.get("service_detection") is True:
                argv += ["-sV", "--version-light"]
            argv += ["--max-retries", "2", "--host-timeout", "300s"]
        else:
            raise ProviderRejectedInput(f"Unknown capability {capability.id!r}.")
        argv += ["--max-rate", rate, "-oX", "-", "--no-stylesheet"]
        if networks[0].version == 6:
            argv.append("-6")
        argv += [network.with_prefixlen if network.num_addresses > 1 else
                 str(network.network_address) for network in networks]  # fmt: skip
        return argv

    async def collect(self, indicator: Indicator, context: CollectionContext) -> RawResult:
        argv = self.command(indicator, context.capability, dict(context.options))
        await context.progress({"message": f"Running Nmap on {indicator.value}."})
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as error:
            raise ProviderUnavailable(f"Nmap could not be started: {error.strerror}.") from error
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=context.capability.timeout_seconds
            )
        except TimeoutError as error:
            _stop(process)
            raise ProviderTimeout("Nmap did not finish in time; it was stopped.") from error
        except asyncio.CancelledError:
            _stop(process)
            raise
        if process.returncode != 0:
            message = _text(stderr.decode("utf-8", "replace"), 300) or "no message"
            raise ProviderUnavailable(f"Nmap failed (exit {process.returncode}): {message}")
        if len(stdout) > MAX_OUTPUT_BYTES:
            raise ProviderMalformedResponse("The Nmap output is larger than OmniOSINT reads.")
        return RawResult(
            pages=(
                RawPage(
                    content=stdout,
                    content_type="application/xml",
                    received_at=utcnow(),
                    source_url=None,
                ),
            )
        )

    def normalize(
        self, indicator: Indicator, capability: Capability, raw: RawResult
    ) -> list[Observation]:
        network_context = indicator.details.get(NETWORK_CONTEXT)
        run = parse_nmap_xml(raw.pages[0].content)
        return observations(
            run,
            network_context=network_context,
            target=target_entity(indicator, network_context),
        )

    async def health_check(self, context: CollectionContext) -> HealthResult:
        executable = self.executable
        if executable is None:
            return HealthResult(status="not_configured", detail=self.unavailable_reason() or "")
        try:
            process = await asyncio.create_subprocess_exec(
                executable,
                "--version",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=15)
        except (OSError, TimeoutError) as error:
            return HealthResult(status="failed", detail=f"Nmap did not answer: {error}.")
        line = stdout.decode("utf-8", "replace").strip().splitlines()
        return HealthResult(
            status="ok", detail=(line[0] if line else "Nmap answered.") + " Nothing was scanned."
        )


def _stop(process: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError):
        process.kill()
