"""Which providers exist, and the real status of each.

Adapters are the code that can collect. The catalogue (``config/providers.yaml``)
lists everything planned. The registry combines them with the installation's
settings, credentials and the ``providers`` table, so every provider has one
honest status:

* ``available``: an adapter exists, is enabled and has what it needs;
* ``not_configured``: an adapter exists but its credentials are missing;
* ``not_installed``: the local tool an adapter runs is not on this computer;
* ``disabled``: switched off by an administrator, or (for the simulated
  provider) not enabled in the settings;
* ``planned``: listed in the catalogue, no adapter yet;
* ``excluded``: will not be integrated (the catalogue says why).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from omniosint.core.errors import NOT_CONFIGURED_MESSAGE, PLANNED_MESSAGE
from omniosint.indicators.types import IndicatorType
from omniosint.providers.abusech import MalwareBazaarProvider, ThreatFoxProvider, UrlhausProvider
from omniosint.providers.base import Capability, IntelligenceProvider, ProviderMetadata
from omniosint.providers.catalog import ProviderCatalogue, ProviderEntry
from omniosint.providers.censys import CensysProvider
from omniosint.providers.cloud import CLOUD_PROVIDERS
from omniosint.providers.ct import CertSpotterProvider, CrtShProvider
from omniosint.providers.cwe import CweProvider
from omniosint.providers.dns import DnsProvider
from omniosint.providers.epss import EpssProvider
from omniosint.providers.feeds import FeedProvider
from omniosint.providers.fofa import FofaProvider
from omniosint.providers.internetdb import InternetDbProvider
from omniosint.providers.kev import KevProvider
from omniosint.providers.lookalikes import LookalikeProvider
from omniosint.providers.netlas import NetlasProvider
from omniosint.providers.news import GdeltProvider
from omniosint.providers.nmap import NmapProvider
from omniosint.providers.nominatim import NominatimProvider
from omniosint.providers.nvd import NvdProvider
from omniosint.providers.onyphe import OnypheProvider
from omniosint.providers.organisations import CompaniesHouseProvider, GleifProvider
from omniosint.providers.osv import OsvProvider
from omniosint.providers.otx import OtxProvider
from omniosint.providers.phone import PhoneNumberProvider
from omniosint.providers.profiles import PROFILE_PROVIDERS
from omniosint.providers.rdap import RdapProvider
from omniosint.providers.reputation import AbuseIpdbProvider, GreyNoiseProvider
from omniosint.providers.research import CrossrefProvider, OpenAlexProvider, OrcidProvider
from omniosint.providers.ripestat import RipeStatProvider
from omniosint.providers.shodan import ShodanProvider
from omniosint.providers.simulated import SimulatedProvider
from omniosint.providers.snmp import SnmpProvider
from omniosint.providers.virustotal import VirusTotalProvider
from omniosint.providers.wayback import WaybackProvider
from omniosint.providers.zoomeye import ZoomEyeProvider

BUILTIN_ADAPTERS: tuple[type[IntelligenceProvider], ...] = (
    SimulatedProvider,
    # Domains and IP addresses (Phase 4)
    DnsProvider,
    RdapProvider,
    CrtShProvider,
    CertSpotterProvider,
    WaybackProvider,
    RipeStatProvider,
    # Phone numbers and usernames (Phase 4)
    PhoneNumberProvider,
    *PROFILE_PROVIDERS,
    # Internet assets (Phase 5); the keyless summary first, so it is free-first.
    InternetDbProvider,
    ShodanProvider,
    CensysProvider,
    FofaProvider,
    ZoomEyeProvider,
    NetlasProvider,
    OnypheProvider,
    # Threat intelligence (Phase 6); the keyless source first.
    OtxProvider,
    GreyNoiseProvider,
    VirusTotalProvider,
    AbuseIpdbProvider,
    UrlhausProvider,
    ThreatFoxProvider,
    MalwareBazaarProvider,
    # Vulnerabilities and software (Phase 6)
    NvdProvider,
    KevProvider,
    EpssProvider,
    CweProvider,
    OsvProvider,
    # Cloud attribution (Phase 8): the operators' own published ranges.
    *CLOUD_PROVIDERS,
    # Authorised internal discovery (Phase 8): active, scope-gated, approved per job.
    NmapProvider,
    SnmpProvider,
    # Place names (Phase 9)
    NominatimProvider,
    # Organisations, research and news (Phase 9)
    GleifProvider,
    CompaniesHouseProvider,
    CrossrefProvider,
    OpenAlexProvider,
    OrcidProvider,
    GdeltProvider,
    # Brand protection and feeds (Phase 11)
    LookalikeProvider,
    FeedProvider,
)

STATUS_MESSAGES = {
    "available": "Available.",
    "not_configured": NOT_CONFIGURED_MESSAGE,
    "disabled": "Disabled in this installation.",
    "simulated_disabled": (
        "Disabled. Set collection.enable_simulated_provider to use it for testing."
    ),
    "offline": "Disabled: offline mode is on, so nothing is sent to network services.",
    "planned": PLANNED_MESSAGE,
    "excluded": "Excluded — see notes.",
}


@dataclass(frozen=True, slots=True)
class ProviderState:
    id: str
    name: str
    status: str
    message: str
    adapter: IntelligenceProvider | None
    entry: ProviderEntry | None
    simulated: bool = False
    missing_credentials: tuple[str, ...] = ()

    @property
    def metadata(self) -> ProviderMetadata | None:
        return self.adapter.metadata if self.adapter else None

    @property
    def runnable(self) -> bool:
        return self.status == "available" and self.adapter is not None


@dataclass(frozen=True, slots=True)
class CapabilityOption:
    provider: ProviderState
    capability: Capability


class ProviderRegistry:
    def __init__(
        self,
        catalogue: ProviderCatalogue,
        *,
        adapters: Iterable[IntelligenceProvider] | None = None,
        simulated_enabled: bool = False,
        offline: bool = False,
        has_secret: Callable[[str], bool] = lambda _name: False,
        disabled_ids: Iterable[str] = (),
        priorities: dict[str, int] | None = None,
    ) -> None:
        self._catalogue = catalogue
        self._adapters = {
            adapter.metadata.id: adapter
            for adapter in (
                adapters if adapters is not None else (cls() for cls in BUILTIN_ADAPTERS)
            )
        }
        self._simulated_enabled = simulated_enabled
        self._offline = offline
        self._has_secret = has_secret
        self._disabled = frozenset(disabled_ids)
        self._priorities = priorities or {}

    # ------------------------------------------------------------------ queries
    def adapter(self, provider_id: str) -> IntelligenceProvider | None:
        return self._adapters.get(provider_id)

    def adapters(self) -> list[IntelligenceProvider]:
        return list(self._adapters.values())

    def state(self, provider_id: str) -> ProviderState | None:
        adapter = self._adapters.get(provider_id)
        entry = next((item for item in self._catalogue.providers if item.id == provider_id), None)
        if adapter is not None:
            return self._adapter_state(adapter, entry)
        if entry is not None:
            return self._entry_state(entry)
        return None

    def states(self) -> list[ProviderState]:
        result = [
            self._adapter_state(adapter, self._entry(adapter.metadata.id))
            for adapter in self._adapters.values()
        ]
        result += [
            self._entry_state(entry)
            for entry in self._catalogue.providers
            if entry.id not in self._adapters
        ]
        return result

    def options_for(self, indicator_type: IndicatorType) -> list[CapabilityOption]:
        """Every adapter capability that accepts ``indicator_type``, runnable or not."""
        options = [
            CapabilityOption(
                self._adapter_state(adapter, self._entry(adapter.metadata.id)), capability
            )
            for adapter in self._adapters.values()
            for capability in adapter.metadata.capabilities
            if indicator_type in capability.accepts and not capability.on_request
        ]
        return sorted(
            options,
            key=lambda option: (self._priorities.get(option.provider.id, 100), option.provider.id),
        )

    def planned_for(self, modules: Iterable[str]) -> list[ProviderState]:
        """Catalogue entries without an adapter that serve any of ``modules``."""
        wanted = set(modules)
        return [
            self._entry_state(entry)
            for entry in self._catalogue.providers
            if entry.id not in self._adapters and wanted & set(entry.modules)
        ]

    # ------------------------------------------------------------------ internals
    def _entry(self, provider_id: str) -> ProviderEntry | None:
        return next((item for item in self._catalogue.providers if item.id == provider_id), None)

    def _adapter_state(
        self, adapter: IntelligenceProvider, entry: ProviderEntry | None
    ) -> ProviderState:
        metadata = adapter.metadata
        missing = tuple(name for name in metadata.credential_names if not self._has_secret(name))
        if metadata.simulated and not self._simulated_enabled:
            status, message = "disabled", STATUS_MESSAGES["simulated_disabled"]
        elif self._offline and metadata.uses_network:
            status, message = "disabled", STATUS_MESSAGES["offline"]
        elif metadata.id in self._disabled:
            status, message = "disabled", STATUS_MESSAGES["disabled"]
        elif (reason := adapter.unavailable_reason()) is not None:
            status, message = "not_installed", reason
        elif missing:
            status, message = "not_configured", STATUS_MESSAGES["not_configured"]
        else:
            status, message = "available", STATUS_MESSAGES["available"]
        return ProviderState(
            id=metadata.id,
            name=metadata.name,
            status=status,
            message=message,
            adapter=adapter,
            entry=entry,
            simulated=metadata.simulated,
            missing_credentials=missing,
        )

    def _entry_state(self, entry: ProviderEntry) -> ProviderState:
        status = "excluded" if entry.status == "excluded" else "planned"
        return ProviderState(
            id=entry.id,
            name=entry.name,
            status=status,
            message=STATUS_MESSAGES[status],
            adapter=None,
            entry=entry,
        )
