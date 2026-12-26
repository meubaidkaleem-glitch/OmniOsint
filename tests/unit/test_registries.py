"""The feature registry and the provider catalogue must stay honest."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from omniosint.ai.providers.registry import PROVIDER_IDS
from omniosint.core.errors import ConfigurationError
from omniosint.core.features import (
    FEATURES,
    PHASES,
    PLANNED_DASHBOARD_METRICS,
    FeatureStatus,
    feature_counts,
)
from omniosint.core.secrets import validate_secret_name
from omniosint.database.models.intel import SOURCE_KINDS
from omniosint.providers.catalog import CATEGORY_LABELS, load_catalogue, read_catalogue
from omniosint.providers.registry import BUILTIN_ADAPTERS

# The twenty sections of the brief, in order (docs/UI_NAVIGATION.md).
NAVIGATION_KEYS = [
    "dashboard",
    "universal_search",
    "investigations",
    "identity",
    "infrastructure",
    "internet_assets",
    "network_topology",
    "threat",
    "social_media",
    "image_document",
    "geospatial",
    "software_supply_chain",
    "vulnerability",
    "relationship_graph",
    "analytics",
    "historical",
    "ai_investigation",
    "monitoring",
    "workflows",
    "reports_evidence",
    "integrations",
    "administration",
]


def test_feature_registry_covers_the_navigation() -> None:
    assert [feature.key for feature in FEATURES] == NAVIGATION_KEYS


def test_features_reference_real_phases() -> None:
    for feature in FEATURES:
        assert feature.phase in PHASES
        assert feature.capabilities, feature.key


def test_only_built_features_are_marked_available() -> None:
    # Phases 1 to 13 deliver administration (complete) and partial dashboard,
    # universal search, investigations, identity, infrastructure, internet asset,
    # threat, vulnerability, software supply chain, relationship graph, network
    # topology, social and media, image and document, geospatial, AI investigation,
    # analytics, historical intelligence, monitoring, workflows, reports and
    # integrations pages.
    # Everything else is planned.
    built = {f.key: f.status for f in FEATURES if f.status is not FeatureStatus.PLANNED}
    assert built == {
        "dashboard": FeatureStatus.PARTIAL,
        "network_topology": FeatureStatus.PARTIAL,
        "social_media": FeatureStatus.PARTIAL,
        "image_document": FeatureStatus.PARTIAL,
        "geospatial": FeatureStatus.PARTIAL,
        "ai_investigation": FeatureStatus.PARTIAL,
        "historical": FeatureStatus.PARTIAL,
        "monitoring": FeatureStatus.PARTIAL,
        "analytics": FeatureStatus.PARTIAL,
        "workflows": FeatureStatus.PARTIAL,
        "reports_evidence": FeatureStatus.PARTIAL,
        "universal_search": FeatureStatus.PARTIAL,
        "investigations": FeatureStatus.PARTIAL,
        "identity": FeatureStatus.PARTIAL,
        "infrastructure": FeatureStatus.PARTIAL,
        "internet_assets": FeatureStatus.PARTIAL,
        "threat": FeatureStatus.PARTIAL,
        "vulnerability": FeatureStatus.PARTIAL,
        "software_supply_chain": FeatureStatus.PARTIAL,
        "relationship_graph": FeatureStatus.PARTIAL,
        "integrations": FeatureStatus.PARTIAL,
        "administration": FeatureStatus.AVAILABLE,
    }
    for feature in FEATURES:
        if feature.status is FeatureStatus.PARTIAL:
            assert feature.limitations, f"{feature.key} must state its limitations"
    assert feature_counts() == {"available": 1, "partial": 21, "planned": 0}


def test_planned_dashboard_metrics_are_in_future_phases() -> None:
    keys = [metric.key for metric in PLANNED_DASHBOARD_METRICS]
    assert len(keys) == len(set(keys))
    assert all(metric.phase > 1 for metric in PLANNED_DASHBOARD_METRICS)


def test_provider_catalogue_is_valid() -> None:
    catalogue = load_catalogue()
    assert len(catalogue.providers) >= 70
    ids = [provider.id for provider in catalogue.providers]
    assert len(ids) == len(set(ids))
    for provider in catalogue.providers:
        assert provider.category in CATEGORY_LABELS
        if provider.docs_url:
            assert provider.docs_url.startswith("https://") or provider.docs_url.startswith(
                "http://www.net-snmp.org"
            ), provider.id
        if provider.status == "excluded":
            assert provider.notes, f"{provider.id}: an exclusion must say why"


def test_no_provider_claims_to_be_available_without_an_adapter() -> None:
    # The catalogue's "available" and the adapters that exist must agree both ways
    # (the simulated provider is a test fixture, not a catalogued source). Model
    # providers are checked against the AI engine's own adapters.
    entries = [entry for entry in load_catalogue().providers if entry.status == "available"]
    available = {entry.id for entry in entries if entry.category != "ai_models"}
    adapters = {cls.metadata.id for cls in BUILTIN_ADAPTERS if not cls.metadata.simulated}
    assert available == adapters
    models = {entry.id for entry in entries if entry.category == "ai_models"}
    assert models == set(PROVIDER_IDS) - {"simulated"}


def test_adapters_declare_source_kinds_the_database_accepts() -> None:
    # evidence_sources.kind is checked by the database; an unknown kind would make
    # every collection by that adapter fail when its source is registered.
    for cls in BUILTIN_ADAPTERS:
        assert cls.metadata.source_kind in SOURCE_KINDS, cls.metadata.id


def test_adapter_credentials_are_valid_secret_names() -> None:
    for cls in BUILTIN_ADAPTERS:
        metadata = cls.metadata
        for name in (*metadata.credential_names, *metadata.optional_credential_names):
            validate_secret_name(name)


def test_brief_named_providers_are_catalogued() -> None:
    catalogue = load_catalogue()
    for provider_id in (
        "shodan",
        "censys",
        "fofa",
        "zoomeye",
        "netlas",
        "onyphe",
        "virustotal",
        "abuseipdb",
        "greynoise",
        "securitytrails",
        "urlscan",
        "nvd",
        "cisa_kev",
        "epss",
        "osv",
    ):
        assert catalogue.get(provider_id) is not None, provider_id


def _write_catalogue(path: Path, providers: list[dict[str, object]]) -> Path:
    path.write_text(yaml.safe_dump({"version": 1, "providers": providers}), encoding="utf-8")
    return path


ENTRY = {
    "id": "example",
    "name": "Example",
    "category": "threat",
    "access": "free",
    "auth": "none",
    "phase": 6,
    "status": "planned",
}


def test_catalogue_rejects_duplicates(tmp_path: Path) -> None:
    path = _write_catalogue(tmp_path / "p.yaml", [ENTRY, ENTRY])
    with pytest.raises(ConfigurationError, match="duplicate"):
        read_catalogue(path)


@pytest.mark.parametrize(
    "change",
    [{"category": "nope"}, {"status": "done"}, {"docs_url": "ftp://x"}, {"surprise": 1}],
)
def test_catalogue_rejects_invalid_entries(tmp_path: Path, change: dict[str, object]) -> None:
    path = _write_catalogue(tmp_path / "p.yaml", [{**ENTRY, **change}])
    with pytest.raises(ConfigurationError, match="invalid"):
        read_catalogue(path)
