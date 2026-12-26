"""Layered application settings.

Sources, highest priority first:

1. explicit overrides passed to :func:`load_settings`
2. environment variables, e.g. ``OMNIOSINT_SERVER__PORT=9000``
3. ``.env`` in the project directory, then ``.env`` in the data directory
4. user settings: ``<data dir>/config/settings.yaml``
5. shipped defaults: ``config/settings.yaml`` and ``config/logging.yaml``

Unknown keys are rejected so that a typo is an error, not a silently ignored
setting. Secrets are never read from YAML.
"""

from __future__ import annotations

import ipaddress
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic.fields import FieldInfo
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

from omniosint.core.errors import ConfigurationError
from omniosint.core.paths import AppPaths, default_config_dir, project_root

ENV_PREFIX = "OMNIOSINT_"

# Keys that must not be supplied through YAML files: they are secrets and
# belong in the environment or the protected secret store.
SECRET_YAML_PATHS: tuple[tuple[str, str], ...] = (
    ("database", "password"),
    ("database", "url"),
    ("redis", "url"),
)

_yaml_layer: ContextVar[dict[str, Any] | None] = ContextVar("omniosint_yaml_layer", default=None)


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def is_loopback_host(host: str) -> bool:
    """True when ``host`` can only be reached from this machine."""
    candidate = host.strip().strip("[]").lower()
    if candidate == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


class ServerSettings(_Section):
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1024, le=65535)
    allow_non_loopback: bool = False
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    cors_origins: tuple[str, ...] = ()
    serve_frontend: bool = True
    frontend_dist: Path | None = None
    max_request_body_bytes: int = Field(default=1_048_576, ge=1024)
    # File uploads (SBOMs) may be larger than other requests.
    max_upload_bytes: int = Field(default=20_971_520, ge=1024, le=104_857_600)
    docs_enabled: bool | None = None

    @model_validator(mode="after")
    def _loopback_only_by_default(self) -> ServerSettings:
        if not is_loopback_host(self.host) and not self.allow_non_loopback:
            raise ValueError(
                f"server.host is {self.host!r}, which is reachable from other machines. "
                "OmniOSINT listens on the loopback interface only by default. Set "
                "server.allow_non_loopback to true to override (not recommended)."
            )
        return self

    @property
    def base_url(self) -> str:
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if host in ("0.0.0.0", "[::]"):  # noqa: S104 - translating a wildcard bind
            host = "127.0.0.1"
        return f"http://{host}:{self.port}"


class DatabaseSettings(_Section):
    url: SecretStr | None = None
    host: str = "127.0.0.1"
    port: int = Field(default=5432, ge=1, le=65535)
    name: str = "omniosint"
    user: str = "omniosint"
    password: SecretStr | None = None
    ssl_mode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] = (
        "prefer"
    )
    pool_size: int = Field(default=5, ge=1, le=100)
    max_overflow: int = Field(default=10, ge=0, le=100)
    pool_timeout_seconds: float = Field(default=10.0, gt=0)
    connect_timeout_seconds: float = Field(default=5.0, gt=0)
    statement_timeout_ms: int = Field(default=30_000, ge=0)
    pg_bin_dir: Path | None = None


class RedisSettings(_Section):
    url: SecretStr | None = None
    socket_timeout_seconds: float = Field(default=2.0, gt=0)


class AuthSettings(_Section):
    session_cookie_name: str = "omniosint_session"
    session_ttl_hours: int = Field(default=12, ge=1, le=168)
    session_idle_minutes: int = Field(default=120, ge=5, le=10_080)
    cookie_secure: bool = False
    password_min_length: int = Field(default=12, ge=8, le=128)
    max_failed_logins: int = Field(default=5, ge=3, le=50)
    lockout_minutes: int = Field(default=15, ge=1, le=1440)
    login_rate_limit_per_minute: int = Field(default=10, ge=1, le=600)
    argon2_time_cost: int = Field(default=3, ge=1, le=10)
    argon2_memory_kib: int = Field(default=65_536, ge=8_192)
    argon2_parallelism: int = Field(default=4, ge=1, le=16)


class LoggingSettings(_Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    console_format: Literal["auto", "console", "json"] = "auto"
    file_enabled: bool = True
    file_max_bytes: int = Field(default=10_485_760, ge=65_536)
    file_backup_count: int = Field(default=5, ge=0, le=100)
    access_log: bool = True


class WorkerSettings(_Section):
    heartbeat_seconds: int = Field(default=15, ge=1, le=300)
    housekeeping_interval_seconds: int = Field(default=300, ge=5)
    session_retention_days: int = Field(default=7, ge=0, le=3650)


class RuntimeSettings(_Section):
    startup_timeout_seconds: int = Field(default=60, ge=5, le=600)
    shutdown_timeout_seconds: int = Field(default=30, ge=1, le=600)


class CaseSettings(_Section):
    # A deleted investigation can be restored for this many days, then it is purged.
    deleted_retention_days: int = Field(default=30, ge=1, le=3650)


class CollectionSettings(_Section):
    # The simulated provider generates labelled test data; never enable it for real work.
    enable_simulated_provider: bool = False
    # Nothing is sent to any network service: only providers that run locally
    # (libphonenumber, the simulated provider) can collect.
    offline_mode: bool = False
    # ISO 3166 region assumed for phone numbers written without a country code.
    default_phone_region: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    raw_retention_days: int = Field(default=90, ge=1, le=3650)
    max_concurrent_jobs: int = Field(default=4, ge=1, le=32)
    job_lease_seconds: int = Field(default=120, ge=30, le=3600)
    max_attempts: int = Field(default=3, ge=1, le=10)
    retry_base_seconds: float = Field(default=5.0, ge=0.1, le=300)
    retry_max_seconds: float = Field(default=300.0, ge=0.1, le=3600)
    # Paid calls estimated above this many credits wait for approval (0: every paid call).
    approval_credit_threshold: float = Field(default=0.0, ge=0)
    rate_limit_max_wait_seconds: float = Field(default=30.0, ge=0, le=600)
    http_timeout_seconds: float = Field(default=30.0, gt=0, le=300)
    http_max_response_bytes: int = Field(default=10_485_760, ge=1024, le=104_857_600)
    poll_interval_seconds: float = Field(default=1.0, ge=0.05, le=60)


class DnsSettings(_Section):
    """How the DNS provider resolves names."""

    # Resolvers to ask, as IP addresses. Empty: the system's resolvers.
    resolvers: list[str] = Field(default_factory=list, max_length=8)
    # A DNS-over-HTTPS endpoint (RFC 8484) used instead of the resolvers, such as
    # https://dns.google/dns-query. The names looked up are then sent to it.
    doh_url: str | None = Field(default=None, max_length=512)
    timeout_seconds: float = Field(default=5.0, gt=0, le=30)

    @model_validator(mode="after")
    def _check(self) -> DnsSettings:
        for resolver in self.resolvers:
            try:
                ipaddress.ip_address(resolver)
            except ValueError as error:
                raise ValueError(f"dns.resolvers: {resolver!r} is not an IP address.") from error
        if self.doh_url is not None and not self.doh_url.startswith("https://"):
            raise ValueError("dns.doh_url must be an https:// URL.")
        return self


class DiscoverySettings(_Section):
    """Authorised internal discovery (Phase 8). Every operation still needs an
    approved scope and an approval for each job."""

    # Where Nmap is; empty: looked up on the PATH. Never installed by OmniOSINT.
    nmap_path: str | None = Field(default=None, max_length=1024)
    # Nmap's --max-rate: probes per second, kept low so discovery stays gentle.
    max_rate: int = Field(default=100, ge=1, le=10_000)
    # How many addresses one job may cover.
    max_host_addresses: int = Field(default=1024, ge=1, le=65_536)
    max_port_scan_addresses: int = Field(default=256, ge=1, le=4096)
    # SNMP: seconds to wait for each answer, and how often to ask again.
    snmp_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    snmp_retries: int = Field(default=1, ge=0, le=5)


class FileSettings(_Section):
    """Images and documents analysts submit (Phase 9). Files are parsed in a
    separate process with these limits; nothing in them is run or fetched.
    The largest file accepted is ``server.max_upload_bytes``."""

    # The parsing process is stopped after this long, and (on Linux and macOS)
    # cannot use more memory or CPU time than this.
    parse_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    parse_memory_mb: int = Field(default=1024, ge=128, le=8192)
    # Images larger than this many pixels are refused (decompression bombs).
    max_image_pixels: int = Field(default=60_000_000, ge=1_000_000, le=500_000_000)
    max_pdf_pages: int = Field(default=500, ge=1, le=10_000)
    # Text read from a file, and how much of it is kept with the evidence.
    max_text_chars: int = Field(default=500_000, ge=1000, le=5_000_000)
    stored_text_chars: int = Field(default=50_000, ge=1000, le=1_000_000)
    # Optical character recognition with the Tesseract the user installed
    # (looked up on the PATH when empty). Never installed by OmniOSINT.
    tesseract_path: str | None = Field(default=None, max_length=1024)
    ocr_languages: str = Field(default="eng", pattern=r"^[A-Za-z_]{3,16}(\+[A-Za-z_]{3,16}){0,4}$")
    ocr_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    # Two images whose perceptual hashes differ in at most this many of 64 bits
    # are listed as visually similar (a candidate, never an identification).
    similarity_max_distance: int = Field(default=8, ge=0, le=20)


class GeoSettings(_Section):
    """Maps and place names (Phase 9)."""

    # Map tiles are fetched by the browser from this server, which then learns
    # which areas are viewed. Off (null) by default; offline mode turns them off.
    # Example: https://tile.openstreetmap.org/{z}/{x}/{y}.png
    tile_url: str | None = Field(default=None, max_length=512)
    tile_attribution: str = Field(
        default="© OpenStreetMap contributors", min_length=1, max_length=300
    )
    tile_max_zoom: int = Field(default=19, ge=1, le=22)
    # Place names for coordinates, and place search. A self-hosted instance can
    # replace the public one, whose usage policy allows only light use.
    nominatim_url: str = Field(default="https://nominatim.openstreetmap.org", max_length=512)
    # How precise a place name is asked for: 14 is a neighbourhood, 18 a building.
    reverse_zoom: int = Field(default=14, ge=3, le=18)

    @field_validator("tile_url")
    @classmethod
    def _tile_url(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        parsed = urlsplit(value)
        local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
            raise ValueError("the tile URL must use https (or http on this computer)")
        if not parsed.hostname or not all(part in value for part in ("{z}", "{x}", "{y}")):
            raise ValueError("the tile URL needs a host and the {z}, {x} and {y} placeholders")
        return value

    @field_validator("nominatim_url")
    @classmethod
    def _nominatim_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise ValueError("the Nominatim URL must be an http(s) URL")
        return value.rstrip("/")

    def tile_origin(self) -> str | None:
        """The origin tiles come from, for the content security policy
        (``{s}`` subdomains become a wildcard)."""
        if self.tile_url is None:
            return None
        parsed = urlsplit(self.tile_url.replace("{s}.", "SUBDOMAIN."))
        host = (parsed.hostname or "").replace("subdomain.", "*.")
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}"


class AiPrice(_Section):
    """US dollars per million tokens, as the provider publishes them."""

    input: float = Field(ge=0)
    output: float = Field(ge=0)
    cache_read: float = Field(default=0.0, ge=0)
    cache_write: float = Field(default=0.0, ge=0)


class CloudModelSettings(_Section):
    """The cloud model (Anthropic Messages API through the official SDK)."""

    base_url: str = Field(default="https://api.anthropic.com", max_length=512)
    model: str = Field(default="claude-opus-5-6", min_length=1, max_length=128)
    # low, medium, high, xhigh or max. Claude Opus 5.6 defaults to medium.
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    # Ask the API to re-run a request the model declines on a fallback model
    # (server-side refusal fallback). Off sends exactly one model per request.
    refusal_fallback: bool = True
    timeout_seconds: float = Field(default=300.0, ge=10, le=3600)
    max_output_tokens: int = Field(default=16000, ge=1024, le=64000)

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("the cloud model URL must be an https URL")
        return value.rstrip("/")


class LocalModelSettings(_Section):
    """A model server on this computer or this network that speaks the
    OpenAI-compatible chat API (Ollama, llama.cpp server, LM Studio)."""

    base_url: str = Field(default="http://127.0.0.1:11434/v1", max_length=512)
    # Empty until the administrator names a model the server has, e.g. qwen3:8b.
    model: str = Field(default="", max_length=128)
    # The networks the server may be in. Public addresses are always refused:
    # a "local" model on the Internet would be a cloud model.
    allowed_networks: tuple[str, ...] = ("127.0.0.0/8", "::1/128")
    timeout_seconds: float = Field(default=600.0, ge=10, le=3600)
    max_output_tokens: int = Field(default=4096, ge=256, le=64000)

    @field_validator("base_url")
    @classmethod
    def _local_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("the local model URL must be an http(s) URL")
        return value.rstrip("/")

    @field_validator("allowed_networks")
    @classmethod
    def _networks(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            network = ipaddress.ip_network(item, strict=False)
            if network.is_global:
                raise ValueError(f"{item} is a public network; a local model must not be public")
        return value


class AiSettings(_Section):
    """The AI investigation engine (Phase 10)."""

    enabled: bool = True
    # Local-only mode: no request is ever made to a cloud model. On by default;
    # turning it off also needs a stored key and per-case consent.
    local_only: bool = True
    # The built-in simulated model: scripted, contacts nothing, for tests and
    # demonstrations. Its sessions are labelled simulated everywhere.
    simulated: bool = False
    max_plan_steps: int = Field(default=6, ge=1, le=12)
    max_turns_per_step: int = Field(default=10, ge=2, le=40)
    max_tool_calls: int = Field(default=60, ge=1, le=500)
    # Characters of one tool result passed to the model; the rest is cut and
    # the model is told so.
    tool_result_chars: int = Field(default=12000, ge=1000, le=200000)
    # Longest a collection_status call waits for jobs to finish.
    collection_wait_seconds: int = Field(default=60, ge=0, le=600)
    # Sessions the worker works on at once.
    max_concurrent_sessions: int = Field(default=2, ge=1, le=16)
    # A session whose worker stops is resumed after its lease runs out; the
    # lease is renewed before every model call, so it must outlast the
    # longest model call and tool call.
    session_lease_seconds: int = Field(default=900, ge=120, le=7200)
    cloud: CloudModelSettings = Field(default_factory=CloudModelSettings)
    local: LocalModelSettings = Field(default_factory=LocalModelSettings)
    # Cost estimates. A model without an entry is shown with no estimate.
    pricing: dict[str, AiPrice] = Field(default_factory=dict)


class WebhookSettings(_Section):
    """Alert notifications sent as an HTTPS POST (Phase 11). Off until a URL is set."""

    url: str | None = Field(default=None, max_length=2048)
    # Private networks the webhook may be on, such as a chat server on the
    # local network. Public addresses are always allowed.
    allowed_networks: list[str] = Field(default_factory=list, max_length=16)
    timeout_seconds: float = Field(default=10.0, gt=0, le=60)

    @model_validator(mode="after")
    def _check(self) -> WebhookSettings:
        if self.url is not None:
            scheme = self.url.split(":", 1)[0].lower()
            if scheme != "https" and not (
                scheme == "http" and is_loopback_host(urlsplit(self.url).hostname or "")
            ):
                raise ValueError(
                    "monitoring.webhook.url must use https (plain http only to this computer)."
                )
        for network in self.allowed_networks:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError as error:
                raise ValueError(
                    f"monitoring.webhook.allowed_networks: {network!r} is not a network."
                ) from error
        return self


class EmailSettings(_Section):
    """Alert notifications sent by e-mail (Phase 11). Off until a server is set."""

    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    # STARTTLS is required unless the server is on this computer.
    starttls: bool = True
    username: str | None = Field(default=None, max_length=255)
    sender: str | None = Field(default=None, max_length=320)
    recipients: list[str] = Field(default_factory=list, max_length=20)
    timeout_seconds: float = Field(default=20.0, gt=0, le=120)

    @model_validator(mode="after")
    def _check(self) -> EmailSettings:
        if self.smtp_host and not self.starttls and not is_loopback_host(self.smtp_host):
            raise ValueError(
                "monitoring.email.starttls may be off only for a server on this computer."
            )
        for address in [*self.recipients, *([self.sender] if self.sender else [])]:
            if "@" not in address or any(char in address for char in "\r\n ,;"):
                raise ValueError(f"monitoring.email: {address!r} is not an e-mail address.")
        return self


class MonitoringSettings(_Section):
    """Watches and alerts (Phase 11)."""

    enabled: bool = True
    # Shortest interval a watch may be given. Each run is a collection that
    # counts against the providers' quotas.
    min_interval_minutes: int = Field(default=60, ge=1, le=10080)
    # Runs started per hour across all watches; more wait for the next hour.
    max_runs_per_hour: int = Field(default=60, ge=1, le=10000)
    # How often the scheduler looks for due watches and finished runs.
    tick_seconds: float = Field(default=30.0, ge=0.5, le=3600)
    # What notifications say. "minimal": severity, watch name, case and a link;
    # "full" adds the alert's title and explanation, which name the indicator
    # and the values that changed.
    notification_detail: Literal["minimal", "full"] = "minimal"
    # The address of the interface, for links in notifications.
    public_url: str | None = Field(default=None, max_length=512)
    webhook: WebhookSettings = Field(default_factory=WebhookSettings)
    email: EmailSettings = Field(default_factory=EmailSettings)


class WorkflowSettings(_Section):
    """Saved workflows (Phase 12)."""

    enabled: bool = True
    # How often the worker advances runs.
    tick_seconds: float = Field(default=5.0, ge=0.5, le=600)
    # Runs worked on at once by one worker.
    max_concurrent_runs: int = Field(default=4, ge=1, le=50)
    # A run's lease; a run whose worker stopped is taken over after this.
    lease_seconds: int = Field(default=120, ge=10, le=3600)
    # Attempts per stage when the error is one that may pass (a failed
    # lookup, a service unavailable). Errors about the input or permissions
    # are not retried.
    max_attempts: int = Field(default=3, ge=1, le=10)
    # Wait before the second attempt; it doubles for each further attempt.
    retry_base_seconds: int = Field(default=30, ge=0, le=3600)


class ReportSettings(_Section):
    """Generated reports (Phase 13)."""

    # Reports older than this are deleted by the worker; null keeps them until
    # someone deletes them or their investigation is purged.
    retention_days: int | None = Field(default=None, ge=1, le=36500)
    # Printed in the header of every report, for example your organisation's name.
    organisation: str | None = Field(default=None, max_length=200)


class AuditSettings(_Section):
    """The audit trail (Phase 13)."""

    # Audit events older than this are deleted by the worker; null keeps them
    # indefinitely (the default). At least 30 days.
    retention_days: int | None = Field(default=None, ge=30, le=36500)


class _MappingSource(PydanticBaseSettingsSource):
    """Feeds an already-loaded mapping into the settings pipeline."""

    def __init__(self, settings_cls: type[BaseSettings], data: dict[str, Any]) -> None:
        super().__init__(settings_cls)
        self._data = data

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        return self._data.get(field_name), field_name, False

    def __call__(self) -> dict[str, Any]:
        return dict(self._data)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        env_nested_delimiter="__",
        extra="ignore",
        frozen=True,
    )

    environment: Literal["production", "development", "test"] = "production"
    server: ServerSettings = Field(default_factory=ServerSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    worker: WorkerSettings = Field(default_factory=WorkerSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    collection: CollectionSettings = Field(default_factory=CollectionSettings)
    dns: DnsSettings = Field(default_factory=DnsSettings)
    discovery: DiscoverySettings = Field(default_factory=DiscoverySettings)
    files: FileSettings = Field(default_factory=FileSettings)
    geo: GeoSettings = Field(default_factory=GeoSettings)
    ai: AiSettings = Field(default_factory=AiSettings)
    monitoring: MonitoringSettings = Field(default_factory=MonitoringSettings)
    workflows: WorkflowSettings = Field(default_factory=WorkflowSettings)
    cases: CaseSettings = Field(default_factory=CaseSettings)
    reports: ReportSettings = Field(default_factory=ReportSettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        layer = _yaml_layer.get()
        sources: list[PydanticBaseSettingsSource] = [init_settings, env_settings, dotenv_settings]
        if layer:
            sources.append(_MappingSource(settings_cls, layer))
        return tuple(sources)

    @property
    def is_development(self) -> bool:
        return self.environment == "development"

    @property
    def docs_enabled(self) -> bool:
        if self.server.docs_enabled is not None:
            return self.server.docs_enabled
        return self.is_development

    def public_dict(self) -> dict[str, Any]:
        """Settings with every secret masked, safe to print or log."""
        return self.model_dump(mode="json")


# ---------------------------------------------------------------------------
# YAML layers
# ---------------------------------------------------------------------------
def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"{path} is not valid YAML: {exc}") from exc
    except OSError as exc:
        raise ConfigurationError(f"{path} could not be read: {exc.strerror or exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigurationError(f"{path} must contain a mapping at the top level.")
    return data


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Return ``base`` updated with ``override``; nested mappings are merged."""
    merged = dict(base)
    for key, value in override.items():
        current = merged.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            merged[key] = deep_merge(current, value)
        else:
            merged[key] = value
    return merged


def _check_yaml_layer(data: dict[str, Any], source: Path) -> None:
    unknown = sorted(set(data) - set(Settings.model_fields))
    if unknown:
        raise ConfigurationError(
            f"{source} contains unknown setting(s): {', '.join(unknown)}.",
            hint=f"Known top-level settings: {', '.join(sorted(Settings.model_fields))}.",
        )
    for section, key in SECRET_YAML_PATHS:
        section_data = data.get(section)
        if isinstance(section_data, dict) and section_data.get(key) is not None:
            raise ConfigurationError(
                f"{source} sets {section}.{key}, which is a secret and must not be stored "
                "in a settings file.",
                hint=(
                    f"Use the environment variable {ENV_PREFIX}{section.upper()}__{key.upper()} "
                    f"or run: omniosint secrets set {section}.{key}"
                ),
            )


def config_files(paths: AppPaths) -> list[tuple[str, Path, bool]]:
    """Describe every configuration file, in ascending priority.

    Returns ``(label, path, exists)`` tuples.
    """
    defaults = default_config_dir()
    root = project_root()
    files: list[tuple[str, Path]] = [
        ("defaults", defaults / "settings.yaml"),
        ("logging defaults", defaults / "logging.yaml"),
        ("user settings", paths.user_settings_file),
        ("data directory .env", paths.env_file),
    ]
    if root is not None:
        files.append(("project .env", root / ".env"))
    return [(label, path, path.is_file()) for label, path in files]


def load_yaml_layers(paths: AppPaths) -> dict[str, Any]:
    """Load and merge the YAML configuration files."""
    defaults = default_config_dir()
    merged: dict[str, Any] = {}

    settings_default = defaults / "settings.yaml"
    if settings_default.is_file():
        data = _read_yaml(settings_default)
        _check_yaml_layer(data, settings_default)
        merged = deep_merge(merged, data)

    logging_default = defaults / "logging.yaml"
    if logging_default.is_file():
        data = _read_yaml(logging_default)
        merged = deep_merge(merged, {"logging": data})

    if paths.user_settings_file.is_file():
        data = _read_yaml(paths.user_settings_file)
        _check_yaml_layer(data, paths.user_settings_file)
        merged = deep_merge(merged, data)
    return merged


def _format_validation_error(exc: ValidationError) -> ConfigurationError:
    details = []
    lines = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "(root)"
        message = error["msg"].removeprefix("Value error, ")
        details.append({"setting": location, "message": message})
        lines.append(f"  {location}: {message}")
    return ConfigurationError(
        "The configuration is invalid:\n" + "\n".join(lines),
        details=details,
        hint="Run `omniosint config paths` to see which files are read.",
    )


def load_settings(
    paths: AppPaths | None = None,
    *,
    overrides: dict[str, Any] | None = None,
    use_files: bool = True,
) -> Settings:
    """Build the effective settings.

    ``use_files=False`` ignores YAML and ``.env`` files (used by tests that need
    a hermetic configuration).
    """
    resolved_paths = paths or AppPaths.resolve()
    layer: dict[str, Any] = load_yaml_layers(resolved_paths) if use_files else {}

    env_files: list[Path] = []
    if use_files:
        env_files.append(resolved_paths.env_file)
        root = project_root()
        if root is not None:
            env_files.append(root / ".env")

    token = _yaml_layer.set(layer)
    try:
        return Settings(
            _env_file=tuple(str(path) for path in env_files) or None,
            _env_file_encoding="utf-8",
            **(overrides or {}),
        )
    except ValidationError as exc:
        raise _format_validation_error(exc) from exc
    finally:
        _yaml_layer.reset(token)
