"""Claude through Anthropic's official Python SDK (the cloud adapter).

Requests go through the SDK with a transport of ours: it resolves the API's
host name itself and connects only to public addresses it has checked, like
every other outbound connection (ADR-019). The key comes from the protected
secret store; it is passed to the SDK explicitly, so no environment variable
or profile on the machine is used instead.

Nothing about the model is assumed: the model, effort and output limit are
settings. Newer Claude models reject sampling parameters, budgets for thinking
and forced tool choice, so none are sent: tools are offered with
``tool_choice`` left automatic and checked by the API (``strict``), and the
engine steers by instruction.
"""

from __future__ import annotations

import ssl
from collections.abc import Awaitable, Callable, Iterable
from typing import TYPE_CHECKING, Any

import httpcore2
import httpx2

from omniosint.ai.model import (
    AiBlocked,
    AiError,
    AiNotConfigured,
    Capabilities,
    Message,
    ModelRequest,
    ModelResponse,
    ProviderInfo,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    Usage,
)
from omniosint.ai.providers.base import LLMProvider
from omniosint.core.config import CloudModelSettings
from omniosint.net.http import DestinationPolicy, Resolver, checked_addresses, system_resolver
from omniosint.providers.errors import DestinationBlocked, ProviderUnavailable

if TYPE_CHECKING:
    import anthropic

PROVIDER_ID = "anthropic"
CREDENTIAL = "anthropic.api_key"
FALLBACK_BETA = "server-side-fallback-2026-07-01"

# Shown before the cloud model is enabled for a case. Kept to what Anthropic
# documents; the organisation's own agreement decides the details.
DATA_NOTE = (
    "Case data the AI reads (case details, indicators, entities and evidence "
    "attributes) is sent to Anthropic's API to be processed. Anthropic keeps API "
    "inputs and outputs according to your organisation's agreement with Anthropic "
    "and its commercial terms and privacy policy. Claude Opus 5.6 requires 30-day "
    "data retention and is not available under zero data retention."
)

_STOP_REASONS = {
    "end_turn": StopReason.END_TURN,
    "stop_sequence": StopReason.END_TURN,
    "tool_use": StopReason.TOOL_USE,
    "max_tokens": StopReason.MAX_TOKENS,
    "refusal": StopReason.REFUSAL,
    "pause_turn": StopReason.PAUSE,
    "schema_enforcement_failed": StopReason.SCHEMA_FAILED,
    "model_context_window_exceeded": StopReason.CONTEXT_EXCEEDED,
}
# Blocks a model writes before a refusal fallback took over: not sent back.
_BEFORE_FALLBACK_DROPPED = frozenset(
    {"thinking", "redacted_thinking", "tool_use", "server_tool_use"}
)


class _GuardedBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self, policy: DestinationPolicy, resolver: Resolver) -> None:
        self._policy = policy
        self._resolver = resolver
        self._backend = httpcore2.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore2's interface
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        allowed = await checked_addresses(host, port, self._policy, self._resolver)
        last_error: Exception | None = None
        for address in allowed:
            try:
                return await self._backend.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout, OSError) as error:
                last_error = error
        assert last_error is not None
        raise last_error

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore2's interface
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        raise DestinationBlocked("Unix sockets are not reachable through this client.")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class GuardedSdkTransport(httpx2.AsyncHTTPTransport):
    """An ``httpx2`` transport (the SDK's HTTP library) that connects only to
    addresses the destination policy allows."""

    def __init__(
        self, policy: DestinationPolicy | None = None, *, resolver: Resolver = system_resolver
    ) -> None:
        context = ssl.create_default_context()
        super().__init__(verify=context, trust_env=False, retries=0)
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=context,
            max_connections=10,
            max_keepalive_connections=5,
            keepalive_expiry=30.0,
            network_backend=_GuardedBackend(policy or DestinationPolicy(), resolver),
        )


def _strict(schema: dict[str, Any]) -> dict[str, Any]:
    return {**schema, "additionalProperties": False}


def to_native(message: Message) -> dict[str, Any]:
    """A neutral message in the Messages API's form."""
    if message.role == "assistant" and message.provider == PROVIDER_ID and message.native:
        return {"role": "assistant", "content": message.native}
    content: list[dict[str, Any]] = []
    for block in message.blocks:
        if isinstance(block, TextBlock):
            if block.text:
                content.append({"type": "text", "text": block.text})
        elif isinstance(block, ToolUseBlock):
            content.append(
                {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
            )
        elif isinstance(block, ToolResultBlock):
            content.append(
                {
                    "type": "tool_result",
                    "tool_use_id": block.tool_use_id,
                    "content": block.content,
                    "is_error": block.is_error,
                }
            )
    return {"role": message.role, "content": content}


def _last_fallback(content: list[dict[str, Any]]) -> int:
    marks = [i for i, block in enumerate(content) if block.get("type") == "fallback"]
    return marks[-1] if marks else -1


def replayable(content: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The response content as it may be sent back: blocks written before the
    last refusal fallback that must not be echoed are left out (the
    ``fallback`` block itself stays where it was)."""
    last = max(
        (i for i, block in enumerate(content) if block.get("type") == "fallback"), default=-1
    )
    return [
        block
        for i, block in enumerate(content)
        if i > last or block.get("type") not in _BEFORE_FALLBACK_DROPPED
    ]


def from_response(content: list[dict[str, Any]]) -> tuple[TextBlock | ToolUseBlock, ...]:
    """The neutral blocks of a response: text and tool calls the engine acts on.
    Thinking and other model-internal blocks are kept only in ``native``."""
    last = max(
        (i for i, block in enumerate(content) if block.get("type") == "fallback"), default=-1
    )
    blocks: list[TextBlock | ToolUseBlock] = []
    for i, block in enumerate(content):
        kind = block.get("type")
        if kind == "text" and block.get("text"):
            blocks.append(TextBlock(str(block["text"])))
        elif kind == "tool_use" and i > last:
            blocks.append(
                ToolUseBlock(str(block["id"]), str(block["name"]), dict(block.get("input") or {}))
            )
    return tuple(blocks)


def usage_of(raw: Any) -> Usage:
    if raw is None:
        return Usage()
    return Usage(
        input_tokens=int(getattr(raw, "input_tokens", 0) or 0),
        output_tokens=int(getattr(raw, "output_tokens", 0) or 0),
        cache_read_tokens=int(getattr(raw, "cache_read_input_tokens", 0) or 0),
        cache_write_tokens=int(getattr(raw, "cache_creation_input_tokens", 0) or 0),
    )


class ClaudeProvider(LLMProvider):
    id = PROVIDER_ID
    kind = "cloud"
    capabilities = Capabilities(tools=True, strict_tools=True, native_replay=True)

    def __init__(
        self,
        settings: CloudModelSettings,
        *,
        api_key: str | None,
        allowed: Callable[[], Awaitable[None]],
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        """``allowed`` is awaited before every request and raises when the cloud
        model must not be used (local-only mode, consent withdrawn)."""
        self._settings = settings
        self._api_key = api_key
        self._allowed = allowed
        self._transport = transport
        self._client: anthropic.AsyncAnthropic | None = None

    def _sdk(self) -> anthropic.AsyncAnthropic:
        # The SDK takes over a second to import, so it is loaded only when a
        # request is made, not by every command that imports this module.
        import anthropic

        if self._client is None:
            self._client = anthropic.AsyncAnthropic(
                api_key=self._api_key,
                base_url=self._settings.base_url,
                timeout=self._settings.timeout_seconds,
                max_retries=2,
                http_client=anthropic.DefaultAsyncHttpxClient(
                    transport=self._transport or GuardedSdkTransport()
                ),
            )
        return self._client

    @property
    def model(self) -> str:
        return self._settings.model

    def info(self) -> ProviderInfo:
        return ProviderInfo(
            id=self.id,
            name="Claude (Anthropic API)",
            kind="cloud",
            model=self.model,
            configured=bool(self._api_key),
            status="configured" if self._api_key else "not_configured",
            detail="" if self._api_key else f"Store {CREDENTIAL} to use it.",
            data_note=DATA_NOTE,
            extra={"effort": self._settings.effort, "base_url": self._settings.base_url},
        )

    def _body(self, request: ModelRequest) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self._settings.model,
            "max_tokens": self._settings.max_output_tokens,
            "system": request.system,
            "messages": [to_native(message) for message in request.messages],
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self._settings.effort},
        }
        if request.tools:
            body["tools"] = [
                {
                    "name": tool.name,
                    "description": tool.description,
                    "input_schema": _strict(tool.input_schema),
                    "strict": True,
                }
                for tool in request.tools
            ]
        if self._settings.refusal_fallback:
            body["betas"] = [FALLBACK_BETA]
            body["fallbacks"] = "default"
        return body

    async def complete(self, request: ModelRequest) -> ModelResponse:
        if not self._api_key:
            raise AiNotConfigured(f"The cloud model needs {CREDENTIAL}.")
        await self._allowed()
        import anthropic  # loaded here, not at module level: see _sdk

        try:
            response = await self._sdk().beta.messages.create(**self._body(request))
        except anthropic.AuthenticationError as error:
            raise AiNotConfigured("Anthropic rejected the API key.") from error
        except anthropic.PermissionDeniedError as error:
            raise AiError("The API key may not use this model.") from error
        except anthropic.NotFoundError as error:
            raise AiError(f"The model {self.model!r} was not found.") from error
        except anthropic.RateLimitError as error:
            raise AiError("Anthropic's rate limit was reached; try again later.") from error
        except anthropic.BadRequestError as error:
            raise AiError(f"Anthropic refused the request: {error.message[:300]}") from error
        except anthropic.APIStatusError as error:
            raise AiError(f"Anthropic answered with status {error.status_code}.") from error
        except anthropic.APITimeoutError as error:
            raise AiError("The request to Anthropic timed out.") from error
        except anthropic.APIConnectionError as error:
            cause = error.__cause__
            while cause is not None and not isinstance(
                cause, DestinationBlocked | ProviderUnavailable
            ):
                cause = cause.__cause__
            if isinstance(cause, DestinationBlocked):
                raise AiBlocked(cause.message) from error
            raise AiError("Anthropic's API could not be reached.") from error
        content = [block.model_dump(mode="json", exclude_none=True) for block in response.content]
        raw_stop = response.stop_reason
        detail = None
        stop_details = getattr(response, "stop_details", None)
        if raw_stop == "refusal" and stop_details is not None:
            detail = getattr(stop_details, "category", None) or getattr(
                stop_details, "explanation", None
            )
        return ModelResponse(
            message=Message(
                role="assistant",
                blocks=from_response(content),
                native=replayable(content),
                provider=PROVIDER_ID,
            ),
            stop_reason=_STOP_REASONS.get(str(raw_stop), StopReason.OTHER),
            usage=usage_of(response.usage),
            model=str(response.model),
            stop_detail=str(detail) if detail else None,
            raw_stop_reason=str(raw_stop),
        )

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.close()
