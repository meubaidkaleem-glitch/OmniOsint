"""A model server on this computer or network that speaks the OpenAI-compatible
chat completions API: Ollama, the llama.cpp server or LM Studio.

The connection goes through the guarded HTTP client with a policy that allows
only the configured private networks and refuses every public address, so a
"local" model can never be a server on the Internet. Whether the model can
call tools depends on the model; one that cannot answers without calling any,
and the engine reports that.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Any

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
from omniosint.core.config import LocalModelSettings
from omniosint.net.http import DestinationPolicy, SafeHttpClient
from omniosint.providers.errors import DestinationBlocked, ProviderError

PROVIDER_ID = "local"
# Optional: some servers (LM Studio, a proxy) want a key.
CREDENTIAL = "local_model.api_key"
DATA_NOTE = (
    "Case data the AI reads is sent only to the model server at the configured "
    "address on this computer or your network. Nothing goes to a cloud model."
)

_FINISH = {
    "stop": StopReason.END_TURN,
    "tool_calls": StopReason.TOOL_USE,
    "function_call": StopReason.TOOL_USE,
    "length": StopReason.MAX_TOKENS,
    "content_filter": StopReason.REFUSAL,
}


def local_policy(settings: LocalModelSettings) -> DestinationPolicy:
    return DestinationPolicy(
        allowed_networks=tuple(
            ipaddress.ip_network(item, strict=False) for item in settings.allowed_networks
        ),
        allow_public=False,
    )


def to_native(message: Message) -> list[dict[str, Any]]:
    """One neutral message as one or more chat messages (tool results are
    separate ``tool`` messages in this API)."""
    if message.role == "assistant":
        if message.provider == PROVIDER_ID and isinstance(message.native, dict):
            return [message.native]
        calls = [
            {
                "id": block.id,
                "type": "function",
                "function": {"name": block.name, "arguments": json.dumps(block.input)},
            }
            for block in message.tool_uses
        ]
        native: dict[str, Any] = {"role": "assistant", "content": message.text or None}
        if calls:
            native["tool_calls"] = calls
        return [native]
    out: list[dict[str, Any]] = []
    text: list[str] = []
    for block in message.blocks:
        if isinstance(block, ToolResultBlock):
            content = f"Error: {block.content}" if block.is_error else block.content
            out.append({"role": "tool", "tool_call_id": block.tool_use_id, "content": content})
        elif isinstance(block, TextBlock):
            text.append(block.text)
    if text:
        out.append({"role": "user", "content": "\n\n".join(text)})
    return out


def parse_choice(choice: dict[str, Any]) -> tuple[Message, StopReason, str]:
    message = choice.get("message") or {}
    blocks: list[TextBlock | ToolUseBlock] = []
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        blocks.append(TextBlock(content))
    for index, call in enumerate(message.get("tool_calls") or ()):
        function = call.get("function") or {}
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments) if arguments.strip() else {}
            except json.JSONDecodeError:
                parsed = {"_unparsed": arguments[:2000]}
        else:
            parsed = arguments if isinstance(arguments, dict) else {}
        if not isinstance(parsed, dict):
            parsed = {"_unparsed": str(parsed)[:2000]}
        blocks.append(
            ToolUseBlock(
                str(call.get("id") or f"call_{index}"), str(function.get("name") or ""), parsed
            )
        )
    finish = str(choice.get("finish_reason") or "")
    stop = _FINISH.get(finish, StopReason.OTHER)
    if any(isinstance(block, ToolUseBlock) for block in blocks):
        stop = StopReason.TOOL_USE  # some servers say "stop" with tool calls
    native: dict[str, Any] = {
        "role": "assistant",
        "content": content if isinstance(content, str) else None,
    }
    if message.get("tool_calls"):
        # Ids are filled in so tool results can always be matched to calls.
        native["tool_calls"] = [
            {**call, "id": block.id}
            for call, block in zip(
                message["tool_calls"],
                [b for b in blocks if isinstance(b, ToolUseBlock)],
                strict=False,
            )
        ]
    return (
        Message(role="assistant", blocks=tuple(blocks), native=native, provider=PROVIDER_ID),
        stop,
        finish,
    )


class LocalProvider(LLMProvider):
    id = PROVIDER_ID
    kind = "local"
    capabilities = Capabilities(tools=True, strict_tools=False, native_replay=False)

    def __init__(
        self,
        settings: LocalModelSettings,
        *,
        api_key: str | None = None,
        client: SafeHttpClient | None = None,
    ) -> None:
        self._settings = settings
        self._api_key = api_key
        self._client = client or SafeHttpClient(
            policy=local_policy(settings),
            timeout_seconds=settings.timeout_seconds,
            max_bytes=8 * 1024 * 1024,
            max_redirects=0,
        )

    @property
    def model(self) -> str:
        return self._settings.model

    def info(self) -> ProviderInfo:
        configured = bool(self._settings.model)
        return ProviderInfo(
            id=self.id,
            name="Local model (OpenAI-compatible server)",
            kind="local",
            model=self.model,
            configured=configured,
            status="configured" if configured else "not_configured",
            detail=""
            if configured
            else "Name the model the server has in ai.local.model (for example qwen3:8b).",
            data_note=DATA_NOTE,
            extra={"base_url": self._settings.base_url},
        )

    def _body(self, request: ModelRequest) -> dict[str, Any]:
        messages: list[dict[str, Any]] = [{"role": "system", "content": request.system}]
        for message in request.messages:
            messages.extend(to_native(message))
        body: dict[str, Any] = {
            "model": self._settings.model,
            "messages": messages,
            "max_tokens": self._settings.max_output_tokens,
            "stream": False,
        }
        if request.tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                }
                for tool in request.tools
            ]
            body["tool_choice"] = "auto"
        return body

    async def complete(self, request: ModelRequest) -> ModelResponse:
        if not self._settings.model:
            raise AiNotConfigured("No local model is named in ai.local.model.")
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        try:
            response = await self._client.request(
                "POST",
                f"{self._settings.base_url}/chat/completions",
                headers=headers,
                json=self._body(request),
                read_timeout=self._settings.timeout_seconds,
            )
        except DestinationBlocked as error:
            raise AiBlocked(error.message) from error
        except ProviderError as error:
            raise AiError(
                f"The local model server could not be reached: {error.message}"
            ) from error
        if response.status_code in (401, 403):
            raise AiNotConfigured("The local model server refused the request (key needed?).")
        if response.status_code == 404:
            raise AiError(
                f"The local model server has no model {self.model!r}, or no chat API at "
                f"{self._settings.base_url}."
            )
        if response.status_code >= 400:
            raise AiError(f"The local model server answered with status {response.status_code}.")
        try:
            data = response.json()
            choice = data["choices"][0]
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise AiError("The local model server's answer was not a chat completion.") from error
        message, stop, finish = parse_choice(choice)
        usage = data.get("usage") or {}
        return ModelResponse(
            message=message,
            stop_reason=stop,
            usage=Usage(
                input_tokens=int(usage.get("prompt_tokens") or 0),
                output_tokens=int(usage.get("completion_tokens") or 0),
            ),
            model=str(data.get("model") or self.model),
            raw_stop_reason=finish,
        )

    async def aclose(self) -> None:
        await self._client.aclose()
