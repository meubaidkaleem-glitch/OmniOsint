"""Provider-neutral shapes for talking to a language model.

A conversation is a list of :class:`Message`. Each adapter turns it into its
provider's own format. An assistant message also keeps the provider's own
content (``native``) so that it can be sent back exactly as it was received,
which some providers require (for example, Claude's thinking blocks).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

from omniosint.core.errors import OmniError


class StopReason(StrEnum):
    """Why the model stopped, normalised across providers."""

    END_TURN = "end_turn"
    TOOL_USE = "tool_use"
    MAX_TOKENS = "max_tokens"
    REFUSAL = "refusal"
    PAUSE = "pause_turn"
    SCHEMA_FAILED = "schema_enforcement_failed"
    CONTEXT_EXCEEDED = "context_exceeded"
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True, slots=True)
class TextBlock:
    text: str
    type: Literal["text"] = "text"


@dataclass(frozen=True, slots=True)
class ToolUseBlock:
    id: str
    name: str
    input: dict[str, Any]
    type: Literal["tool_use"] = "tool_use"


@dataclass(frozen=True, slots=True)
class ToolResultBlock:
    tool_use_id: str
    content: str
    is_error: bool = False
    type: Literal["tool_result"] = "tool_result"


Block = TextBlock | ToolUseBlock | ToolResultBlock


@dataclass(frozen=True, slots=True)
class Message:
    role: Literal["user", "assistant"]
    blocks: tuple[Block, ...]
    # The provider's own form of an assistant message, sent back unchanged.
    native: Any = None
    provider: str | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "blocks": [block_to_json(block) for block in self.blocks],
            "native": self.native,
            "provider": self.provider,
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Message:
        return cls(
            role=data["role"],
            blocks=tuple(block_from_json(item) for item in data.get("blocks") or ()),
            native=data.get("native"),
            provider=data.get("provider"),
        )

    @property
    def tool_uses(self) -> list[ToolUseBlock]:
        return [block for block in self.blocks if isinstance(block, ToolUseBlock)]

    @property
    def text(self) -> str:
        return "\n".join(block.text for block in self.blocks if isinstance(block, TextBlock))


def block_to_json(block: Block) -> dict[str, Any]:
    if isinstance(block, TextBlock):
        return {"type": "text", "text": block.text}
    if isinstance(block, ToolUseBlock):
        return {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
    return {
        "type": "tool_result",
        "tool_use_id": block.tool_use_id,
        "content": block.content,
        "is_error": block.is_error,
    }


def block_from_json(data: dict[str, Any]) -> Block:
    kind = data.get("type")
    if kind == "text":
        return TextBlock(str(data.get("text", "")))
    if kind == "tool_use":
        return ToolUseBlock(str(data["id"]), str(data["name"]), dict(data.get("input") or {}))
    if kind == "tool_result":
        return ToolResultBlock(
            str(data["tool_use_id"]), str(data.get("content", "")), bool(data.get("is_error"))
        )
    raise ValueError(f"Unknown block type {kind!r}.")


@dataclass(slots=True)
class Usage:
    """Tokens as the provider reported them."""

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens

    def to_json(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
        }

    @classmethod
    def from_json(cls, data: dict[str, Any] | None) -> Usage:
        data = data or {}
        return cls(
            int(data.get("input_tokens") or 0),
            int(data.get("output_tokens") or 0),
            int(data.get("cache_read_tokens") or 0),
            int(data.get("cache_write_tokens") or 0),
        )


@dataclass(frozen=True, slots=True)
class ModelRequest:
    system: str
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...] = ()
    # Which agent is asking; only the simulated model reads it.
    agent: str = ""


@dataclass(frozen=True, slots=True)
class ModelResponse:
    message: Message
    stop_reason: StopReason
    usage: Usage
    # The model that actually answered (a refusal fallback can change it).
    model: str
    # Provider detail about the stop (a refusal's category, for example).
    stop_detail: str | None = None
    raw_stop_reason: str | None = None


@dataclass(frozen=True, slots=True)
class Capabilities:
    """What an adapter can do, so the engine never assumes."""

    tools: bool = True
    # Tool inputs are checked against the schema by the provider.
    strict_tools: bool = False
    # The provider keeps thinking or other content that must be sent back.
    native_replay: bool = False


@dataclass(frozen=True, slots=True)
class ProviderInfo:
    id: str
    name: str
    kind: Literal["cloud", "local", "simulated"]
    model: str
    configured: bool
    status: str
    detail: str = ""
    data_note: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


class AiError(OmniError):
    code = "ai_error"
    status_code = 502
    default_message = "The model could not be reached."


class AiNotConfigured(AiError):
    code = "ai_not_configured"
    status_code = 409


class AiBlocked(AiError):
    """A cloud model was asked for when it must not be used."""

    code = "ai_blocked"
    status_code = 409
