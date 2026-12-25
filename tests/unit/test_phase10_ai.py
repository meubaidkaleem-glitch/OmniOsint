"""Phase 10: model adapters, tool schemas, redaction, pricing and the cloud gate.

No test contacts a model: the Anthropic adapter talks to a mock transport,
and the local adapter to a stub server on the loopback interface.
"""

from __future__ import annotations

import asyncio
import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx2
import pytest

from omniosint.ai import tools as toolbox
from omniosint.ai.agents import SPECIALISTS, SUBMIT_PLAN, SUBMIT_REPORT
from omniosint.ai.model import (
    AiBlocked,
    AiNotConfigured,
    Message,
    ModelRequest,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolSpec,
    ToolUseBlock,
    Usage,
)
from omniosint.ai.pricing import estimate
from omniosint.ai.providers import claude, local, registry, simulated
from omniosint.ai.redaction import mask, mask_text
from omniosint.core.config import AiSettings, CloudModelSettings, LocalModelSettings
from omniosint.core.paths import AppPaths
from omniosint.core.secrets import SecretStore
from tests.helpers import make_settings

TOOL = ToolSpec(
    "case_overview",
    "The case.",
    {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
)
REQUEST = ModelRequest(
    system="You are a test.",
    messages=(Message("user", (TextBlock("Plan."),)),),
    tools=(TOOL,),
)


def _anthropic_answer(content: list[dict[str, Any]], stop: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-6",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {
            "input_tokens": 120,
            "output_tokens": 30,
            "cache_read_input_tokens": 10,
            "cache_creation_input_tokens": 0,
        },
        **extra,
    }


class Recorder:
    def __init__(self, answer: dict[str, Any], status: int = 200) -> None:
        self.answer = answer
        self.status = status
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return httpx2.Response(self.status, json=self.answer)


async def _allowed() -> None:
    return None


def _claude(recorder: Recorder, **settings: Any) -> claude.ClaudeProvider:
    return claude.ClaudeProvider(
        CloudModelSettings(**settings),
        api_key="test-key",
        allowed=_allowed,
        transport=httpx2.MockTransport(recorder),
    )


# --------------------------------------------------------------------------- Anthropic adapter
async def test_claude_request_uses_adaptive_thinking_effort_strict_tools_and_fallbacks() -> None:
    recorder = Recorder(
        _anthropic_answer(
            [
                {"type": "thinking", "thinking": "", "signature": "sig"},
                {"type": "text", "text": "Looking."},
                {"type": "tool_use", "id": "toolu_1", "name": "case_overview", "input": {}},
            ],
            "tool_use",
        )
    )
    provider = _claude(recorder)
    response = await provider.complete(REQUEST)
    await provider.aclose()

    [sent] = recorder.requests
    body = json.loads(sent.content)
    assert sent.url.path == "/v1/messages"
    assert body["model"] == "claude-opus-5-6"
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"] == {"effort": "medium"}
    assert body["fallbacks"] == "default"
    assert claude.FALLBACK_BETA in sent.headers["anthropic-beta"]
    assert body["tools"][0]["strict"] is True
    assert body["tools"][0]["input_schema"]["additionalProperties"] is False
    for forbidden in ("temperature", "top_p", "top_k", "tool_choice"):
        assert forbidden not in body
    assert body["messages"][-1]["role"] == "user"  # no prefill

    assert response.stop_reason is StopReason.TOOL_USE
    assert response.message.tool_uses == [ToolUseBlock("toolu_1", "case_overview", {})]
    assert response.usage == Usage(120, 30, 10, 0)
    # The thinking block is kept, unchanged, for the next request.
    assert response.message.native[0] == {"type": "thinking", "thinking": "", "signature": "sig"}
    assert claude.to_native(response.message)["content"] == response.message.native


async def test_claude_refusals_and_schema_failures_are_reported() -> None:
    recorder = Recorder(
        _anthropic_answer([], "refusal", stop_details={"type": "refusal", "category": "cyber"})
    )
    provider = _claude(recorder, refusal_fallback=False)
    refused = await provider.complete(REQUEST)
    assert refused.stop_reason is StopReason.REFUSAL
    assert refused.stop_detail == "cyber"
    assert "fallbacks" not in json.loads(recorder.requests[0].content)

    recorder.answer = _anthropic_answer(
        [{"type": "tool_use", "id": "t", "name": "case_overview", "input": {}}],
        "schema_enforcement_failed",
    )
    failed = await provider.complete(REQUEST)
    assert failed.stop_reason is StopReason.SCHEMA_FAILED
    await provider.aclose()


def test_blocks_before_a_fallback_are_not_replayed_or_run() -> None:
    content = [
        {"type": "thinking", "thinking": "", "signature": "a"},
        {"type": "tool_use", "id": "old", "name": "case_overview", "input": {}},
        {"type": "fallback", "model": "claude-opus-4-8"},
        {"type": "text", "text": "Answer."},
        {"type": "tool_use", "id": "new", "name": "case_overview", "input": {}},
    ]
    assert [block["type"] for block in claude.replayable(content)] == [
        "fallback",
        "text",
        "tool_use",
    ]
    assert [
        block.id for block in claude.from_response(content) if isinstance(block, ToolUseBlock)
    ] == ["new"]


async def test_nothing_is_sent_when_the_cloud_model_is_not_allowed() -> None:
    recorder = Recorder(_anthropic_answer([], "end_turn"))

    async def refuse() -> None:
        raise AiBlocked("Local-only mode is on.")

    provider = claude.ClaudeProvider(
        CloudModelSettings(),
        api_key="test-key",
        allowed=refuse,
        transport=httpx2.MockTransport(recorder),
    )
    with pytest.raises(AiBlocked):
        await provider.complete(REQUEST)
    await provider.aclose()
    assert recorder.requests == []


async def test_claude_errors_become_readable_failures() -> None:
    recorder = Recorder(
        {
            "type": "error",
            "error": {"type": "authentication_error", "message": "invalid x-api-key"},
        },
        401,
    )
    provider = _claude(recorder)
    with pytest.raises(AiNotConfigured, match="rejected the API key") as raised:
        await provider.complete(REQUEST)
    assert "test-key" not in str(raised.value)
    await provider.aclose()


def test_the_cloud_model_is_https_only() -> None:
    with pytest.raises(ValueError, match="https"):
        CloudModelSettings(base_url="http://api.anthropic.com")


async def test_the_guarded_transport_refuses_private_addresses_for_the_cloud() -> None:
    provider = claude.ClaudeProvider(
        CloudModelSettings(base_url="https://127.0.0.1:9"), api_key="k", allowed=_allowed
    )
    with pytest.raises(AiBlocked):
        await provider.complete(REQUEST)
    await provider.aclose()


# --------------------------------------------------------------------------- local adapter
async def _stub_server(answer: dict[str, Any], seen: list[bytes]) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = next(
            int(line.split(b":")[1])
            for line in head.split(b"\r\n")
            if line.lower().startswith(b"content-length")
        )
        seen.append(head + await reader.readexactly(length))
        payload = json.dumps(answer).encode()
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode()
            + payload
        )
        await writer.drain()
        writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def test_local_model_speaks_the_openai_chat_api_on_loopback() -> None:
    seen: list[bytes] = []
    server = await _stub_server(
        {
            "model": "qwen3:8b",
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": "case_overview", "arguments": "{}"},
                            }
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 7},
        },
        seen,
    )
    port = server.sockets[0].getsockname()[1]
    provider = local.LocalProvider(
        LocalModelSettings(base_url=f"http://127.0.0.1:{port}/v1", model="qwen3:8b"),
        api_key="local-key",
    )
    history = (
        *REQUEST.messages,
        Message("assistant", (ToolUseBlock("call_0", "case_overview", {}),)),
        Message("user", (ToolResultBlock("call_0", '{"ok": true}'),)),
    )
    response = await provider.complete(ModelRequest(REQUEST.system, history, REQUEST.tools))
    await provider.aclose()
    server.close()

    head, _, raw = seen[0].partition(b"\r\n\r\n")
    assert head.startswith(b"POST /v1/chat/completions")
    assert b"Authorization: Bearer local-key" in head
    body = json.loads(raw)
    assert body["messages"][0] == {"role": "system", "content": "You are a test."}
    assert body["messages"][-1] == {
        "role": "tool",
        "tool_call_id": "call_0",
        "content": '{"ok": true}',
    }
    assert body["tool_choice"] == "auto"
    assert response.stop_reason is StopReason.TOOL_USE
    assert response.message.tool_uses == [ToolUseBlock("call_1", "case_overview", {})]
    assert response.usage.input_tokens == 50


async def test_a_local_model_on_a_public_address_is_refused_without_contact() -> None:
    provider = local.LocalProvider(
        LocalModelSettings(base_url="http://93.184.216.34:11434/v1", model="m")
    )
    with pytest.raises(AiBlocked):
        await provider.complete(REQUEST)
    await provider.aclose()
    with pytest.raises(ValueError, match="public network"):
        LocalModelSettings(allowed_networks=("8.8.8.0/24",))


def test_local_finish_reasons_and_bad_tool_arguments() -> None:
    message, stop, _ = local.parse_choice(
        {"finish_reason": "length", "message": {"role": "assistant", "content": "cut"}}
    )
    assert stop is StopReason.MAX_TOKENS and message.text == "cut"
    message, stop, _ = local.parse_choice(
        {
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "tool_calls": [{"function": {"name": "x", "arguments": "{not json"}}],
            },
        }
    )
    [use] = message.tool_uses
    # Kept so that validation fails and the model is told what was wrong.
    assert use.id and use.input == {"_unparsed": "{not json"}


# --------------------------------------------------------------------------- registry
def test_local_only_mode_never_builds_the_cloud_adapter(app_paths: AppPaths) -> None:
    settings = make_settings(app_paths)
    secrets = SecretStore(app_paths)
    assert settings.ai.local_only is True
    with pytest.raises(AiBlocked):
        registry.build("anthropic", settings, secrets)
    described = {info.id: info for info in registry.describe(settings, secrets)}
    assert described["anthropic"].status == "blocked"
    assert "simulated" not in described
    assert described["local"].status == "not_configured"


def test_the_simulated_model_is_labelled_and_opt_in(app_paths: AppPaths) -> None:
    secrets = SecretStore(app_paths)
    with pytest.raises(Exception, match="simulated model is off"):
        registry.build("simulated", make_settings(app_paths), secrets)
    provider = registry.build(
        "simulated", make_settings(app_paths, ai={"simulated": True}), secrets
    )
    assert provider.info().kind == "simulated"
    assert "not investigation results" in provider.info().detail


async def test_the_simulated_plan_says_it_is_simulated() -> None:
    provider = simulated.SimulatedProvider()
    first = await provider.complete(ModelRequest("s", REQUEST.messages, (TOOL, SUBMIT_PLAN)))
    [use] = first.message.tool_uses
    assert use.name == "case_overview"
    overview = Message(
        "user",
        (
            ToolResultBlock(
                use.id,
                json.dumps(
                    {"indicators": [{"value": "example.com", "type": "domain"}], "entities": []}
                ),
            ),
        ),
    )
    second = await provider.complete(
        ModelRequest("s", (*REQUEST.messages, first.message, overview), (TOOL, SUBMIT_PLAN))
    )
    plan = next(block for block in second.message.tool_uses if block.name == "submit_plan")
    assert plan.input["summary"].startswith(simulated.LABEL)


# --------------------------------------------------------------------------- tools
def _schemas(node: Any) -> list[dict[str, Any]]:
    """Every schema in ``node`` (property names are not schema keywords)."""
    if not isinstance(node, dict):
        return []
    found = [node]
    for name in node.get("properties", {}).values():
        found.extend(_schemas(name))
    for key in ("items", "additionalProperties"):
        found.extend(_schemas(node.get(key)))
    for choice in node.get("anyOf", []):
        found.extend(_schemas(choice))
    return found


@pytest.mark.parametrize(
    "spec",
    [*toolbox.specs(tuple(toolbox.TOOLS)), SUBMIT_PLAN, SUBMIT_REPORT],
    ids=lambda spec: spec.name,
)
def test_tool_schemas_suit_strict_tool_use(spec: ToolSpec) -> None:
    forbidden = {
        "minimum",
        "maximum",
        "maxLength",
        "minLength",
        "title",
        "default",
        "nullable",
        "$ref",
        "$defs",
    }
    for item in _schemas(spec.input_schema):
        assert not forbidden & set(item), (spec.name, item)
        if item.get("type") == "object":
            assert item["additionalProperties"] is False, spec.name
            assert set(item["required"]) <= set(item["properties"])


def test_specialists_use_only_registered_tools_and_only_collection_changes_anything() -> None:
    for specialist in SPECIALISTS.values():
        assert set(specialist.tools) <= set(toolbox.TOOLS)
    approving = {name for name, tool in toolbox.TOOLS.items() if tool.needs_approval}
    assert approving == {"start_collection"}
    assert "start_collection" not in SPECIALISTS["analysis"].tools


def test_tool_arguments_are_validated() -> None:
    tool = toolbox.TOOLS["collection_status"]
    with pytest.raises(toolbox.ToolFailed, match="request_id"):
        toolbox.validate(tool, {})
    with pytest.raises(toolbox.ToolFailed):
        toolbox.validate(tool, {"request_id": "x", "extra": 1})


# --------------------------------------------------------------------------- redaction, cost
def test_secrets_are_masked_before_they_are_stored_or_sent() -> None:
    text = (
        "key sk-ant-api03-abcdefghijklmnopqrstuvwxyz token=hunter2hunter2 "
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789 AKIAABCDEFGHIJKLMNOP"
    )
    masked = mask_text(text)
    for secret in ("sk-ant-api03", "hunter2", "ghp_abcdef", "AKIAABCDEFGH"):
        assert secret not in masked
    nested = mask({"password": "pw", "items": [{"note": "token=abcdefabcdef"}]})
    assert "pw" not in json.dumps(nested)
    assert "abcdefabcdef" not in json.dumps(nested)


def test_cost_is_estimated_only_from_configured_prices(tmp_path: Path) -> None:
    settings = AiSettings(
        pricing={"claude-opus-5-6": {"input": 4, "output": 20, "cache_read": 0.2, "cache_write": 5}}
    )
    cost = estimate(settings, "claude-opus-5-6", Usage(1_000_000, 100_000, 500_000, 0))
    assert cost == Decimal("6.1")
    assert estimate(settings, "unknown-model", Usage(10, 10)) is None
