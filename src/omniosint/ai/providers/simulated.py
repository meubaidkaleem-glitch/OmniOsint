"""The built-in simulated model (ADR-018 for the AI engine).

Not a language model: a fixed script that reads the conversation and calls
the engine's tools in a set order, so the whole pipeline (planning, approval,
tool permissions, collection, verification, flagging) can be exercised with
no model installed and nothing contacted. It is off unless ``ai.simulated``
is set; sessions that use it are flagged simulated from creation, their text
says so, and their findings can never be promoted to case findings.

Its report always includes one claim that cites nothing, to show that such
claims are flagged rather than presented as findings.
"""

from __future__ import annotations

import json
import re
from typing import Any

from omniosint.ai.model import (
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

PROVIDER_ID = "simulated"
MODEL = "omniosint-simulated-1"
LABEL = "[Simulated model]"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _history(messages: tuple[Message, ...]) -> list[tuple[str, dict[str, Any], Any, bool]]:
    """Each tool call so far: name, input, parsed result (or None) and error flag."""
    results: dict[str, ToolResultBlock] = {}
    for message in messages:
        for block in message.blocks:
            if isinstance(block, ToolResultBlock):
                results[block.tool_use_id] = block
    calls = []
    for message in messages:
        for use in message.tool_uses:
            result = results.get(use.id)
            parsed: Any = None
            if result is not None:
                try:
                    parsed = json.loads(result.content)
                except ValueError:
                    parsed = result.content
            calls.append((use.name, use.input, parsed, bool(result and result.is_error)))
    return calls


def _ids_in(value: Any) -> list[str]:
    return list(dict.fromkeys(_UUID.findall(json.dumps(value, default=str))))


class SimulatedProvider(LLMProvider):
    id = PROVIDER_ID
    kind = "simulated"
    capabilities = Capabilities(tools=True, strict_tools=False, native_replay=False)

    @property
    def model(self) -> str:
        return MODEL

    def info(self) -> ProviderInfo:
        return ProviderInfo(
            id=self.id,
            name="Simulated model (scripted, for tests)",
            kind="simulated",
            model=MODEL,
            configured=True,
            status="configured",
            detail="Scripted; contacts nothing. Its results are simulated, not investigation "
            "results.",
            data_note="Nothing leaves this computer.",
        )

    async def complete(self, request: ModelRequest) -> ModelResponse:
        history = _history(request.messages)
        names = {tool.name for tool in request.tools}
        turn = len(request.messages)
        if "submit_plan" in names:
            blocks = self._plan(history, turn)
        elif "submit_report" in names:
            blocks = self._report(request, history, turn)
        elif "start_collection" in names:
            blocks = self._collect(history, turn)
        else:
            blocks = self._analyse(history, turn)
        stop = (
            StopReason.TOOL_USE
            if any(isinstance(block, ToolUseBlock) for block in blocks)
            else StopReason.END_TURN
        )
        return ModelResponse(
            message=Message("assistant", tuple(blocks), provider=PROVIDER_ID),
            stop_reason=stop,
            usage=Usage(),
            model=MODEL,
            raw_stop_reason=stop.value,
        )

    @staticmethod
    def _use(turn: int, name: str, arguments: dict[str, Any]) -> ToolUseBlock:
        return ToolUseBlock(f"sim_{turn}_{name}", name, arguments)

    def _plan(self, history: list[Any], turn: int) -> list[Any]:
        if not history:
            return [self._use(turn, "case_overview", {})]
        overview = history[0][2] if isinstance(history[0][2], dict) else {}
        steps = []
        if overview.get("indicators"):
            steps.append(
                {
                    "agent": "collection",
                    "objective": "Collect passive data about the case's first indicator.",
                    "rationale": "The case needs current evidence before it can be analysed.",
                }
            )
        steps.append(
            {
                "agent": "analysis",
                "objective": "Read what the evidence says about the case's main entity.",
                "rationale": "Findings must rest on the case's evidence.",
            }
        )
        return [
            TextBlock(f"{LABEL} Plan prepared from the case overview."),
            self._use(
                turn,
                "submit_plan",
                {"summary": f"{LABEL} A scripted plan for testing the engine.", "steps": steps},
            ),
        ]

    def _collect(self, history: list[Any], turn: int) -> list[Any]:
        if not history:
            return [self._use(turn, "case_overview", {})]
        name, _args, result, error = history[-1]
        if name == "case_overview":
            indicators = (result or {}).get("indicators") or []
            if not indicators:
                return [TextBlock(f"{LABEL} The case has no indicators to collect about.")]
            first = indicators[0]
            return [
                self._use(
                    turn, "start_collection", {"indicator": first["value"], "type": first["type"]}
                )
            ]
        if name == "start_collection":
            if error or not isinstance(result, dict) or "request_id" not in result:
                reason = result.get("error") if isinstance(result, dict) else result
                return [TextBlock(f"{LABEL} Collection did not run: {reason}")]
            return [
                self._use(
                    turn,
                    "collection_status",
                    {"request_id": result["request_id"], "wait_seconds": 30},
                )
            ]
        ids = _ids_in((result or {}).get("evidence") if isinstance(result, dict) else [])
        cited = " ".join(f"[{item}]" for item in ids[:5]) or "(no evidence yet)"
        status = result.get("status") if isinstance(result, dict) else "unknown"
        return [TextBlock(f"{LABEL} Collection finished with status {status}. Evidence: {cited}")]

    def _analyse(self, history: list[Any], turn: int) -> list[Any]:
        if not history:
            return [self._use(turn, "case_overview", {})]
        overview = history[0][2] if isinstance(history[0][2], dict) else {}
        entities = overview.get("entities") or []
        if not entities:
            return [TextBlock(f"{LABEL} The case has no entities to analyse yet.")]
        entity_id = entities[0]["entity_id"]
        done = [name for name, *_rest in history]
        if "get_profile" not in done:
            return [self._use(turn, "get_profile", {"entity_id": entity_id})]
        if "list_evidence" not in done:
            return [self._use(turn, "list_evidence", {"entity_id": entity_id, "limit": 5})]
        ids: list[str] = []
        for name, _args, result, error in history:
            if name in ("get_profile", "list_evidence") and not error:
                ids.extend(item for item in _ids_in(result) if item != entity_id)
        ids = list(dict.fromkeys(ids))
        cited = " ".join(f"[{item}]" for item in ids[:5]) or "(no evidence)"
        return [
            TextBlock(
                f"{LABEL} Read the profile and evidence of {entities[0]['value']}. "
                f"Evidence: {cited}"
            )
        ]

    def _report(self, request: ModelRequest, history: list[Any], turn: int) -> list[Any]:
        first = request.messages[0].text if request.messages else ""
        marker = first.split("Evidence retrieved in this session:", 1)
        retrieved = _UUID.findall(marker[1]) if len(marker) == 2 else []
        findings: list[dict[str, Any]] = []
        if retrieved:
            findings.append(
                {
                    "title": f"{LABEL} Evidence was retrieved for the case",
                    "statement": f"{LABEL} The steps retrieved {len(retrieved)} piece(s) of "
                    "evidence; this scripted finding cites up to three of them.",
                    "evidence_ids": retrieved[:3],
                    "confidence": "low",
                }
            )
        findings.append(
            {
                "title": f"{LABEL} A claim without evidence",
                "statement": f"{LABEL} This claim cites nothing and must be flagged as "
                "unsupported.",
                "evidence_ids": [],
                "confidence": "low",
            }
        )
        return [
            self._use(
                turn,
                "submit_report",
                {
                    "summary": f"{LABEL} Scripted report for testing; not an investigation result.",
                    "findings": findings,
                    "open_questions": [f"{LABEL} Everything: this run was simulated."],
                },
            )
        ]
