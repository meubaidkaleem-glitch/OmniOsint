"""Recorded provider exchanges ("cassettes"), served back without a network.

Cassettes live in ``tests/fixtures/providers``. Each holds the real HTTP
exchanges of one adapter run, recorded by ``scripts/dev/record_fixtures.py``
from the live service. DNS-over-HTTPS exchanges are matched by the DNS
question they carry, everything else by method and URL.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import dns.message
import httpx

from omniosint.indicators.classifier import classify
from omniosint.indicators.types import EntityType, IndicatorType
from omniosint.net.http import SafeHttpClient
from omniosint.providers.base import Indicator

FIXTURES = Path(__file__).parent / "fixtures" / "providers"


def load(name: str) -> dict[str, Any]:
    return dict(json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8")))


def body_of(interaction: dict[str, Any]) -> bytes:
    if "body_base64" in interaction:
        return base64.b64decode(interaction["body_base64"])
    return str(interaction.get("body_text", "")).encode("utf-8")


def question_of(content: bytes) -> tuple[str, str]:
    query = dns.message.from_wire(content)
    question = query.question[0]
    return question.name.to_text().rstrip(".").lower(), dns.rdatatype.to_text(question.rdtype)


class ReplayTransport(httpx.AsyncBaseTransport):
    """Answers requests from cassettes; a request nobody recorded fails the test."""

    def __init__(self, cassettes: Iterable[dict[str, Any]]) -> None:
        self.by_url: dict[tuple[str, str], dict[str, Any]] = {}
        self.by_question: dict[tuple[str, str], dict[str, Any]] = {}
        self.requests: list[str] = []
        for cassette in cassettes:
            for interaction in cassette["interactions"]:
                question = interaction.get("dns_question")
                if question:
                    self.by_question[(question[0].lower(), question[1])] = interaction
                else:
                    self.by_url[(interaction["method"], interaction["url"])] = interaction

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append(f"{request.method} {request.url}")
        if request.headers.get("content-type") == "application/dns-message":
            interaction = self.by_question.get(question_of(request.content))
        else:
            interaction = self.by_url.get((request.method, str(request.url)))
        if interaction is None:
            raise AssertionError(f"No recorded answer for {request.method} {request.url}")
        return httpx.Response(
            interaction["status"],
            headers={"content-type": interaction.get("content_type", "application/json")},
            content=body_of(interaction),
        )


def replay_client(*names: str) -> tuple[SafeHttpClient, ReplayTransport]:
    transport = ReplayTransport(load(name) for name in names)
    return SafeHttpClient(transport=transport), transport


def indicator(text: str, wanted: IndicatorType | None = None) -> Indicator:
    if wanted is IndicatorType.DOCUMENT:
        # Documents (imported SBOMs) are keyed by their SHA-256; the classifier
        # reads such text as a file hash.
        return Indicator(
            type=IndicatorType.DOCUMENT,
            value=text.lower(),
            display=text.lower(),
            entity_type=EntityType.DOCUMENT,
        )
    if wanted is IndicatorType.QUESTION:
        # Free text, as a place search sends it.
        return Indicator(type=IndicatorType.QUESTION, value=text, display=text)
    result = classify(text)
    candidate = result.find(wanted) if wanted else result.best
    assert candidate is not None, text
    return Indicator(
        type=candidate.type,
        value=candidate.value,
        display=candidate.display,
        entity_type=candidate.entity_type,
        details=dict(candidate.details),
    )
