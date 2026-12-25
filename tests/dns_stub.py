"""A DNS-over-HTTPS server for tests whose answers can change between calls.

Answers come from ``records``: ``{(name, type): [rdata text, ...]}``. Any other
question gets an empty NOERROR answer. Requests that are not DNS messages fail
the test unless ``http`` answers them.
"""

from __future__ import annotations

from collections.abc import Callable

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx

from omniosint.net.http import SafeHttpClient


class DnsStub(httpx.AsyncBaseTransport):
    def __init__(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        ttl: int = 300,
        http: Callable[[httpx.Request], httpx.Response] | None = None,
    ) -> None:
        self.records = records or {}
        self.ttl = ttl
        self.http = http
        self.questions: list[tuple[str, str]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        if request.headers.get("content-type") != "application/dns-message":
            if self.http is not None:
                return self.http(request)
            raise AssertionError(f"Unexpected request {request.method} {request.url}")
        query = dns.message.from_wire(request.content)
        question = query.question[0]
        name = question.name.to_text().rstrip(".").lower()
        rdtype = dns.rdatatype.to_text(question.rdtype)
        self.questions.append((name, rdtype))
        response = dns.message.make_response(query)
        values = self.records.get((name, rdtype))
        if values:
            response.answer.append(
                dns.rrset.from_text_list(question.name, self.ttl, "IN", rdtype, values)
            )
        elif self.records.get((name, "NXDOMAIN")) is not None:
            response.set_rcode(dns.rcode.NXDOMAIN)
        return httpx.Response(
            200, headers={"content-type": "application/dns-message"}, content=response.to_wire()
        )


def stub_client(stub: DnsStub) -> SafeHttpClient:
    return SafeHttpClient(transport=stub)
