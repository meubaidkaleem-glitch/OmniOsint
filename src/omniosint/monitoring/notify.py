"""Alert notifications (Phase 11): a webhook and e-mail.

Both are off until an administrator configures them, and nothing is sent in
offline mode. By default (``monitoring.notification_detail: minimal``) a
notification carries no case data: only the severity, the watch's name, the
alert's id and a link. ``full`` adds the alert's title and explanation, which
name the indicator and the values that changed.

The webhook is an HTTPS POST of JSON through the same guarded client as the
providers, so it cannot reach a private address unless that network is listed
in ``monitoring.webhook.allowed_networks``. When a signing secret is stored
(``monitoring.webhook_secret``) the body is signed with HMAC-SHA256 in the
``X-OmniOSINT-Signature`` header. E-mail goes through the configured SMTP
server with STARTTLS (required unless the server is on this computer); its
password, if any, is stored as ``monitoring.smtp_password``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import httpx

from omniosint import __version__
from omniosint.collection.runtime import IntelRuntime
from omniosint.core.config import Settings
from omniosint.core.logging import get_logger
from omniosint.core.secrets import SecretStoreError
from omniosint.core.timeutil import isoformat, utcnow
from omniosint.database.models import Alert, Watch
from omniosint.net.http import DestinationPolicy, SafeHttpClient
from omniosint.providers.errors import ProviderError

log = get_logger(__name__)

WEBHOOK_SECRET = "monitoring.webhook_secret"  # noqa: S105 - a secret's name, not a secret
SMTP_PASSWORD = "monitoring.smtp_password"  # noqa: S105 - a secret's name, not a secret
CREDENTIALS = {
    WEBHOOK_SECRET: "Signs webhook notifications (HMAC-SHA256).",
    SMTP_PASSWORD: "The password for the SMTP server that sends alert e-mails.",
}
NOT_CONFIGURED = "Not configured."


def payload(alert: Alert, watch: Watch, settings: Settings) -> dict[str, Any]:
    monitoring = settings.monitoring
    body: dict[str, Any] = {
        "event": "alert.raised",
        "alert_id": str(alert.id),
        "severity": alert.severity,
        "watch": watch.name,
        "investigation_id": str(alert.investigation_id),
        "raised_at": isoformat(alert.created_at or utcnow()),
        "simulated": alert.is_simulated,
        "detail": monitoring.notification_detail,
    }
    if monitoring.public_url:
        body["link"] = f"{monitoring.public_url.rstrip('/')}/monitoring/alerts/{alert.id}"
    if monitoring.notification_detail == "full":
        body["title"] = alert.title
        body["explanation"] = alert.explanation
    return body


def sign(secret: str, content: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), content, hashlib.sha256).hexdigest()


class Notifier:
    def __init__(
        self,
        settings: Settings,
        runtime: IntelRuntime | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._runtime = runtime
        # Tests answer the webhook without a network.
        self._transport = transport

    def _secret(self, name: str) -> str | None:
        if self._runtime is None:
            return None
        try:
            return self._runtime.secrets.get(name)
        except SecretStoreError:
            return None

    def configured(self) -> dict[str, bool]:
        monitoring = self._settings.monitoring
        email = monitoring.email
        return {
            "webhook": monitoring.webhook.url is not None,
            "email": bool(email.smtp_host and email.sender and email.recipients),
        }

    async def send(self, alert: Alert, watch: Watch) -> list[dict[str, Any]]:
        outcomes = []
        for channel in watch.notify:
            outcomes.append(await self.send_one(channel, alert, watch))
        return outcomes

    async def send_one(self, channel: str, alert: Alert, watch: Watch) -> dict[str, Any]:
        def outcome(status: str, detail: str) -> dict[str, Any]:
            return {
                "channel": channel,
                "status": status,
                "at": isoformat(utcnow()),
                "detail": detail,
            }

        if self._settings.collection.offline_mode:
            return outcome("skipped", "Offline mode: nothing is sent.")
        if not self.configured().get(channel):
            return outcome("not_configured", NOT_CONFIGURED)
        body = payload(alert, watch, self._settings)
        try:
            if channel == "webhook":
                detail = await self._webhook(body)
            elif channel == "email":
                detail = await asyncio.to_thread(self._email, body)
            else:
                return outcome("failed", "Unknown channel.")
        except (ProviderError, OSError, smtplib.SMTPException) as error:
            message = getattr(error, "message", None) or type(error).__name__
            log.warning("monitoring.notify_failed", channel=channel, error=type(error).__name__)
            return outcome("failed", str(message)[:300])
        return outcome("sent", detail)

    async def _webhook(self, body: dict[str, Any]) -> str:
        settings = self._settings.monitoring.webhook
        policy = DestinationPolicy(
            allowed_networks=tuple(
                ipaddress.ip_network(item, strict=False) for item in settings.allowed_networks
            )
        )
        content = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json", "X-OmniOSINT-Event": "alert.raised"}
        secret = self._secret(WEBHOOK_SECRET)
        if secret:
            headers["X-OmniOSINT-Signature"] = sign(secret, content)
        client = SafeHttpClient(
            transport=self._transport,
            policy=policy,
            timeout_seconds=settings.timeout_seconds,
            max_bytes=65536,
            max_redirects=0,
        )
        try:
            response = await client.request(
                "POST", str(settings.url), headers=headers, content=content
            )
        finally:
            await client.aclose()
        if response.status_code >= 300:
            raise _Refused(f"The webhook answered HTTP {response.status_code}.")
        return f"HTTP {response.status_code}" + (" (signed)" if secret else "")

    def _email(self, body: dict[str, Any]) -> str:
        settings = self._settings.monitoring.email
        message = EmailMessage()
        message["Subject"] = (
            f"[OmniOSINT] {body['severity']} alert: {body.get('title') or body['watch']}"
        )[:200]
        message["From"] = str(settings.sender)
        message["To"] = ", ".join(settings.recipients)
        lines = [
            f"Severity: {body['severity']}",
            f"Watch: {body['watch']}",
            f"Investigation: {body['investigation_id']}",
            f"Alert: {body['alert_id']}",
            f"Raised: {body['raised_at']}",
        ]
        if body.get("simulated"):
            lines.append("Simulated: this alert comes from simulated test data.")
        if body.get("link"):
            lines.append(f"Open: {body['link']}")
        if body.get("explanation"):
            lines += ["", str(body["explanation"])]
        else:
            lines += ["", "Details are in OmniOSINT (notification detail: minimal)."]
        lines += ["", f"Sent by OmniOSINT {__version__}."]
        message.set_content("\n".join(lines))
        host = str(settings.smtp_host)
        with smtplib.SMTP(host, settings.smtp_port, timeout=settings.timeout_seconds) as smtp:
            smtp.ehlo()
            if settings.starttls:
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
            password = self._secret(SMTP_PASSWORD)
            if settings.username and password:
                smtp.login(settings.username, password)
            refused = smtp.send_message(message)
        if refused:
            return f"Sent; refused for {len(refused)} recipient(s)."
        return f"Sent to {len(settings.recipients)} recipient(s)."


class _Refused(ProviderError):
    code = "notification_refused"
