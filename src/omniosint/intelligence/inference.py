"""Providers recognised from host names in public records.

These are inferences: a mail exchanger under ``google.com`` almost always means
the domain's mail is handled by Google, but nothing guarantees it. Every
result says what it was inferred from, and the profile labels it as derived.
"""

from __future__ import annotations

from collections.abc import Iterable

# Host name suffix (or label fragment) -> provider. Longest match wins.
MAIL_PROVIDERS: dict[str, str] = {
    "google.com": "Google (Gmail or Google Workspace)",
    "googlemail.com": "Google (Gmail or Google Workspace)",
    "protection.outlook.com": "Microsoft (Exchange Online / Microsoft 365)",
    "outlook.com": "Microsoft (Outlook.com or Microsoft 365)",
    "pphosted.com": "Proofpoint",
    "ppe-hosted.com": "Proofpoint Essentials",
    "mimecast.com": "Mimecast",
    "messagelabs.com": "Broadcom Email Security.cloud",
    "barracudanetworks.com": "Barracuda",
    "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail",
    "protonmail.ch": "Proton Mail",
    "yahoodns.net": "Yahoo",
    "icloud.com": "Apple iCloud Mail",
    "messagingengine.com": "Fastmail",
    "fastmail.com": "Fastmail",
    "yandex.net": "Yandex",
    "mailgun.org": "Mailgun",
    "sendgrid.net": "Twilio SendGrid",
    "amazonaws.com": "Amazon (SES or a host on AWS)",
    "ovh.net": "OVHcloud",
    "gandi.net": "Gandi",
    "mx.cloudflare.net": "Cloudflare Email Routing",
}

DNS_PROVIDERS: dict[str, str] = {
    "ns.cloudflare.com": "Cloudflare",
    "awsdns-": "Amazon Route 53",
    "azure-dns.": "Microsoft Azure DNS",
    "googledomains.com": "Google Cloud DNS",
    "nsone.net": "NS1",
    "domaincontrol.com": "GoDaddy",
    "registrar-servers.com": "Namecheap",
    "akam.net": "Akamai",
    "ultradns.": "UltraDNS (Vercara)",
    "dynect.net": "Oracle Dyn",
    "digitalocean.com": "DigitalOcean",
    "linode.com": "Akamai (Linode)",
    "hetzner.com": "Hetzner",
    "ovh.net": "OVHcloud",
    "gandi.net": "Gandi",
    "dnsimple.com": "DNSimple",
    "name-services.com": "Enom",
    "wixdns.net": "Wix",
    "squarespacedns.com": "Squarespace",
    "vercel-dns.com": "Vercel",
}


def _match(host: str, table: dict[str, str]) -> str | None:
    host = host.lower().rstrip(".")
    best: tuple[int, str] | None = None
    for pattern, provider in table.items():
        hit = (
            pattern in host
            if pattern.endswith((".", "-"))
            else host == pattern or host.endswith("." + pattern)
        )
        if hit and (best is None or len(pattern) > best[0]):
            best = (len(pattern), provider)
    return best[1] if best else None


def providers_of(hosts: Iterable[str], table: dict[str, str]) -> dict[str, list[str]]:
    """Each recognised provider, with the host names it was recognised from."""
    found: dict[str, list[str]] = {}
    for host in hosts:
        provider = _match(host, table)
        if provider is not None:
            found.setdefault(provider, []).append(host)
    return found
