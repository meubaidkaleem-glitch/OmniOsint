"""Provider answers built from published documentation (Phases 5 and 6).

No account was available for Shodan, Censys, FOFA, ZoomEye, Netlas or ONYPHE
(Phase 5), or for VirusTotal, AbuseIPDB, GreyNoise and abuse.ch's URLhaus,
ThreatFox and MalwareBazaar (Phase 6), so their adapters are tested against
answers constructed from each provider's documented response shapes and field
names, not against recorded answers.
They show that the adapters read what the documentation describes; they do not
show what the services really return, which is why those adapters say "not
verified live".

Every address is from the documentation ranges (RFC 5737: 192.0.2.0/24,
198.51.100.0/24) and every name is reserved (RFC 2606: example.com,
example.net), so nothing here describes a real host. Error bodies are written
in each provider's documented error format; their wording is illustrative.

Sources: developer.shodan.io/api and its OpenAPI description;
docs.censys.com (Platform API reference); FOFA's official clients
(fofapro/fofa-py, fofapro/fofa-go) and en.fofa.info/api; www.zoomeye.ai/doc
(API v2 reference); docs.netlas.io/automation; search.onyphe.io/docs;
docs.virustotal.com/reference (API v3 objects and errors);
docs.abuseipdb.com (CHECK endpoint); docs.greynoise.io (Community API);
urlhaus-api.abuse.ch, threatfox.abuse.ch/api and bazaar.abuse.ch/api.
Malware names, tags and hashes below are invented placeholders.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any

import httpx

from omniosint.net.http import SafeHttpClient

TEST_KEY = "test-key-not-a-real-key"
HOST_IP = "192.0.2.10"
OTHER_IP = "198.51.100.7"
EMPTY_IP = "192.0.2.99"
DOMAIN = "example.com"
CERT = "ab" * 32
NOW = "2026-12-01T08:00:00Z"

# ------------------------------------------------------------------ Shodan
SHODAN_HOST: dict[str, Any] = {
    "ip_str": HOST_IP,
    "ports": [22, 443],
    "hostnames": ["www.example.com"],
    "domains": ["example.com"],
    "org": "Example Hosting",
    "isp": "Example Networks",
    "asn": "AS64500",
    "country_code": "NL",
    "country_name": "Netherlands",
    "city": "Amsterdam",
    "os": None,
    "tags": ["cloud"],
    "last_update": "2026-11-30T10:00:00.000000",
    "data": [
        {
            "ip_str": HOST_IP,
            "port": 22,
            "transport": "tcp",
            "product": "OpenSSH",
            "version": "8.9p1",
            "cpe23": ["cpe:2.3:a:openbsd:openssh:8.9p1"],
            "timestamp": "2026-11-30T10:00:00.000000",
            "hostnames": [],
            "_shodan": {"id": "11111111-aaaa", "module": "ssh"},
            "vulns": {"CVE-2023-48795": {"verified": False, "cvss": 5.9}},
        },
        {
            "ip_str": HOST_IP,
            "port": 443,
            "transport": "tcp",
            "product": "nginx",
            "timestamp": "2026-11-29T09:00:00.000000",
            "hostnames": ["www.example.com"],
            "http": {"title": "Example Domain", "server": "nginx"},
            "ssl": {"cert": {"fingerprint": {"sha256": CERT}}},
            "_shodan": {"id": "22222222-bbbb", "module": "https"},
        },
    ],
}
# With history=true, older banners come too: port 22 ran an older version, and
# port 8080 was open once.
SHODAN_HISTORY: dict[str, Any] = {
    **SHODAN_HOST,
    "data": [
        *SHODAN_HOST["data"],
        {
            "ip_str": HOST_IP,
            "port": 22,
            "transport": "tcp",
            "product": "OpenSSH",
            "version": "7.4",
            "timestamp": "2025-03-01T10:00:00.000000",
            "_shodan": {"id": "33333333-cccc", "module": "ssh"},
        },
        {
            "ip_str": HOST_IP,
            "port": 8080,
            "transport": "tcp",
            "product": "Apache httpd",
            "timestamp": "2025-02-01T10:00:00.000000",
            "_shodan": {"id": "44444444-dddd", "module": "http"},
        },
    ],
}
SHODAN_DOMAIN: dict[str, Any] = {
    "domain": DOMAIN,
    "tags": [],
    "subdomains": ["www", "mail"],
    "more": False,
    "data": [
        {"subdomain": "www", "type": "A", "value": HOST_IP, "last_seen": NOW},
        {"subdomain": "", "type": "MX", "value": "mail.example.com", "last_seen": NOW},
        {"subdomain": "mail", "type": "A", "value": OTHER_IP, "last_seen": NOW},
    ],
}
SHODAN_API_INFO: dict[str, Any] = {
    "scan_credits": 0,
    "usage_limits": {"scan_credits": 0, "query_credits": 100, "monitored_ips": 0},
    "plan": "dev",
    "https": False,
    "unlocked": True,
    "query_credits": 87,
    "monitored_ips": 0,
    "unlocked_left": 87,
    "telnet": False,
}

# ------------------------------------------------------------------ Censys
CENSYS_HOST: dict[str, Any] = {
    "result": {
        "resource": {
            "ip": HOST_IP,
            "location": {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam"},
            "autonomous_system": {
                "asn": 64500,
                "name": "EXAMPLE-AS",
                "bgp_prefix": "192.0.2.0/24",
            },
            "dns": {
                "names": ["www.example.com"],
                "reverse_dns": {"names": ["host.example.net"]},
            },
            "service_count": 2,
            "services": [
                {
                    "port": 443,
                    "protocol": "HTTP",
                    "transport_protocol": "tcp",
                    "scan_time": "2026-12-01T08:00:00Z",
                    "banner_hash_sha256": "cd" * 32,
                    "software": [
                        {
                            "vendor": "F5",
                            "product": "nginx",
                            "version": "1.24.0",
                            "cpe": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
                        }
                    ],
                    "cert": {"fingerprint_sha256": CERT},
                },
                {
                    "port": 22,
                    "protocol": "SSH",
                    "transport_protocol": "tcp",
                    "scan_time": "2026-12-01T08:05:00Z",
                    "software": [{"vendor": "OpenBSD", "product": "OpenSSH", "version": "8.9p1"}],
                },
            ],
        },
        "extensions": {},
    }
}
CENSYS_TIMELINE: dict[str, Any] = {
    "result": {
        "events": [
            {"resource": {"event_time": "2026-11-20T00:00:00Z", "service_scanned": {"port": 443}}},
            {
                "resource": {
                    "event_time": "2026-11-25T00:00:00Z",
                    "reverse_dns_resolved": {"names": ["host.example.net"]},
                }
            },
        ],
        "scanned_to": "2026-12-16T00:00:00Z",
    }
}
CENSYS_CREDITS: dict[str, Any] = {"result": {"balance": 97, "resets_at": "2027-01-01T00:00:00Z"}}
CENSYS_NOT_FOUND: dict[str, Any] = {
    "type": "about:blank",
    "title": "Not Found",
    "status": 404,
    "detail": "No host found",
}

# ------------------------------------------------------------------ FOFA
FOFA_FIELDS = ("ip", "port", "protocol", "host", "domain", "country", "city", "asn", "org")
FOFA_BY_IP: dict[str, Any] = {
    "error": False,
    "mode": "extended",
    "page": 1,
    "query": f'ip="{HOST_IP}"',
    "size": 2,
    "results": [
        [
            HOST_IP,
            "443",
            "https",
            "https://www.example.com",
            DOMAIN,
            "NL",
            "Amsterdam",
            "64500",
            "Example Hosting",
        ],
        [HOST_IP, "22", "ssh", f"{HOST_IP}:22", "", "NL", "Amsterdam", "64500", "Example Hosting"],
    ],
}
FOFA_BY_DOMAIN: dict[str, Any] = {
    "error": False,
    "mode": "extended",
    "page": 1,
    "query": f'domain="{DOMAIN}"',
    "size": 2,
    "results": [
        [
            HOST_IP,
            "443",
            "https",
            "https://www.example.com",
            DOMAIN,
            "NL",
            "Amsterdam",
            "64500",
            "Example Hosting",
        ],
        [
            OTHER_IP,
            "80",
            "http",
            "http://shop.example.com",
            DOMAIN,
            "NL",
            "Utrecht",
            "64501",
            "Example Shop Hosting",
        ],
    ],
}
FOFA_EMPTY: dict[str, Any] = {
    "error": False,
    "mode": "extended",
    "page": 1,
    "results": [],
    "size": 0,
}
FOFA_INFO: dict[str, Any] = {
    "error": False,
    "username": "tester",
    "fcoin": 0,
    "isvip": True,
    "vip_level": 1,
}
FOFA_ERROR: dict[str, Any] = {"error": True, "errmsg": "[-700] Account Invalid"}

# ------------------------------------------------------------------ ZoomEye
ZOOMEYE_BY_IP: dict[str, Any] = {
    "code": 60000,
    "message": "success",
    "total": 1,
    "query": f'ip="{HOST_IP}"',
    "data": [
        {
            "ip": HOST_IP,
            "port": 443,
            "domain": DOMAIN,
            "hostname": "www.example.com",
            "service": "https",
            "product": "nginx",
            "version": "1.24.0",
            "title": ["Example Domain"],
            "update_time": "2026-11-28 12:00:00",
            "asn": "64500",
            "organization.name": "Example Hosting",
            "country.name": "Netherlands",
            "city.name": "Amsterdam",
        }
    ],
}
ZOOMEYE_USERINFO: dict[str, Any] = {
    "code": 60000,
    "message": "success",
    "data": {
        "username": "tester",
        "email": "",
        "phone": "",
        "created_at": "2026-01-01",
        "subscription": {"plan": "Free", "end_date": "", "points": "2000", "zoomeye_points": "0"},
    },
}
ZOOMEYE_ERROR: dict[str, Any] = {"code": 60001, "message": "query syntax error"}

# ------------------------------------------------------------------ Netlas
NETLAS_HOST: dict[str, Any] = {
    "type": "ip",
    "ip": HOST_IP,
    "ptr": ["host.example.net"],
    "geo": {"continent": "Europe", "country": "NL", "tz": "Europe/Amsterdam"},
    "organization": "Example Hosting",
    "domains": ["example.com", "www.example.com"],
    "domains_count": 2,
    "whois": {"asn": {"number": ["64500"], "name": "EXAMPLE-AS", "cidr": ["192.0.2.0/24"]}},
    "ports": [
        {"protocol": "https", "prot4": "tcp", "port": 443, "prot7": "http"},
        {"protocol": "ssh", "prot4": "tcp", "port": 22, "prot7": "ssh"},
    ],
    "software": [
        {"tag": [{"name": "nginx", "version": "1.24.0"}], "uri": f"https://{HOST_IP}:443/"}
    ],
    "source": [],
}
NETLAS_NO_COINS: dict[str, Any] = {
    "type": "not_enough_coins",
    "title": "Not Enough Coins",
    "detail": "You have reached a limit on your current plan.",
}

# ------------------------------------------------------------------ ONYPHE
ONYPHE_BY_IP: dict[str, Any] = {
    "count": 3,
    "error": 0,
    "max_page": 1,
    "myip": "203.0.113.5",
    "page": 1,
    "page_size": 10,
    "status": "ok",
    "text": "Success",
    "took": 0.012,
    "total": 3,
    "results": [
        {
            "@category": "datascan",
            "@timestamp": "2026-12-02T09:00:00.000Z",
            "ip": HOST_IP,
            "port": 443,
            "transport": "tcp",
            "protocol": "http",
            "tls": True,
            "product": "nginx",
            "productvendor": "F5 Networks",
            "productversion": "1.24.0",
            "cpe": ["cpe:2.3:a:f5:nginx:1.24.0"],
            "hostname": ["www.example.com"],
            "domain": ["example.com"],
            "fingerprint": {"sha256": CERT},
            "app": {"http": {"title": "Example Domain"}},
            "asn": "AS64500",
            "organization": "Example Hosting",
            "country": "NL",
        },
        {
            "@category": "geoloc",
            "@timestamp": "2026-12-02T09:00:00.000Z",
            "ip": HOST_IP,
            "asn": "AS64500",
            "organization": "Example Hosting",
            "country": "NL",
            "city": "Amsterdam",
        },
        {"@category": "ctl", "@timestamp": "2026-12-02T09:00:00.000Z", "domain": ["example.com"]},
    ],
}
ONYPHE_EMPTY: dict[str, Any] = {**ONYPHE_BY_IP, "count": 0, "total": 0, "results": []}
ONYPHE_ERROR: dict[str, Any] = {"error": 1, "status": "nok", "text": "Invalid query."}
ONYPHE_USER: dict[str, Any] = {**ONYPHE_EMPTY, "count": 1, "results": [{"@category": "user"}]}


# ------------------------------------------------------------------ VirusTotal (API v3)
SAMPLE_SHA256 = "deadbeef" * 8
UNKNOWN_SHA256 = "0" * 64
VT_IP: dict[str, Any] = {
    "data": {
        "id": HOST_IP,
        "type": "ip_address",
        "links": {"self": f"https://www.virustotal.com/api/v3/ip_addresses/{HOST_IP}"},
        "attributes": {
            "as_owner": "Example Hosting",
            "asn": 64500,
            "country": "ZZ",
            "network": "192.0.2.0/24",
            "reputation": -12,
            "total_votes": {"harmless": 1, "malicious": 4},
            "last_analysis_date": 1764576000,
            "last_analysis_stats": {
                "malicious": 5,
                "suspicious": 1,
                "harmless": 60,
                "undetected": 24,
                "timeout": 0,
            },
            "tags": ["example-tag"],
        },
    }
}
VT_DOMAIN: dict[str, Any] = {
    "data": {
        "id": DOMAIN,
        "type": "domain",
        "attributes": {
            "registrar": "Example Registrar",
            "creation_date": 694224000,
            "categories": {"Example vendor": "reference"},
            "reputation": 0,
            "total_votes": {"harmless": 3, "malicious": 0},
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 70,
                "undetected": 20,
                "timeout": 0,
            },
        },
    }
}
VT_NOT_FOUND: dict[str, Any] = {
    "error": {"code": "NotFoundError", "message": f'File "{UNKNOWN_SHA256}" not found'}
}
VT_WRONG_KEY: dict[str, Any] = {
    "error": {"code": "WrongCredentialsError", "message": "Wrong API key"}
}
VT_QUOTA: dict[str, Any] = {"error": {"code": "QuotaExceededError", "message": "Quota exceeded"}}

# ------------------------------------------------------------------ AbuseIPDB (API v2)
ABUSEIPDB_CHECK: dict[str, Any] = {
    "data": {
        "ipAddress": HOST_IP,
        "isPublic": True,
        "ipVersion": 4,
        "isWhitelisted": False,
        "abuseConfidenceScore": 87,
        "countryCode": "ZZ",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting",
        "domain": "example.net",
        "hostnames": [],
        "isTor": False,
        "totalReports": 42,
        "numDistinctUsers": 9,
        "lastReportedAt": "2026-11-30T21:15:02+00:00",
    }
}
ABUSEIPDB_CLEAN: dict[str, Any] = {
    "data": {
        **ABUSEIPDB_CHECK["data"],
        "ipAddress": OTHER_IP,
        "abuseConfidenceScore": 0,
        "totalReports": 0,
        "numDistinctUsers": 0,
        "lastReportedAt": None,
        "isWhitelisted": True,
    }
}
ABUSEIPDB_UNAUTHORISED: dict[str, Any] = {
    "errors": [
        {
            "detail": "Authentication failed. Your API key is either missing, incorrect, "
            "or revoked.",
            "status": 401,
        }
    ]
}

# ------------------------------------------------------------------ GreyNoise (Community API)
GREYNOISE_NOISE: dict[str, Any] = {
    "ip": HOST_IP,
    "noise": True,
    "riot": False,
    "classification": "malicious",
    "name": "unknown",
    "link": f"https://viz.greynoise.io/ip/{HOST_IP}",
    "last_seen": "2026-12-01",
    "message": "Success",
}
GREYNOISE_RIOT: dict[str, Any] = {
    "ip": OTHER_IP,
    "noise": False,
    "riot": True,
    "classification": "benign",
    "name": "Example Public DNS",
    "link": f"https://viz.greynoise.io/ip/{OTHER_IP}",
    "last_seen": "2026-12-01",
    "message": "Success",
}
GREYNOISE_UNKNOWN: dict[str, Any] = {
    "ip": EMPTY_IP,
    "noise": False,
    "riot": False,
    "message": "IP not observed scanning the internet or contained in RIOT data set.",
}

# ------------------------------------------------------------------ abuse.ch
MALWARE_URL = "http://malware.example.net/payload.bin"
URLHAUS_HOST: dict[str, Any] = {
    "query_status": "ok",
    "urlhaus_reference": "https://urlhaus.abuse.ch/host/malware.example.net/",
    "host": "malware.example.net",
    "firstseen": "2026-11-20 10:00:00 UTC",
    "url_count": "2",
    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
    "urls": [
        {
            "id": "1000001",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/1000001/",
            "url": MALWARE_URL,
            "url_status": "online",
            "date_added": "2026-11-20 10:00:00 UTC",
            "threat": "malware_download",
            "reporter": "example_reporter",
            "larted": "true",
            "takedown_time_seconds": None,
            "tags": ["exampleloader", "elf"],
        },
        {
            "id": "1000002",
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/1000002/",
            "url": "http://malware.example.net/old.bin",
            "url_status": "offline",
            "date_added": "2026-11-21 10:00:00 UTC",
            "threat": "malware_download",
            "reporter": "example_reporter",
            "larted": "true",
            "takedown_time_seconds": 3600,
            "tags": ["exampleloader"],
        },
    ],
}
URLHAUS_URL: dict[str, Any] = {
    "query_status": "ok",
    "id": "1000001",
    "urlhaus_reference": "https://urlhaus.abuse.ch/url/1000001/",
    "url": MALWARE_URL,
    "url_status": "online",
    "host": "malware.example.net",
    "date_added": "2026-11-20 10:00:00 UTC",
    "last_online": None,
    "threat": "malware_download",
    "blacklists": {"spamhaus_dbl": "not listed", "surbl": "not listed"},
    "reporter": "example_reporter",
    "larted": "true",
    "takedown_time_seconds": None,
    "tags": ["exampleloader"],
    "payloads": [
        {
            "firstseen": "2026-11-20",
            "filename": "payload.bin",
            "file_type": "elf",
            "response_size": "1024",
            "response_md5": "d" * 32,
            "response_sha256": SAMPLE_SHA256,
            "urlhaus_download": f"https://urlhaus-api.abuse.ch/v1/download/{SAMPLE_SHA256}/",
            "signature": "ExampleLoader",
            "virustotal": None,
            "imphash": None,
            "ssdeep": None,
            "tlsh": None,
        }
    ],
}
THREATFOX_IOCS: dict[str, Any] = {
    "query_status": "ok",
    "data": [
        {
            "id": "900001",
            "ioc": f"{HOST_IP}:8443",
            "threat_type": "botnet_cc",
            "threat_type_desc": "Indicator that identifies a botnet command&control server (C&C)",
            "ioc_type": "ip:port",
            "ioc_type_desc": "ip:port combination that is used for botnet Command&control (C&C)",
            "malware": "win.example_rat",
            "malware_printable": "ExampleRAT",
            "malware_alias": None,
            "malware_malpedia": "https://malpedia.caad.fkie.fraunhofer.de/details/win.example_rat",
            "confidence_level": 75,
            "first_seen": "2026-11-25 08:00:00 UTC",
            "last_seen": "2026-11-29 08:00:00 UTC",
            "reference": None,
            "reporter": "example_reporter",
            "tags": ["ExampleRAT"],
        },
        {
            "id": "900002",
            "ioc": f"{HOST_IP}0:443",
            "threat_type": "botnet_cc",
            "ioc_type": "ip:port",
            "malware_printable": "OtherRAT",
            "confidence_level": 50,
            "first_seen": "2026-11-26 08:00:00 UTC",
            "tags": None,
        },
    ],
}
THREATFOX_NONE: dict[str, Any] = {
    "query_status": "no_result",
    "data": "Your search did not yield any results",
}
MALWAREBAZAAR_SAMPLE: dict[str, Any] = {
    "query_status": "ok",
    "data": [
        {
            "sha256_hash": SAMPLE_SHA256,
            "sha1_hash": "e" * 40,
            "md5_hash": "d" * 32,
            "first_seen": "2026-11-20 10:05:00",
            "last_seen": None,
            "file_name": "payload.bin",
            "file_size": 1024,
            "file_type_mime": "application/x-executable",
            "file_type": "elf",
            "reporter": "example_reporter",
            "delivery_method": "web_download",
            "signature": "ExampleLoader",
            "tags": ["elf", "exampleloader"],
        }
    ],
}


# ------------------------------------------------------------------ serving them
Answer = tuple[int, Any] | tuple[int, Any, dict[str, str]]
Route = Answer | Callable[[httpx.Request], Answer]


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def default_routes() -> dict[tuple[str, str], Route]:
    """(host, path) to answer. Callables pick by the request (query, body)."""

    def shodan_host(request: httpx.Request) -> Answer:
        if request.url.params.get("key") != TEST_KEY:
            return 401, {"error": "Invalid API key"}
        if request.url.params.get("history") == "true":
            return 200, SHODAN_HISTORY
        return 200, SHODAN_HOST

    def fofa_search(request: httpx.Request) -> Answer:
        query = request.url.params.get("qbase64")
        if query == b64(f'ip="{HOST_IP}"'):
            return 200, FOFA_BY_IP
        if query == b64(f'domain="{DOMAIN}"'):
            return 200, FOFA_BY_DOMAIN
        return 200, FOFA_EMPTY

    def zoomeye_search(request: httpx.Request) -> Answer:
        body = json.loads(request.content)
        if body.get("qbase64") == b64(f'ip="{HOST_IP}"'):
            return 200, ZOOMEYE_BY_IP
        return 200, {"code": 60000, "message": "success", "total": 0, "data": []}

    def virustotal(answer: Answer) -> Callable[[httpx.Request], Answer]:
        def route(request: httpx.Request) -> Answer:
            if request.headers.get("x-apikey") != TEST_KEY:
                return 401, VT_WRONG_KEY
            return answer

        return route

    def abuseipdb(request: httpx.Request) -> Answer:
        if request.headers.get("key") != TEST_KEY:
            return 401, ABUSEIPDB_UNAUTHORISED
        address = request.url.params.get("ipAddress")
        return 200, ABUSEIPDB_CHECK if address == HOST_IP else ABUSEIPDB_CLEAN

    def abusech(answer: Callable[[httpx.Request], Answer]) -> Callable[[httpx.Request], Answer]:
        def route(request: httpx.Request) -> Answer:
            if request.headers.get("auth-key") != TEST_KEY:
                return 401, {"error": "Unauthorized"}
            return answer(request)

        return route

    def form(request: httpx.Request) -> dict[str, str]:
        from urllib.parse import parse_qsl

        return dict(parse_qsl(request.content.decode()))

    def urlhaus_host(request: httpx.Request) -> Answer:
        if form(request).get("host") == "malware.example.net":
            return 200, URLHAUS_HOST
        return 200, {"query_status": "no_results"}

    def urlhaus_url(request: httpx.Request) -> Answer:
        if form(request).get("url") == MALWARE_URL:
            return 200, URLHAUS_URL
        return 200, {"query_status": "no_results"}

    def threatfox(request: httpx.Request) -> Answer:
        body = json.loads(request.content)
        if body.get("query") == "search_ioc" and body.get("search_term") == HOST_IP:
            return 200, THREATFOX_IOCS
        return 200, THREATFOX_NONE

    def malwarebazaar(request: httpx.Request) -> Answer:
        fields = form(request)
        if fields.get("query") != "get_info":
            return 200, {"query_status": "unknown_operation"}
        if fields.get("hash") == SAMPLE_SHA256:
            return 200, MALWAREBAZAAR_SAMPLE
        if fields.get("hash") == "x":
            return 200, {"query_status": "illegal_hash"}
        return 200, {"query_status": "hash_not_found"}

    return {
        ("www.virustotal.com", f"/api/v3/ip_addresses/{HOST_IP}"): virustotal((200, VT_IP)),
        ("www.virustotal.com", f"/api/v3/domains/{DOMAIN}"): virustotal((200, VT_DOMAIN)),
        ("www.virustotal.com", f"/api/v3/files/{UNKNOWN_SHA256}"): virustotal((404, VT_NOT_FOUND)),
        ("www.virustotal.com", f"/api/v3/files/{SAMPLE_SHA256}"): virustotal((429, VT_QUOTA)),
        ("api.abuseipdb.com", "/api/v2/check"): abuseipdb,
        ("api.greynoise.io", f"/v3/community/{HOST_IP}"): (200, GREYNOISE_NOISE),
        ("api.greynoise.io", f"/v3/community/{OTHER_IP}"): (200, GREYNOISE_RIOT),
        ("api.greynoise.io", f"/v3/community/{EMPTY_IP}"): (404, GREYNOISE_UNKNOWN),
        ("urlhaus-api.abuse.ch", "/v1/host/"): abusech(urlhaus_host),
        ("urlhaus-api.abuse.ch", "/v1/url/"): abusech(urlhaus_url),
        ("threatfox-api.abuse.ch", "/api/v1/"): abusech(threatfox),
        ("mb-api.abuse.ch", "/api/v1/"): abusech(malwarebazaar),
        ("api.shodan.io", f"/shodan/host/{HOST_IP}"): shodan_host,
        ("api.shodan.io", f"/shodan/host/{EMPTY_IP}"): (
            404,
            {"error": "No information available for that IP."},
        ),
        ("api.shodan.io", f"/dns/domain/{DOMAIN}"): (200, SHODAN_DOMAIN),
        ("api.shodan.io", "/api-info"): (200, SHODAN_API_INFO),
        ("api.platform.censys.io", f"/v3/global/asset/host/{HOST_IP}"): (200, CENSYS_HOST),
        ("api.platform.censys.io", f"/v3/global/asset/host/{HOST_IP}/timeline"): (
            200,
            CENSYS_TIMELINE,
        ),
        ("api.platform.censys.io", f"/v3/global/asset/host/{EMPTY_IP}"): (404, CENSYS_NOT_FOUND),
        ("api.platform.censys.io", "/v3/accounts/users/credits"): (200, CENSYS_CREDITS),
        ("fofa.info", "/api/v1/search/all"): fofa_search,
        ("fofa.info", "/api/v1/info/my"): (200, FOFA_INFO),
        ("api.zoomeye.ai", "/v2/search"): zoomeye_search,
        ("api.zoomeye.ai", "/v2/userinfo"): (200, ZOOMEYE_USERINFO),
        ("app.netlas.io", f"/api/host/{HOST_IP}/"): (200, NETLAS_HOST),
        ("app.netlas.io", f"/api/host/{EMPTY_IP}/"): (404, {"detail": "Not found."}),
        ("app.netlas.io", "/api/users/current/"): (200, {"plan": "community"}),
        ("www.onyphe.io", f"/api/v2/summary/ip/{HOST_IP}"): (200, ONYPHE_BY_IP),
        ("www.onyphe.io", f"/api/v2/summary/ip/{EMPTY_IP}"): (200, ONYPHE_EMPTY),
        ("www.onyphe.io", "/api/v2/user"): (200, ONYPHE_USER),
    }


class DocumentedTransport(httpx.AsyncBaseTransport):
    """Serves the constructed answers; an unknown request fails the test."""

    def __init__(self, routes: dict[tuple[str, str], Route] | None = None) -> None:
        self.routes = default_routes() if routes is None else routes
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append(request)
        route = self.routes.get((request.url.host, request.url.path))
        if route is None:
            raise AssertionError(f"No documented answer for {request.method} {request.url}")
        answer = route(request) if callable(route) else route
        status, body = answer[0], answer[1]
        headers = dict(answer[2]) if len(answer) > 2 else {}  # type: ignore[misc]
        content_type = "application/problem+json" if status >= 400 else "application/json"
        return httpx.Response(
            status,
            headers={"content-type": content_type, **headers},
            content=json.dumps(body).encode(),
        )


def documented_client(
    routes: dict[tuple[str, str], Route] | None = None,
) -> tuple[SafeHttpClient, DocumentedTransport]:
    transport = DocumentedTransport(routes)
    return SafeHttpClient(transport=transport), transport
