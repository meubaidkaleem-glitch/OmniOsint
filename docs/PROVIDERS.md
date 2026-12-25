# Providers

How OmniOSINT integrates external data sources and tools, and the inventory of
what is planned.

**Current state (Phase 6): 33 real providers are integrated.** Phase 4 added
14 that need no paid account, for the domain, IP, autonomous system, email,
phone and username modules. Phase 5 added seven internet asset providers:
Shodan InternetDB (keyless) and six that need an account (Shodan, Censys,
FOFA, ZoomEye, Netlas, ONYPHE). Phase 6 added twelve threat and vulnerability
sources: AlienVault OTX, NVD, CISA KEV, EPSS, CWE and OSV (no key needed) and
VirusTotal, AbuseIPDB, GreyNoise, URLhaus, ThreatFox and MalwareBazaar.
**The twelve keyed adapters were built from each provider's documentation and
have not been run against the live services with a key**: no account was
available. They say "Not verified live" until a live check
passes (see [Testing](#testing)). Every other catalogue entry is shown as
"Planned — integration not yet implemented." until its adapter exists. The
[simulated provider](#the-simulated-provider) remains, for testing, off by
default.

## Integrated providers (Phase 4)

Each adapter is in `src/omniosint/providers/`, uses the service's documented
interface, and was run against the live service while it was written; its
tests replay recorded real answers (see [Testing](#testing)). "Sends" is what
leaves the computer when the capability runs.

| Provider | Capabilities | Sends | Key |
|---|---|---|---|
| DNS (`dns`) | `dns.records` (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA), `dns.reverse` (PTR), `dns.email_security` (MX, SPF, DMARC, MTA-STS, TLS-RPT, DKIM at known selectors) | Names and record types to the configured resolvers: the system's, the addresses in `dns.resolvers`, or the DNS-over-HTTPS service in `dns.doh_url` | none |
| RDAP (`rdap`) | `rdap.domain`, `rdap.ip`, `rdap.asn` | The domain, address or AS number to the registry the IANA bootstrap names, then to the registrar it refers to | none |
| crt.sh (`crtsh`) | `crtsh.search` | The domain to crt.sh | none |
| Cert Spotter (`certspotter`) | `certspotter.issuances` | The domain to SSLMate | optional `certspotter.api_key` |
| Wayback Machine (`wayback`) | `wayback.snapshots` (first and latest capture) | The domain to archive.org's availability API | none |
| RIPEstat (`ripestat`) | `ripestat.ip` (routing and prefix), `ripestat.geolocation`, `ripestat.asn` | The address or AS number to stat.ripe.net | none |
| libphonenumber (`libphonenumber`) | `libphonenumber.metadata` | Nothing: runs on this computer | none |
| GitHub, GitLab, Codeberg, Hacker News, Keybase, Bluesky, Mastodon (mastodon.social) | `<platform>.profile` | The username to that platform's public API | optional `github.token`, `gitlab.token` |

How the adapters keep within the rules:

* **Public targets only.** Private, loopback, link-local, documentation and
  other reserved addresses and names are never sent anywhere: the planner skips
  them with the reason (`not_applicable`), before any request.
* **Offline mode.** `collection.offline_mode` turns off every provider that
  uses the network (it is declared per adapter, `uses_network`); only
  libphonenumber keeps working.
* **Individuals are not profiled.** RDAP observations keep organisations,
  roles and abuse contacts, never the names or contact details of
  individuals (the registry's answer is kept as received, as evidence).
  Platform profiles keep what the platform publishes on the public profile; a
  Mastodon account that asks not to be indexed or listed (`noindex`,
  `discoverable: false`) is recorded only as "exists, details withheld", and
  its details are left out of the stored raw answer too.
* **No account checks.** Usernames are looked up on public profile endpoints
  only. Nothing signs in, sends mail, contacts a mail server, checks whether a
  mailbox exists, or queries carrier subscriber records.
* **Answers keep their meaning.** "Not found" is recorded as an absence only
  when the service says so; a refusal, an exhausted rate limit or a service
  under load (crt.sh answering 404, Cert Spotter 504) fails the job with the
  reason instead of reading as "nothing there". Rate limits honour
  `Retry-After` and `X-RateLimit-Reset`.
* **Inference is labelled.** Mail and DNS hosting providers are recognised
  from host-name suffixes and shown as derived; IP geolocation is shown as an
  estimate of where a network is used, with its precision, never as the
  location of a person or device.

## Internet asset providers (Phase 5)

These report what the providers' own scanners recorded about an address or a
domain. Nothing is sent to the host itself. Every lookup is passive.

| Provider | Capabilities | Sends | Key | Cost per call (as documented) | Verified live |
|---|---|---|---|---|---|
| Shodan InternetDB (`shodan_internetdb`) | `internetdb.host`: open ports, host names, CPE identifiers, tags, vulnerability identifiers; no banners, no TCP/UDP; updated weekly | The address to internetdb.shodan.io | none | free (non-commercial use) | yes |
| Shodan (`shodan`) | `shodan.host` (banners), `shodan.host_history` (every kept banner), `shodan.domain` (subdomains and DNS records) | The address or domain to api.shodan.io | `shodan.api_key` (in the URL; removed from every URL kept) | host lookups: not stated; domain: 1 query credit per page | no |
| Censys (`censys`) | `censys.host` (services, software, certificate, network, names), `censys.host_history` (30-day event history) | The address to api.platform.censys.io | `censys.token` (personal access token); optional `censys.organization_id` | host: 1 credit; history: not stated | no |
| FOFA (`fofa`) | `fofa.ip`, `fofa.domain`: services from `ip="…"` and `domain="…"` searches | The address or domain to fofa.info | `fofa.api_key` (in the URL; removed from every URL kept) | points, by membership (not stated per query) | no |
| ZoomEye (`zoomeye`) | `zoomeye.ip`, `zoomeye.domain` | The address or domain to api.zoomeye.ai | `zoomeye.api_key` | points (not stated per query) | no |
| Netlas (`netlas`) | `netlas.host`: ports with transport and application protocol, software, names, network (IPv4) | The address to app.netlas.io | `netlas.api_key` | 1 Search Coin | no |
| ONYPHE (`onyphe`) | `onyphe.ip`, `onyphe.domain`: 30-day summaries (services, certificates, location) | The address or domain to www.onyphe.io | `onyphe.api_key` | by licence (not stated per call) | no |

Lookups with a stated credit cost wait for approval above
`collection.approval_credit_threshold`; lookups whose cost is not stated always
wait. A health check reads the account endpoint, which the providers document
as free or do not charge for. It reports the plan and what is left where the
provider documents those fields: Shodan (`/api-info`), Censys (credit balance)
and ZoomEye (points). FOFA, Netlas and ONYPHE report only that the key works.

What the documentation left open, and how the adapters handle it:

* **FOFA**'s documentation pages render only in a browser. The endpoint,
  parameters and answer shape follow FOFA's official clients (fofapro/fofa-py,
  fofapro/fofa-go). Only fields named on its API page are requested.
* **ZoomEye**'s v2 reference lists the `ip` and `domain` fields but shows no
  search by them. The queries `ip="…"` and `domain="…"` follow its
  `field="value"` form.
* **Censys**: only the Platform API is used; the legacy Search API (v2) is
  not. Fields the documented schemas do not show (an HTTP title,
  vulnerabilities) are not read.
* **Shodan**: banner fields beyond the documented examples
  (`ssl.cert.fingerprint.sha256`, `vulns`) are read when present.
* **Netlas and ONYPHE**: their account endpoints' quota fields are not named
  in the documentation, so no quota is read.
* No provider's ports are given a transport it did not state (InternetDB,
  FOFA and ZoomEye give none).

All seven write the same two observation kinds, `asset.host` (one provider's
view of an address) and `asset.service` (one port as one provider saw it), plus
`asset.event` (Censys history), `asset.subdomains` (Shodan DNS) and
`asset.search` (a domain search that found nothing). Vulnerability identifiers
are recorded as the provider's report, "not verified", never as a finding.
The exposure profile compares providers port by port. InternetDB is counted
with Shodan, whose data it repeats (`upstream: [shodan]` in the catalogue).

## Threat and vulnerability sources (Phase 6)

Threat services answer whether an address, domain, URL or file hash is known
to them; vulnerability sources describe a vulnerability or check a package
version. Every lookup is passive: nothing is submitted for scanning, no file
is uploaded and no sample downloaded.

| Provider | Capabilities | Sends | Key | Verified live |
|---|---|---|---|---|
| AlienVault OTX (`otx`) | `otx.general`: pulses that mention an address, domain, URL or file hash; OTX's allowlist and validation notes | The indicator to otx.alienvault.com | optional `otx.api_key` | yes |
| VirusTotal (`virustotal`) | `virustotal.report`: engine detections, reputation, votes and object details | The address, domain, file hash or URL identifier (the URL in base64) to www.virustotal.com | `virustotal.api_key` (header) | no |
| AbuseIPDB (`abuseipdb`) | `abuseipdb.check`: abuse confidence, reports and reporters in 90 days, allowlisting, usage type | The address to api.abuseipdb.com | `abuseipdb.api_key` (header) | no |
| GreyNoise (`greynoise`) | `greynoise.community`: seen scanning the internet, or a known business service | The address to api.greynoise.io | optional `greynoise.api_key` | the keyless "not observed" answer only |
| URLhaus (`urlhaus`) | `urlhaus.lookup`: malware URLs on a host, or one URL's status, payloads and other blocklists | The URL, domain or address to urlhaus-api.abuse.ch | `abusech.auth_key` | no |
| ThreatFox (`threatfox`) | `threatfox.search`: indicators of compromise matching the address, domain, URL or hash (entries expire after six months) | The indicator to threatfox-api.abuse.ch | `abusech.auth_key` | no |
| MalwareBazaar (`malwarebazaar`) | `malwarebazaar.info`: the sample record for a hash (signature, type, tags, dates) | The MD5, SHA-1 or SHA-256 to mb-api.abuse.ch | `abusech.auth_key` | no |
| NVD (`nvd`) | `nvd.cve`: description, CVSS scores and vectors, affected CPE ranges, references | The CVE identifier to services.nvd.nist.gov | optional `nvd.api_key` | yes |
| CISA KEV (`cisa_kev`) | `cisa_kev.cve`: whether CISA lists the CVE as known exploited, with dates and required action | Nothing about the CVE: the whole catalogue is downloaded from www.cisa.gov and searched locally | none | yes |
| EPSS (`epss`) | `epss.cve`: probability of exploitation activity in the next 30 days, and its percentile | The CVE identifier to api.first.org | none | yes |
| CWE (`cwe`) | `cwe.cve`: the weaknesses NVD assigns, named and described from MITRE's catalogue | The CVE identifier to NVD, then each CWE identifier to cwe-api.mitre.org | none | yes |
| OSV (`osv`) | `osv.vulnerability` (affected packages, following up to three aliases such as GHSA), `osv.package` (vulnerabilities of a package version), `osv.sbom` (a batch for an imported SBOM) | The identifier, or package URLs with versions, to api.osv.dev | none | yes |

How these keep their meaning:

* **One verdict per service, never one score** (ADR-034). Each threat adapter
  records `threat.verdict`: flagged, not flagged, benign (an allowlist entry or
  a known business service), or no record, with the service's own summary.
  OTX's popularity notes (a rank in a top-sites list) are context: they stop a
  domain being read as flagged by its pulse count, but do not make it benign.
* **Absence is stated, not inferred.** Not listed in KEV means CISA has not
  listed it, not that it is unexploited; EPSS is a probability, not a
  severity; NVD's placeholders (`NVD-CWE-noinfo`, `NVD-CWE-Other`) are shown,
  not looked up.
* **Affected is not verified.** A package version in an OSV affected range is
  recorded as `software.affected`, "affected according to OSV; whether the
  vulnerable code is present or reachable is not verified".
* **Keys.** abuse.ch requires its Auth-Key (a keyless request was refused with
  401 when checked); one key serves URLhaus, ThreatFox and MalwareBazaar.
  VirusTotal's public API allows 4 lookups a minute and 500 a day for
  non-commercial use; the adapter keeps to 4 a minute.

What the documentation left open: VirusTotal's error codes are read from its
documented `error.code`/`error.message`; AbuseIPDB's error list
(`errors[].detail`) is read as documented; abuse.ch's `query_status` values
other than the documented ones fail the job with the value.

## Principles

1. **Official access only.** An adapter uses the provider's documented API and
   authentication. A source with no official programmatic access is listed as
   excluded, not scraped.
2. **Nothing is assumed about an account.** Subscription tier, quota and endpoint
   eligibility are discovered at runtime where the provider exposes them, and
   stated as unknown where it does not.
3. **Free first, paid when justified.** The planner prefers free sources and
   cached results, estimates the cost of paid calls where it can, and asks for
   approval above a configured threshold.
4. **Every result is attributable.** The original response is kept, the
   normalised form never discards original values, and observation and
   collection times are recorded separately.
5. **Failure is a normal result.** Timeouts, quota exhaustion and malformed data
   are recorded on the job and shown with their real reason.
6. **Tools are not bundled.** Local tools are detected, version-checked and
   called through an adapter; installing one is always the user's decision.

## Adapter contract (implemented in Phase 2)

Each provider is an independent adapter: a subclass of `IntelligenceProvider`
in `src/omniosint/providers/`. Nothing else calls a provider API; the
collection worker asks the provider manager to run one capability.

```python
class IntelligenceProvider(ABC):
    metadata: ClassVar[ProviderMetadata]   # id, category, version, capabilities,
                                           # rate limit, credential names, terms

    async def collect(self, indicator: Indicator,
                      context: CollectionContext) -> RawResult: ...
    def normalize(self, indicator: Indicator, capability: Capability,
                  raw: RawResult) -> list[Observation]: ...
    async def health_check(self, context: CollectionContext) -> HealthResult: ...
    async def get_quota(self, context: CollectionContext) -> Quota | None: ...
    async def close(self) -> None: ...
```

* A `Capability` declares the indicator types it accepts, its operation
  (`lookup` is passive; `discovery` and `assessment` contact the target and are
  active), its cost (free, credits per call, or unknown), how long its results
  may be reused, its timeout and its page and result limits.
* `collect` returns the raw responses, page by page, exactly as received.
  `normalize` turns them into `Observation`s: one statement about one entity,
  with attributes, mentioned entities (candidate relationships, never confirmed
  links), the provider's own values kept unmodified in `original`, and the
  observation time when the provider gives one.
* Failures are raised as typed errors (`ProviderTimeout`,
  `ProviderRateLimited`, `ProviderQuotaExceeded`, `ProviderAuthFailed`,
  `ProviderMalformedResponse`, `ProviderUnavailable`, ...). Each says whether
  a retry can help, and its real message is what the job history shows.
* `CollectionContext` carries the HTTP client, the credentials (never logged),
  the options, the page and result caps, a progress callback and a
  cancellation check.

What the framework supplies around every call, so adapters stay small:

| Concern | Supplied by the framework |
|---|---|
| HTTP client | `SafeHttpClient`: http and https only, no credentials in URLs, response size cap, timeouts, no proxy settings from the environment. Every address a name resolves to is checked against the destination policy (no loopback, private, link-local, multicast or other special-use ranges) and the connection goes to the checked address, so DNS rebinding cannot redirect it. Redirects are checked again |
| Rate limiting | Token bucket per provider; shared through Redis (one Lua script) when Redis is configured, per process otherwise. A call waits at most `collection.rate_limit_max_wait_seconds`, then fails as rate limited |
| Timeouts | Each call is bounded by its capability's timeout |
| Circuit breaker | Repeated failures pause a provider for a while; calls fail fast as unavailable instead of piling up |
| Retry | Exponential backoff with jitter, for retryable errors only, up to `collection.max_attempts` |
| Pagination | Bounded by the capability's page and result limits; a truncated result says so |
| Cache | A fresh earlier result for the same provider, capability, indicator and options is reused instead of called again; "ignore cached results" forces a call |
| Query deduplication | Identical calls in flight are joined: one request, one result |
| Validation | Observations are validated against the schema; a response that cannot be normalised fails the job as malformed and its raw response is kept for inspection |
| Usage | Requests, failures, cache hits and credits recorded per provider, capability and day |
| Credentials | Read from the protected secret store by name; never returned by the API or written to logs |
| Evidence | Raw response stored once, content-addressed and encrypted; each observation becomes an evidence row linked to its source, job, raw response and transformation history |

## Execution strategy (implemented in Phase 2)

* The plan lists every source that could serve the indicator, with its status
  and the reason: will run, cached result, needs approval, blocked by the scope
  manager, not chosen (paid while free comes first), not configured, planned or
  excluded. Nothing runs until the analyst runs the plan.
* Strategies: free first (default) or include paid. The API and CLI can also
  restrict a plan to chosen providers. Order follows provider priority.
* What is cached and fresh is reused rather than fetched again.
* Anything active waits for approval, always, and only inside a recorded scope
  that covers the target. Paid calls wait for approval above
  `collection.approval_credit_threshold`.
* Jobs run in the worker, up to `collection.max_concurrent_jobs` at a time.

## The simulated provider

`simulated` exists to exercise the whole pipeline without contacting anything.
It is **off by default** (`collection.enable_simulated_provider`) and:

* contacts nothing: its "responses" are generated from a hash of the indicator,
  using only documentation ranges (`192.0.2.0/24`, `*.simulated.example`), so
  they cannot be mistaken for real infrastructure;
* is marked simulated by its registration, not by its own output: evidence,
  entities, requests and jobs it touches carry `is_simulated`, the interface
  labels them, and the dashboard counts them separately from real records;
* offers a passive lookup, a paid lookup (declared as one simulated credit, to
  exercise approvals; nothing is charged) and an active probe (declared active,
  so it needs a scope and an approval, although it contacts nothing);
* can be told to fail for testing, with the `simulate` option: `timeout`,
  `unavailable`, `rate_limited`, `quota`, `auth`, `malformed`, `empty`,
  `partial`, `flaky` or `slow`.

## Testing

* The framework (Phase 2) is tested with the simulated provider for valid,
  empty and partial results, authentication failure, quota exhaustion, rate
  limiting, timeouts, outages, malformed data, retries, circuit breaking,
  cache reuse, joined calls, cancellation and lost workers; and the HTTP
  client against DNS rebinding, redirects to internal addresses, oversized
  responses and credentials in URLs.
* Real adapters (Phase 4 onward) are tested against **recorded real answers**
  ("cassettes", `tests/fixtures/providers/*.json`), made by
  `scripts/dev/record_fixtures.py` from the live services through the same
  guarded HTTP client. `tests/replay.py` serves them back; a request nobody
  recorded fails the test, so an adapter cannot quietly start calling
  something new. DNS goes through DNS over HTTPS so it can be recorded, and is
  matched by the question asked. Individuals' names and contact details in
  registry answers are replaced before a cassette is written.
* The cassettes cover found, not found, error and edge answers (null MX,
  NXDOMAIN, an unregistered domain, a registrar referral, crt.sh under load,
  rate limits, an opted-out Mastodon account), and the integration tests run
  the whole pipeline (API, plan, queue, worker, adapters, evidence, profiles)
  on them. No routine test calls a live service.
* Large recordings are trimmed and say so in the cassette (`trimmed`): the
  KEV catalogue keeps five entries including the one looked up, and OTX keeps
  the twenty most recent pulses without the fields the adapter does not read.
* Keyed adapters without an account to record from (Phase 5: Shodan, Censys,
  FOFA, ZoomEye, Netlas, ONYPHE; Phase 6: VirusTotal, AbuseIPDB, GreyNoise,
  URLhaus, ThreatFox, MalwareBazaar) are tested against **answers constructed from
  the documentation** (`tests/documented.py`). Each follows the provider's
  documented response shape and field names and is about documentation
  addresses (RFC 5737) and reserved names (RFC 2606). These tests show that
  the adapter reads what the documentation describes, handles the documented
  errors and never keeps a key. They do not show what the service really
  returns.
* **Live tests** (`tests/live/`) are opt-in. They run only with
  `OMNIOSINT_LIVE_TESTS=1`, and each keyed provider also needs its key in an
  environment variable (`OMNIOSINT_LIVE_SHODAN_KEY` and so on). They run the
  health check and one lookup of 8.8.8.8, and check that no key is kept. A
  keyed adapter is marked `verified_live` only after its live test passes.
  InternetDB's passes without a key; so do OTX, NVD, CISA KEV, EPSS, CWE, OSV
  and GreyNoise's keyless lookup (`tests/live/test_live_phase6.py`, which also
  takes `OMNIOSINT_LIVE_VIRUSTOTAL_KEY`, `OMNIOSINT_LIVE_ABUSEIPDB_KEY`,
  `OMNIOSINT_LIVE_GREYNOISE_KEY` and `OMNIOSINT_LIVE_ABUSECH_KEY`).
* `verified_live` is in each adapter's metadata, in `GET /api/v1/providers/adapters`
  and in the module list. The interface shows "Not verified live" next to
  every adapter without it.

## Status texts

| Situation | Text shown |
|---|---|
| Adapter not written | Planned — integration not yet implemented. |
| Adapter exists, no credentials | Not configured — API credentials required. |
| Adapter configured but failing | The actual failure reason, where safe to show |

## Catalogue

Generated from `config/providers.yaml` by `scripts/dev/gen_docs.py`. Do not edit
the table by hand. Access notes describe publicly documented terms as understood
when the file was written; each entry is re-verified against official
documentation when its adapter is built.

<!-- BEGIN GENERATED: provider-catalogue -->
93 entries: 53 available, 34 planned, 6 excluded.

### Internet asset intelligence

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Shodan](https://developer.shodan.io/api) | Limited free tier | api key | 5 | Available | Host lookups (with history) and the domain DNS lookup (1 query credit per page). Plan and remaining credits are read from /api-info by the health check. Built from the documentation; not verified against the live service. |
| [Shodan InternetDB](https://internetdb.shodan.io/) | Free | none | 5 | Available | Keyless per-IP summary (ports, hostnames, CPE identifiers, tags, vulnerability identifiers), updated weekly. Free for non-commercial use. Shodan's own data, so it never confirms Shodan. Verified against the live service. |
| [Censys](https://docs.censys.com/) | Limited free tier | token | 5 | Available | Censys Platform API (personal access token; organisation ID for paid organisations). The legacy Search API v2 is not used. Host lookups cost 1 credit; Free accounts get 100 a month. Built from the documentation; not verified against the live service. |
| [FOFA](https://en.fofa.info/api) | Paid | api key | 5 | Available | Search by ip= and domain= through /search/all; result fields and volumes depend on membership and points. Built from FOFA's official clients and API page (its documentation pages need a browser); not verified against the live service. |
| [ZoomEye](https://www.zoomeye.ai/doc) | Limited free tier | api key | 5 | Available | ZoomEye API v2 (api.zoomeye.ai, API-KEY header); queries use points. Built from the v2 reference; not verified against the live service. |
| [Netlas](https://docs.netlas.io/) | Limited free tier | api key | 5 | Available | Host summaries for IPv4 addresses (1 Search Coin each). Daily request allowance depends on the plan. Built from the documentation; not verified against the live service. |
| [ONYPHE](https://search.onyphe.io/docs/) | Limited free tier | api key | 5 | Available | 30-day summaries of an address or a domain; categories and result counts depend on the licence. Built from the documentation; not verified against the live service. |

### Threat intelligence

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [VirusTotal](https://docs.virustotal.com/reference/overview) | Limited free tier | api key | 6 | Available | Lookups of addresses, domains, URLs and file hashes; nothing is ever submitted or uploaded. The public API allows 500 requests a day and 4 a minute and is for non-commercial use. Built from the documentation; not verified against the live service. |
| [AbuseIPDB](https://docs.abuseipdb.com/) | Limited free tier | api key | 6 | Available | Abuse reports about an address over 90 days; 1,000 checks a day on the Standard plan. Built from the documentation; not verified against the live service. |
| [GreyNoise](https://docs.greynoise.io/) | Limited free tier | api key | 6 | Available | Community API: whether an address was seen scanning the internet or is a known business service. Works without a key for a few lookups a day. Only the keyless "not observed" answer has been checked against the live service; answers for scanners and known services, and use with a key, are built from the documentation. |
| [AlienVault OTX](https://otx.alienvault.com/api) | Free | api key | 6 | Available | Community pulses that mention an indicator. Lookups work without a key (verified); a free key can be added. Pulses include benign infrastructure, so a count is context, not a verdict. |
| [URLhaus (abuse.ch)](https://urlhaus-api.abuse.ch/) | Free, key required | api key | 6 | Available | Malware distribution URLs by URL or host. Needs the shared abuse.ch Auth- Key; non-commercial use only. Built from the documentation; not verified against the live service. |
| [ThreatFox (abuse.ch)](https://threatfox.abuse.ch/api/) | Free, key required | api key | 6 | Available | Indicators of compromise by address, domain, URL or hash; entries expire after six months. Needs the shared abuse.ch Auth-Key; non-commercial use only. Built from the documentation; not verified against the live service. |
| [MalwareBazaar (abuse.ch)](https://bazaar.abuse.ch/api/) | Free, key required | api key | 6 | Available | Sample metadata by hash only. Samples are never downloaded or executed. Needs the shared abuse.ch Auth-Key; non-commercial use only. Built from the documentation; not verified against the live service. |
| [Spamhaus](https://docs.spamhaus.com/) | Limited free tier | api key | 11 | Planned | Blocklist lookups need a registered query key; the intelligence API is a paid product. |
| [Cisco Talos](https://talosintelligence.com/) | No official API | none | 6 | Excluded | No official public API for reputation lookups. Not integrated unless licensed access is supplied; the website is not scraped. |
| [MISP](https://www.misp-project.org/documentation/) | Your own instance | api key | 13 | Planned | Connects to an instance the user operates or is authorised to use. |
| [OpenCTI](https://docs.opencti.io/) | Your own instance | token | 13 | Planned | Connects to an instance the user operates or is authorised to use. |

### DNS and domains

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [DNS resolution](https://www.dnspython.org/) | Free | none | 4 | Available | Standard lookups through the system's resolvers, configured resolvers, or a DNS-over-HTTPS service (setting dns.doh_url). The names looked up are sent to the resolver in use. |
| [RDAP and WHOIS](https://about.rdap.org/) | Free | none | 4 | Available | Registries rate-limit and many redact registrant data. Results are whatever the registry publishes. |
| [crt.sh](https://crt.sh/) | Free | none | 4 | Available | Community service with no availability guarantee; often slow. Queried sparingly and cached. |
| [Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) | Limited free tier | api key | 4 | Available | Limited unauthenticated use; an optional key (secret certspotter.api_key) raises limits. Searches of very large domains can time out upstream. |
| [SecurityTrails](https://docs.securitytrails.com/) | Limited free tier | api key | 11 | Planned | Small monthly free allowance; historical DNS depends on the plan. |
| [DNSDumpster](https://dnsdumpster.com/developer/) | Limited free tier | api key | 8 | Planned | Official API with a key; the free tier is rate-limited. |
| [ViewDNS.info](https://viewdns.info/api/) | Limited free tier | api key | 8 | Planned | Small free allowance. |
| [WhoisXML API](https://www.whoisxmlapi.com/) | Limited free tier | api key | 11 | Planned | Trial credits, then paid. |
| [RapidDNS](https://rapiddns.io/) | No official API | none | 8 | Excluded | No documented official API. Excluded unless official programmatic access is offered; the website is not scraped. |
| [DNSlytics](https://dnslytics.com/) | Paid | api key | 8 | Planned | Paid API. |
| [Lookalike domains](https://www.rfc-editor.org/rfc/rfc1035) | Free | none | 11 | Available | Names generated to look like a domain (typing errors, lookalike letters, other suffixes), checked in DNS through the configured resolver. A name that exists was registered by someone; DNS does not say who. |

### Web intelligence

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [urlscan.io](https://urlscan.io/docs/api/) | Limited free tier | api key | 11 | Planned | Searching existing scans is passive. Submitting a URL is an active operation that discloses the target to a third party and needs approval. |
| [Wayback Machine](https://archive.org/help/wayback_api.php) | Free | none | 4 | Available | Availability API: the earliest and the latest capture of a site. Full capture history (CDX) belongs to historical intelligence (Phase 11). |
| [Common Crawl](https://commoncrawl.org/) | Free | none | 9 | Planned | Index server is heavily rate-limited. |
| [BuiltWith](https://api.builtwith.com/) | Limited free tier | api key | 8 | Planned | The free API returns only summary counts; detail is paid. |
| [Wappalyzer](https://www.wappalyzer.com/api/) | Paid | api key | 8 | Planned | Paid API. |
| [PublicWWW](https://publicwww.com/) | Paid | api key | 9 | Planned | Paid API. |

### Public code

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [GitHub](https://docs.github.com/en/rest) | Free, key required | token | 4 | Available | Account lookups through the public users API since Phase 4 (60 an hour without a token; the secret github.token raises it). Repository and code intelligence arrive in Phase 6. |
| [GitLab](https://docs.gitlab.com/api/rest/) | Free, key required | token | 4 | Available | Account lookups on gitlab.com through the public users API since Phase 4. Repository intelligence, and self-managed instances, in Phase 6. |
| [grep.app](https://grep.app/) | No official API | none | 6 | Excluded | No documented, stable public API. Excluded until one is documented. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Tool you install | none | 12 | Planned | MIT licence. Run only on authorised repositories or supplied material. Findings are redacted; secrets are never used. |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Tool you install | none | 12 | Planned | AGPL-3.0 licence, so it is never bundled. Verification against live services is disabled: a detected secret is never sent anywhere. |
| [Codeberg](https://codeberg.org/api/swagger) | Free | none | 4 | Available | Public Forgejo API of codeberg.org, run by a non-profit association. Account lookups only; asked gently. |

### Vulnerability and software

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [NVD](https://nvd.nist.gov/developers) | Free | api key | 6 | Available | CVE records: description, CVSS scores by source, weaknesses, affected products (CPE) and references. A free key is optional and raises the limit from 5 to 50 requests in 30 seconds. |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Free | none | 6 | Available | The catalogue is downloaded as one JSON feed and kept for six hours. Absence from the catalogue does not mean a vulnerability is not exploited. |
| [FIRST EPSS](https://api.first.org/epss/) | Free | none | 6 | Available | Probability of exploitation activity in the next 30 days, from a model; not a statement that any system is exploitable. |
| [MITRE CWE](https://cwe.mitre.org/) | Free | none | 6 | Available | Weakness names and descriptions from the MITRE CWE API, for the weaknesses NVD assigns to a CVE. |
| [OSV](https://google.github.io/osv.dev/) | Free | none | 6 | Available | Vulnerability records by identifier, by package version and in batches for SBOM components (package URLs). |
| [GitHub Advisory Database](https://docs.github.com/en/rest/security-advisories/global-advisories) | Free, key required | token | 12 | Planned | Uses the GitHub credential. |
| [Package registries (PyPI, npm and others)](https://docs.pypi.org/api/json/) | Free | none | 12 | Planned | Public package metadata; each registry is a separate small adapter. |

### Network and IP data

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [RIPEstat](https://stat.ripe.net/docs/data-api/ripestat-data-api) | Free | none | 4 | Available | Routing, prefix and ASN data, and approximate network location from MaxMind GeoLite2 as published by RIPEstat (an estimate, often only the country). |
| BGPView | Free | none | 4 | Excluded | The public service did not respond when this catalogue was written and appears to have been discontinued. RIPEstat covers the same routing data. Re-checked if the service returns. |
| [IPinfo](https://ipinfo.io/developers) | Limited free tier | token | 9 | Planned | Free tier is country and ASN level; finer data is paid. |
| [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) | Free, key required | account | 9 | Planned | Local database downloaded with a free account. Licence requires keeping it current. Locations are estimates, never addresses. |

### Cloud infrastructure

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [AWS IP address ranges](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html) | Free | none | 8 | Available | ip-ranges.json, published by Amazon Web Services; downloaded once every six hours and matched locally. Lists the service and region. |
| [Google Cloud IP address ranges](https://cloud.google.com/compute/docs/faq#find_ip_range) | Free | none | 8 | Available | cloud.json, the ranges Google Cloud customers' resources use (not every Google address). |
| [Oracle Cloud IP address ranges](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm) | Free | none | 8 | Available | public_ip_ranges.json, by region and tag. |
| [Cloudflare IP address ranges](https://www.cloudflare.com/ips/) | Free | none | 8 | Available | The ips-v4 and ips-v6 lists. A Cloudflare address usually fronts a site served from elsewhere. |
| [Fastly IP address ranges](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/) | Free | none | 8 | Available | The public IP list, without authentication. |
| [DigitalOcean geofeed](https://docs.digitalocean.com/platform/) | Free | none | 8 | Available | DigitalOcean's RFC 8805 geofeed: its ranges with the country and city where each is used. |
| [Microsoft Azure service tags](https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview) | Free | none | 12 | Planned | Azure publishes its ranges as a weekly file whose address changes each week and is found only through a download page, or through an authenticated API. Deferred to Phase 12 (ADR-042). |

### Geospatial

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [OpenStreetMap Nominatim](https://nominatim.org/release-docs/latest/api/Overview/) | Free | none | 9 | Available | The public instance has a strict usage policy (low request rate, identifying user agent, no bulk use). Heavy use needs a self-hosted or commercial instance. |
| [Map tiles (configurable source)](https://operations.osmfoundation.org/policies/tiles/) | Free | none | 9 | Planned | The tile source is a setting. The public OpenStreetMap tile servers are not meant for heavy application use; attribution is always required. |

### Corporate records

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [OpenCorporates](https://api.opencorporates.com/) | Paid | api key | 9 | Planned | Paid, with free access by application for qualifying open-data use. |
| [UK Companies House](https://developer.company-information.service.gov.uk/) | Free, key required | api key | 9 | Available | UK companies by name, with a free API key. Officers and persons with significant control are never fetched. Built from the documentation; not verified live. |
| [SEC EDGAR](https://www.sec.gov/search-filings/edgar-application-programming-interfaces) | Free | none | 12 | Planned | The SEC asks every client to declare a contact e-mail address in its User-Agent. OmniOSINT sends no personal details, so this waits for an administrator-set contact setting. |
| [GLEIF LEI](https://www.gleif.org/en/lei-data/gleif-api) | Free | none | 9 | Available | Legal entity identifiers and the parents entities report to GLEIF. CC0 data. Sole proprietors' addresses are not kept. |

### Research

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Crossref](https://www.crossref.org/documentation/retrieve-metadata/rest-api/) | Free | none | 9 | Available | Registered metadata of works by DOI. The public pool is used: no contact address is sent. |
| [OpenAlex](https://docs.openalex.org/) | Free | none | 9 | Available | Works by DOI and author records by ORCID iD. Author records come from OpenAlex's own disambiguation and can merge different people. |
| [ORCID](https://info.orcid.org/documentation/features/public-api/) | Free | none | 9 | Available | Researchers' public records, read anonymously through the public API. E-mail and postal addresses are not kept. |
| [Semantic Scholar](https://www.semanticscholar.org/product/api) | Free, key required | api key | 9 | Planned | A key is recommended; the shared pool is heavily limited. |

### Phone

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [libphonenumber](https://github.com/google/libphonenumber) | Built in (offline) | none | 4 | Available | Offline validation, region and number type. Carrier data reflects the original allocation of a number range, not the current operator, and never identifies a subscriber. |
| [Authorised carrier lookup](https://www.twilio.com/docs/lookup) | Paid | api key | 9 | Planned | Line type and current carrier from a commercial lookup service (Twilio Lookup is the reference adapter). Paid per query. No subscriber identity. |

### Email

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Have I Been Pwned](https://haveibeenpwned.com/API/v3) | Paid | api key | 11 | Planned | Breached-account search needs a paid key. Domain search needs verified control of the domain. Passwords are never handled. |
| [EmailRep](https://emailrep.io/) | Free, key required | api key | 11 | Planned | Keys are issued on request; availability to be confirmed. |

### Username

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Hacker News](https://github.com/HackerNews/API) | Free | none | 4 | Available | Official read-only API. Usernames are case-sensitive. |
| [Keybase](https://keybase.io/docs/api/1.0/call/user/lookup) | Free | none | 4 | Available | Public lookup API. Lists the accounts a Keybase user signed as their own: claims by the account holder, checked by Keybase when made. |
| [Bluesky](https://docs.bsky.app/docs/api/app-bsky-actor-get-profile) | Free | none | 4 | Available | Public AppView API. Checks the handle <username>.bsky.social only; handles on custom domains are not found this way. |
| [mastodon.social](https://docs.joinmastodon.org/methods/accounts/#lookup) | Free | none | 4 | Available | Official API of the mastodon.social server only; Mastodon is federated and other servers are not checked. Accounts that ask not to be indexed are recorded without their profile details. |
| [DEV](https://developers.forem.com/api/v1) | Free | none | 9 | Available | Public Forem API of dev.to. Links to other accounts on a profile are the holder's own claims, not verified by DEV. |
| [Sherlock](https://github.com/sherlock-project/sherlock) | Tool you install | none | 9 | Excluded | MIT licence, but most of its checks fetch profile pages instead of official APIs, which many sites' terms forbid. OmniOSINT checks usernames only through official APIs. |
| [Maigret](https://github.com/soxoj/maigret) | Tool you install | none | 9 | Excluded | MIT licence; excluded for the same reason as Sherlock: it fetches profile pages instead of using official APIs. |

### Social and news

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| Official social platform APIs | Limited free tier | token | 9 | Planned | Each platform is evaluated separately and gets its own adapter. Many are paid or restricted. Nothing behind a login or privacy setting is collected. |
| [GDELT](https://www.gdeltproject.org/) | Free | none | 9 | Available | News articles that mention an organisation's name, over the last three months. One request every ten seconds; article text is not fetched. Built from the documentation; not verified against the live service. |
| [Public RSS and Atom feeds](https://www.rfc-editor.org/rfc/rfc4287) | Free | none | 11 | Available | Feeds the user names, in RSS 2.0, RSS 1.0 or Atom; watched on a schedule by monitoring. Only the feed is read, never the pages it links to. RSS 2.0 was read from a live feed; Atom and RSS 1.0 were tested with constructed feeds only. |
| Licensed web search API | Paid | api key | 9 | Planned | Provider to be selected when the first module needs it. Search engines are used only through a licensed API, never by scraping result pages. |

### Authorised network discovery tools

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Nmap](https://nmap.org/book/man.html) | Tool you install | none | 8 | Available | Nmap Public Source License; installed by the user, never bundled or installed by OmniOSINT. Host discovery and TCP connect scans with a fixed argument list (no scripts, OS detection or UDP), only inside an approved discovery scope, after approval, on the ports the scope permits. |
| [arp-scan](https://github.com/royhills/arp-scan) | Tool you install | none | 12 | Planned | GPL-3.0. Local network only, inside an approved scope. |
| [Netdiscover](https://github.com/netdiscover-scanner/netdiscover) | Tool you install | none | 12 | Planned | GPL-3.0. Local network only, inside an approved scope. |
| [SNMP (read-only)](https://www.rfc-editor.org/rfc/rfc3416) | Tool you install | api key | 8 | Available | Built-in read-only SNMPv2c client (GETBULK only) for devices the user administers, with the community they store. Reads the system group, interfaces, addresses, ARP, LLDP-MIB and the CDP cache; never sysContact. SNMPv3 is not supported. LLDP and CDP neighbour tables exported from devices (lldpd JSON, Cisco text) are imported on the Network Topology page rather than collected. |
| Traceroute | Tool you install | none | 12 | Planned | A hop is an observation of a path, not proof of a physical connection. |
| [Wireshark (tshark)](https://www.wireshark.org/docs/) | Tool you install | none | 12 | Planned | GPL-2.0. Reads captures the user supplies. |
| [Zeek](https://docs.zeek.org/) | Tool you install | none | 12 | Planned | BSD licence. Imports logs the user supplies. |

### AI models

| Provider | Access | Auth | Phase | Status | Notes |
|---|---|---|---|---|---|
| [Claude (Anthropic API)](https://platform.claude.com/docs/en/api/overview) | Paid | api key | 10 | Available | Through Anthropic's official Python SDK; the model, effort and prices are settings (ai.cloud, ai.pricing). Never built in local-only mode (the default); also needs a stored key and the case owner's consent, checked before every request. Claude Opus 5.6 requires 30-day data retention. Tested against a mock transport only, not a live model. |
| [Local model (OpenAI-compatible server)](https://docs.ollama.com/api/openai-compatibility) | Your own instance | none | 10 | Available | Any server with an OpenAI-compatible chat API (Ollama, llama.cpp, LM Studio). Only addresses in ai.local.allowed_networks are contacted, and public networks cannot be listed. Tested against a stub server on loopback, not a live model; tool use depends on the model. |
<!-- END GENERATED: provider-catalogue -->
