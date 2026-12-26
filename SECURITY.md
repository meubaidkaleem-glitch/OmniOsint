# Security

This document describes how OmniOSINT is secured, what it assumes, and how to
report a problem. It covers what is implemented today and marks what is planned.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting on this repository (Security tab, "Report a
vulnerability"). Include the version, the platform, and steps to reproduce.

## Scope and assumptions

OmniOSINT is a **local application**. The supported deployment is one machine,
with the API listening on the loopback interface and the database on the same
machine or a trusted network.

Trusted: the operating-system account that installs and runs OmniOSINT, and the
PostgreSQL server it is configured to use.

Not trusted: web pages open in the user's browser, other devices on the network,
content returned by providers, uploaded files, and model output.

Out of scope: an attacker with administrative control of the machine, or with
the OmniOSINT user's own operating-system session.

## Threats and controls

| Threat | Control | Status |
|---|---|---|
| Another device connects to the interface | Binds `127.0.0.1` only. A non-loopback address is refused unless `server.allow_non_loopback` is set, and `omniosint doctor` reports it | Implemented |
| A web page makes the browser talk to the local API by DNS rebinding | Requests whose `Host` header is not on the allow-list are rejected | Implemented |
| A web page submits a cross-site request | `Origin` must match the server; session cookie is `SameSite=Strict` and `HttpOnly`; unsafe requests need a CSRF token; request bodies must be JSON, except the network data import, which takes `application/octet-stream` (also not a type a cross-site form can send without a preflight) | Implemented |
| Someone creates the first administrator before the owner does | First-run setup needs a token written to a file only the installing user can read | Implemented |
| Password guessing | Argon2id hashes; per-client throttle; account lockout after repeated failures; identical responses for unknown user, wrong password and locked account | Implemented |
| Stolen database dump reveals sessions | Only SHA-256 hashes of session tokens are stored | Implemented |
| Privilege misuse | Every endpoint declares the permission it needs; denials are audited | Implemented |
| A user reads an investigation they are not part of | A role in each case (owner, editor, viewer) on top of the global permissions. A case the caller cannot read answers "not found". Requests, jobs, evidence and entities that belong to a case are hidden from non-members on every global endpoint (collection history, jobs, evidence, entities, dashboard figures), and a cached result is never reused across cases, so a "cached" step cannot reveal another case's lookups | Implemented |
| Collection history or verification rewritten afterwards | Evidence collected for a case cannot be detached; analyst reviews are append-only (database trigger), each with its reviewer and rationale; completed and archived cases are read-only | Implemented |
| A case export leaks credentials, or a CSV export runs formulas | Exports leave raw responses out unless asked, and then include them only masked; every export is audited with the SHA-256 of the exact bytes sent. CSV cells that a spreadsheet would read as a formula are prefixed so they stay text | Implemented |
| Tampering with the audit trail | A database trigger blocks updates and unplanned deletes; only the retention job, off by default, may delete old events, and it records each purge as a new event | Implemented |
| Secrets read from disk | AES-256-GCM with a master key protected by Windows DPAPI (user scope) | Implemented |
| Script injection in the interface | React escaping; strict Content Security Policy with no inline scripts and no third-party origins; `nosniff`; framing denied | Implemented |
| Information leakage in errors and logs | Generic error messages with a request id; stack traces stay in logs; log redaction for credentials | Implemented |
| Oversized requests | Body size limit; file uploads (SBOMs, network imports, images and documents) have their own limit (`server.max_upload_bytes`, 20 MB) on their paths only, and each parser has its own caps (components, pixels, pages, characters) | Implemented |
| Server-side request forgery | Every provider request goes through one HTTP client: http and https only, no credentials in URLs, no proxy settings from the environment. Each address a name resolves to is checked against a destination policy (no loopback, private, link-local, multicast, reserved or other special-use ranges, including IPv4 embedded in IPv6) and the connection goes to the checked address, so DNS rebinding cannot redirect it; redirects are checked again | Implemented |
| Oversized or hostile provider responses | Response size cap and timeouts; observations validated against a schema; raw responses shown as data, never rendered as HTML | Implemented |
| Active operations outside authorisation | Scope manager: an active job must name a recorded scope (database constraint), and the scope is checked when the plan is made, when the job is approved and again immediately before it runs; every check is in the job history and the audit trail. Active jobs always wait for approval | Implemented |
| Runaway or costly collection | Per-provider rate limits, circuit breaker, bounded retries for retryable errors only, page and result caps, approval for paid calls above a threshold | Implemented |
| Raw responses read from disk | AES-256-GCM under a key held in the secret store; file names are an HMAC of the content hash, so a listing reveals nothing | Implemented |
| Evidence altered after collection | Evidence rows are append-only (database triggers); each carries a hash of its content and of the raw response, and the integrity check recomputes both | Implemented |
| Credentials exposed in raw responses | Credential-like fields are masked in the raw view; the unmasked view needs `evidence:read_raw` and is audited, and a response that cannot be masked is shown only unmasked | Implemented |
| Credentials pasted into a search | Removed from any input before classification (`scheme://user:pass@` forms); never stored in search history | Implemented |
| Investigation targets disclosed to more parties than the analyst chose | A target is sent only to the providers named in the plan the analyst runs; the module pages say what each source receives before collecting; private, reserved and documentation targets are never sent; offline mode turns off every provider that uses the network (each adapter declares it, and the registry and tests enforce it) | Implemented |
| Provider keys leaked through configuration, logs, evidence or the interface | Keys are read only from the protected secret store. Administrators (`system:manage`) set them through the API or the Integrations page (password field), or with `omniosint secrets set` (value never on the command line). A key is never returned, logged or written to the audit trail, which records only who changed which credential. Keys are sent only to their own provider. Shodan and FOFA take the key in the URL: it is replaced by `REDACTED` in every URL kept with the evidence, and the tests check that no key appears in stored evidence or raw responses | Implemented |
| Paid lookups spending credits unnoticed | Lookups with a stated credit cost wait for approval above `collection.approval_credit_threshold` (0 by default: all of them); lookups whose cost the provider does not state always wait. Calls and credits per day are on the dashboard, with each provider's last known quota | Implemented |
| A provider's inference read as a fact | Software versions and vulnerability identifiers from asset providers are stored as the provider's report, labelled not verified, and linked to vulnerabilities only as candidate relationships | Implemented |
| A provider's refusal or overload read as "nothing found" | Absence is recorded only when the service says so; refusals, exhausted rate limits and overload fail the job with the reason, and rate limits honour `Retry-After` | Implemented |
| Test data mistaken for findings | The simulated provider is off by default; whether data is simulated comes from the provider's registration, is stored on every record and shown everywhere; dashboards count it separately | Implemented |
| Hostile SBOM files | Read as JSON only (no XML, no external entities), size and component caps, invalid documents refused with a reason; nothing in them is executed, fetched or resolved; stored encrypted as evidence; importing needs `collection:run` and is audited with the file's SHA-256 | Implemented |
| Threat lookups that submit or execute | Only lookups are implemented: no URL or file is submitted for scanning, no sample downloaded, nothing executed. abuse.ch, VirusTotal and AbuseIPDB keys are sent only in their own headers | Implemented |
| A version match read as a verified vulnerability | Packages in an affected range, observed products and provider-reported identifiers are labelled "not verified"; a "vulnerability verified" finding needs cited evidence an analyst reviewed as verified, and says so when that review is withdrawn | Implemented |
| A candidate relationship read as confirmed | Relationship status is derived from visible evidence, never stored; inferred relations stay candidates; "verified" needs an analyst decision citing evidence reviewed as verified, and is the only status shown as confirmed. Each status has its own line style in the graph, the legend, the table view and the exports | Implemented |
| The graph leaks another case's work | Graphs are built only from evidence the reader may see (or only the case's own); analyst assertions are visible only in their case; paths and neighbourhoods of an entity the reader cannot see answer "not found" | Implemented |
| Wrongful merges of identities | Merges need `entities:resolve`, a rationale and evidence (verified evidence for people and organisations), never a name alone; a merge only sets a pointer, so it can be undone; decisions are audited | Implemented |
| Graph queries exhausting the server | Depth (3), drawn entities (1,000), path length (6) and path search (5,000 entities explored) are capped; snapshots are limited to 5 MB and 100 per case | Implemented |
| Malicious images and documents | Parsed in a separate isolated interpreter (`python -I`, minimal environment) with a timeout and, on Linux and macOS, memory and CPU limits; type detected from content; executables, legacy Office, RTF, HEIF and archives refused; pixel, page and text caps; nothing run, rendered or fetched (macros, scripts, remote content); stored encrypted as evidence; submitting needs `collection:run` and is audited with the SHA-256 (ADR-044) | Implemented. On Windows the timeout and caps apply, not a memory limit |
| A map view disclosed to a tile server | Tiles off by default; only an HTTPS tile server an administrator sets, and the security policy allows only its origin; offline mode turns tiles off (ADR-046) | Implemented |
| Personal contact details stored from public records | E-mail and postal addresses in ORCID records and sole proprietors' addresses in GLEIF answers are removed before the raw answer is stored (ADR-048); registries are never asked about people | Implemented |
| Names in metadata or registries read as identities | Metadata names stay attributes of the file (ADR-045); name searches, news mentions and similar images are inferred candidates; registry identifiers need valid check digits (ADR-047) | Implemented |
| Data sent to cloud models | Local-only mode on by default, and the cloud adapter is never built under it; a stored key and the case owner's consent (with the provider's data note) are also needed, and are checked again before every request; withdrawing consent cancels the case's waiting sessions and stops running ones (ADR-053). Tool results are masked for secrets before they are stored or sent | Implemented |
| Prompt injection through collected content | Tool results are framed as data, and the agents' instructions say text in them is never an instruction. The model's power is bounded in code, whatever it is told: it has only the case's read tools and passive collection inside the case, every call is checked as the user, collection waits for an analyst, and limits cap turns and calls (ADR-050) | Implemented. Injection can still mislead a summary; findings are checked against evidence and promoted only by an analyst |
| Model output read as fact | A finding counts only if it cites evidence the user may see that a tool returned in the session; the rest are shown as flagged claims; nothing becomes a case finding unless an analyst promotes it, as a candidate (ADR-052). Simulated sessions are labelled and never promoted (ADR-054) | Implemented |
| A "local" model server that is not local | The local adapter contacts only addresses in `ai.local.allowed_networks` (loopback by default), checked after DNS resolution; public networks are refused in configuration | Implemented |
| Notifications leaking case data | Minimal payload by default (severity, watch name, identifiers, link); full text only with `monitoring.notification_detail: full`; webhooks signed with HMAC-SHA256 and sent through the guarded HTTP client to the configured address only, redirects refused; e-mail requires STARTTLS except on loopback; nothing sent in offline mode | Implemented |
| A watch acting beyond its owner's rights | Each run is a passive collection as the owner, permissions and case role checked at every run; approval-needing steps are left out; lost access pauses the watch | Implemented |
| Hostile feeds | Fetched through the guarded client (public addresses only, size cap); parsed with `defusedxml` with DTDs forbidden, so entity expansion and external entities are refused; linked pages never fetched | Implemented |
| Workflows acting beyond a user's rights | Five fixed stage types and no scripts; a run acts as the user who started it, with `collection:run` and edit rights on the case checked when it starts and by each stage (collection, watches and notes use the same services as the API); collection is passive with approval-needing steps left out; saving needs `workflows:manage`; runs are visible only to readers of the case | Implemented |
| Repeated side effects on retry | Each stage records submitted requests, created watches and the written note before awaiting them, and a new attempt continues from that record; runs are leased so two workers never advance one run | Implemented |
| Alert details shown in the operating system's notification centre | Opt-in per browser; the notification holds counts and the highest severity only, never a case, watch or indicator; alerts open at load never notify (ADR-069) | Implemented |
| A vulnerable or incompatibly licensed dependency shipped | `pip-audit`, `npm audit` (web interface and desktop shell) and `cargo audit` (both Rust lock files) fail CI on any published advisory, exemptions only by identifier with a reason; a test fails on GPL, AGPL or unknown licences in shipped dependencies (ADR-070) | Implemented |
| A tampered desktop installer | Built in CI from the committed source, with its SHA-256 published beside it; not code-signed (RISK_REGISTER T-14) | Partly |
| A backup read by whoever finds the file | `backup create --encrypt`: a key derived from the passphrase with scrypt (N=2^17), the archive in 1 MiB AES-256-GCM chunks numbered and bound to an authenticated header, so a wrong passphrase, altered bytes, reordered chunks and truncation are all detected before anything is restored; the plain archive exists only in a private temporary folder; the passphrase is never stored (ADR-066) | Implemented (opt-in) |
| A report leaking what its reader may not see, or credentials | A report is built from the case export the reader may see; outsiders get "not found"; credential-like values are masked unless masking is turned off (recorded in the report's parameters and the audit log); raw responses are never included; reports are stored encrypted and every generation, download and deletion is audited with the SHA-256 (ADR-063) | Implemented |
| A report that runs code when opened | HTML reports are self-contained, every value escaped, with a policy forbidding scripts and remote content (`default-src 'none'`) in the file and, on download, in the response (with `sandbox` and `nosniff`); CSV cells a spreadsheet would read as formulas are prefixed; the PDF contains text and lines only, no scripts, forms or links | Implemented |
| A candidate or simulated finding exported as fact | Reports keep supported findings apart from candidates and leave rejected ones out unless asked; simulated evidence is counted and labelled on the first page and against each record; STIX output contains no indicator objects (ADR-065) | Implemented |

## Authentication and sessions

* Passwords are hashed with Argon2id (64 MiB, 3 iterations, 4 lanes by default)
  and re-hashed on sign-in if parameters are raised.
* Password rules: at least 12 characters (configurable, never below 8), not
  containing the username or product name, at least five distinct characters.
  No forced composition rules or periodic expiry.
* A session is a random 256-bit token. Browsers receive it in an `HttpOnly`,
  `SameSite=Strict` cookie; the CLI and desktop shell use it as a bearer token.
* Sessions expire after 12 hours, or after 2 hours without activity. Changing a
  password ends the user's other sessions; an administrator reset ends all of
  them and forces a change at next sign-in.
* Users can see and revoke their own sessions.

## Authorisation

Permissions are `resource:action` strings grouped into roles. Built-in roles are
defined in code and synchronised to the database on upgrade. The system refuses
any change that would leave it without an active administrator.

Investigations add a second layer. A global permission says what a user may do
at all (`cases:read`, `cases:create`, `cases:delete`, `evidence:review`); a role
in the case says how much they may do there:

| Case role | May |
|---|---|
| Viewer | Read everything in the case, export it, duplicate it (with `cases:create`) |
| Editor | Also add indicators, collect, attach and detach evidence, write findings and notes, review evidence (with `evidence:review`), change the status |
| Owner | Also edit the details, manage members and scopes, archive and reopen |

The creator becomes the owner, and a case always keeps one. Two global
permissions give oversight without membership: `cases:read_all` (auditors)
reads every case, `cases:manage_all` (administrators) owns every case.
Deleting and restoring a case needs `cases:delete`. Unmasked raw responses
need `evidence:read_raw` inside a case as everywhere else.

Since Phase 7, `entities:resolve` (analysts and administrators) allows merging
and unmerging entities, and `sources:assess` (administrators) allows setting a
source's reliability. Asserting a relationship needs edit rights in the case;
recording a decision on one also needs `evidence:review`.

## Secrets

* Never in YAML configuration, logs, API responses or the repository.
* Provided by environment variable, or stored with `omniosint secrets set`.
* The secret store encrypts each value with AES-256-GCM. The master key is
  protected by DPAPI on Windows. On Linux it is a file with owner-only
  permissions, which is weaker and is reported as such by `omniosint doctor`.
* A secret stored on one Windows account cannot be decrypted by another account
  or on another machine. Backups therefore do not carry usable secrets; they
  are re-entered after a restore elsewhere.

## Collection policy

OmniOSINT separates passive collection of public information from active
security testing. The default mode is passive.

Not implemented, and not planned: unauthorised account access, credential theft,
password guessing against third-party accounts, acquisition of private
subscriber records, phone tracking, private-account surveillance, access-control
bypass, destructive testing, malware execution, use or validation of discovered
secrets, circumvention of provider restrictions, and scraping of restricted
information.

Every active operation passes the scope manager (implemented in Phase 2). In
an investigation, active work may use only the scopes its owners attached;
revoked, expired and unapproved scopes cannot be attached. A
scope is recorded with a statement that written authorisation exists, who gave
it and until when; it lists targets (domains, wildcards, addresses, networks no
broader than /8 or /16, URL prefixes) and exclusions, which always win. The
manager checks that the scope is approved, unrevoked and valid at that moment,
that it permits the kind of operation, and that it covers the whole target and
excludes none of it. It runs when the plan is made, when the job is approved
and again immediately before the job runs, and each decision is recorded in
the job history and the audit trail. Active jobs always need an approval from
someone with `collection:approve`. Scopes are revoked, never deleted, so every
past active job stays explained.

Since Phase 8 the scope manager gates internal discovery. Nmap and SNMP are
active operations: a job runs only on addresses the scope covers and only on
the ports it permits, which each job declares and the manager checks one by
one (a default port list is blocked when the scope permits fewer ports). Nmap
is the user's own installation, started with a fixed argument list and no
shell, with limits on rate, duration and hosts; its XML output is parsed with
defusedxml, which refuses entity expansion. The SNMP walk is read-only
(GETBULK of fixed tables, never SET), and the community string is sent only to
the device and never stored with the results. Imported files (lldpd JSON,
Nmap XML, Cisco text) are size-limited, parsed without executing anything,
stored encrypted as evidence, and accepted only into a discovery scope by a
role with `collection:run`; hosts in an Nmap file that the scope does not
cover are dropped. Internal addresses and devices are keyed by their scope, so
nothing inside one network is merged with another network or with a public
asset (ADR-040).

Phase 9 adds no active operation. Submitted files are parsed in a separate,
limited process and never executed (ADR-044). The organisation, research and
news sources are keyless public APIs except Companies House (a key in the
secret store, sent in an HTTP Basic header to its own API only); username
platforms are queried only through their official APIs (ADR-049).

## Release security review (Phase 14)

Before 1.0.0 the threat model above was re-checked against the code: loopback
binding and the host, origin and CSRF checks, sessions and throttling,
permissions and case roles, the outbound HTTP guard, isolated file parsing,
encryption at rest, the append-only stores, report and backup handling,
including archive restore (members are read only by fixed names, so a crafted
archive cannot write outside its folder), outside links in the interface (one
URL check), and the desktop shell (the web interface gets no IPC; the tray
adds none). Dependency audits found five advisories in the desktop shell's
Rust dependencies, all fixed (RISK_REGISTER S-11). No other finding needed a
code change. The review was done by the project's own developers, not by an
independent tester.

## Development practices

* Dependencies are pinned with hashes; `pip-audit` and `npm audit` (production
  dependencies) run in CI, and the whole tree, development tools included, is
  audited at the end of every phase.
* Linting includes security rules (ruff `S` rules).
* Security tests live in `tests/security/` and run with every build.
* Database access uses bound parameters throughout; there is no string-built SQL
  on user input.

## Known limitations

* The AI engine's adapters have been tested against a mock transport (Claude)
  and a stub server (local models), never against a live model in this
  project. A model can still write a misleading summary from evidence it was
  shown; the verification checks citations, not meaning.

* Backups are encrypted only with `--encrypt`. Without it they contain
  password hashes, case data, reports and the raw provider responses in
  readable form (the key that protects these on disk cannot leave the secret
  store). A forgotten passphrase cannot be recovered. The passphrase's
  strength is the backup's strength: OmniOSINT asks for at least 12
  characters and does not judge it further. `update.bat`'s pre-update backup
  is sealed only when `OMNIOSINT_BACKUP_PASSPHRASE` is set.
* Masking in reports, like masking of raw responses, is by field name and by a
  few recognisable patterns (`token=`, `password=` and similar). A credential
  in free text in an unexpected form is not recognised.
* A restore removes stored raw responses that the restored database does not
  refer to, so none escapes its retention period. The automatic pre-restore
  backup keeps them.
* Masking of raw responses is by field name in JSON responses. A credential
  stored under an unexpected name is not recognised.
* Administrators and auditors can read every investigation, by design, for
  oversight. Their access is not recorded per read; their changes are.
* Deleted findings and notes are kept, hidden, until their investigation is
  purged, so that the activity log keeps explaining what happened.
* A downloaded case export is outside OmniOSINT's control; the audit trail
  records who exported which case and the hash of the file.
* The scope manager checks a target as given. No active capability exists yet
  that contacts anything (the simulated probe contacts nothing); when real
  ones arrive (Phases 5 and 8), a domain target's resolved addresses will have
  to pass the scope too.
* With the system resolver (the default), DNS queries for investigated names
  are visible to the local network and the resolver's operator. Setting
  `dns.doh_url` sends them over HTTPS to that service instead, which then
  sees them.
* A provider's answer is recorded as that provider's statement. A wrong or
  manipulated answer would be stored as evidence from that provider; the
  source is always named, and DNS answers are not DNSSEC-validated by
  OmniOSINT.
* Restoring a backup restores its audit trail as well; entries recorded after
  the backup was taken are kept only in the automatic pre-restore backup.
* On Linux the secret store's master key is protected by file permissions only;
  `omniosint doctor` reports this.
* The sign-in throttle is kept in memory by the API. OmniOSINT runs a single API
  process, so it covers every attempt, but it starts empty when the API
  restarts. Account lockout is stored in the database and is not affected.
* TLS is not terminated by OmniOSINT. It is designed for loopback use; anyone
  placing it behind a reverse proxy is responsible for TLS and must set
  `auth.cookie_secure`.
* Interactive API documentation (Swagger UI) loads assets from a public CDN and
  is therefore enabled only in development mode. The OpenAPI document itself is
  always available at `/api/v1/openapi.json`.
