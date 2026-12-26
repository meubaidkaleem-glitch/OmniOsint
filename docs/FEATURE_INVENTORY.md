# Feature inventory

Every capability named in the brief, where it will live, the phase that builds
it and its present status. "Planned" means no code exists yet; it never means a
stub is in place. The machine-readable version of the section list is the
feature registry (`src/omniosint/core/features.py`), which the web interface
reads to decide what to show as available.

Status legend: **Available** · **Partial** (some of it works, limits stated) ·
**Planned**.

## Platform

| Feature | Phase | Status | Notes |
|---|---|---|---|
| Layered configuration with validation | 1 | Available | YAML, `.env`, environment; unknown keys rejected |
| Structured logging with redaction | 1 | Available | |
| Consistent error envelope | 1 | Available | |
| PostgreSQL connectivity and migrations | 1 | Available | |
| Authentication, sessions, CSRF | 1 | Available | |
| Role-based access control | 1 and 3 | Available | Built-in roles, plus a role in each investigation (owner, editor, viewer) from Phase 3; custom roles are not built (after the first release) |
| Audit trail | 1 and 13 | Available | Append-only; viewer in Administration with filters by category, action, outcome, actor, target and investigation, and a CSV export that is itself audited (Phase 13); retention configurable, off by default |
| Protected secret storage (DPAPI) | 1 | Available | Holds the database password and the raw-response key; provider keys when keyed integrations arrive (Phases 4 to 6) |
| Health checks and diagnostics | 1 | Available | `health/live`, `health/ready`, `omniosint doctor` |
| Process lifecycle (start, stop, status) | 1 | Available | |
| Windows install and lifecycle scripts | 1 | Available | Run end to end on every push by the CI `windows` job (Windows Server 2025) |
| Backup and restore | 1, 2 and 13 | Available | Database, settings, raw responses and reports (exported decrypted, encrypted again on restore); sealed with a passphrase on request (scrypt, AES-256-GCM, Phase 13) |
| Desktop shell | 1, 14 | Available | Starts, monitors and stops the backend; a notification-area icon with the service's state, Open and Quit, and closing to the tray (Phase 14); a notification when the service stops. Its control library is tested against a real Windows installation and the 1.0.0 installer (with the WebView2 bootstrapper and a published SHA-256) is built by CI; the window and tray have not been exercised by an automated test, and the installer is not code-signed |
| Command palette (Ctrl+K) | 1 and 2 | Available | Navigation, actions, and "search for ..." into Universal Search |
| Provider rate limiting | 2 | Available | Token bucket per provider, shared through Redis when it is configured, per process otherwise; waits are bounded |
| Result cache | 2 | Available | A fresh earlier result is reused within each capability's lifetime; identical calls in flight are joined; "ignore cached results" forces a call |
| Circuit breaker and timeouts | 2 | Available | Per provider; a failing provider is paused instead of retried in a loop |
| Outbound HTTP guard | 2 | Available | Special-use addresses refused, DNS answers checked and pinned, redirects re-checked, size and time limits |
| Collection job queue | 2 | Available | PostgreSQL queue with leases, retries for retryable errors only, approval, cancellation and job history |
| Scope manager | 2 and 3 | Available | Recorded scopes with a written-authorisation statement; checked at plan, approval and run. Active work in an investigation may use only the scopes attached to it |
| Retention of deleted investigations | 3 | Available | A deleted investigation can be restored until `cases.deleted_retention_days` (default 30) pass; the worker then purges it, keeping its collection history, evidence and audit trail |
| Multi-user refinements, wider retention policies | 13 | Planned | |

## Universal input engine (brief section 4)

| Feature | Phase | Status |
|---|---|---|
| Type detection for all 24 input types | 2 | Available |
| Validation and normalisation | 2 | Available |
| Ambiguity handling (show candidates) | 2 | Available |
| Collection plan preview and approval | 2 | Available |
| Search history and saved searches | 2 | Available |
| Provider selection and advanced options | 2 | Partial — strategy (free first or include paid), cache bypass and active mode with a scope everywhere; restricting a plan to chosen providers in the API and CLI; provider-specific options arrive with the integrations |

## Intelligence modules (brief section 5)

| # | Module | Phase | Status | Key constraints carried from the brief |
|---|---|---|---|---|
| 1 | Email | 4 | Partial — the address's domain and how it receives and protects mail (MX, mail provider inferred, SPF, DMARC, DKIM at known selectors, MTA-STS, TLS reporting); breach exposure and reputation need keyed services (Phase 5 onward) | No mailbox access, password discovery or account recovery abuse; whether a mailbox exists is never checked |
| 2 | Phone | 4 | Partial — validity, formats, number type, range area, time zones and original range carrier, computed offline by libphonenumber; carrier lookups through keyed services later | No subscriber identity, live tracking or private-account access; every result carries these caveats |
| 3 | Username | 4 | Partial — public profiles on seven platforms with official APIs (GitHub, GitLab, Codeberg, Hacker News, Keybase with its signed proofs, Bluesky, mastodon.social); more platforms in Phase 9 | Matches are candidate associations, never proof of identity; every result says so |
| 4 | Domain | 4 | Partial — DNS records, RDAP registration (registrar referral followed), email security, certificate transparency (crt.sh, Cert Spotter), Wayback captures, DNS and mail hosting inferred from records; keyed sources (passive DNS, historical WHOIS) in Phase 5 | Certificate names are not proof a host exists |
| 5 | IP | 4 | Partial — RDAP network and holder, reverse DNS, routing and prefix (RIPEstat), approximate location with its precision, names seen resolving to it; autonomous systems: registration, routing and announced prefixes; internet-wide scan data in Phase 5 | Geolocation is an estimate, never a physical address; private and reserved addresses are never sent anywhere |
| 6 | Internet-wide assets | 5 | Partial — Shodan (host, history, domain DNS), Shodan InternetDB, Censys (host, event history), FOFA, ZoomEye, Netlas and ONYPHE: services on an address or under a domain, compared provider by provider with independent sources counted, names, certificates, reported vulnerability identifiers and history. The six keyed adapters are built from documentation and not yet verified live; ranking exposures by risk needs Phase 6 | Official APIs only; no invented endpoints; paid features stated; nothing sent to the host itself; reported vulnerabilities never shown as verified |
| 7 | Network topology | 8 | Partial — Nmap host discovery and TCP connect scans with the Nmap the user installed, and read-only SNMPv2c walks (system, interfaces, addresses, routes, LLDP), each inside an authorised scope, on the ports it permits, after approval; lldpd JSON, Nmap XML and Cisco CDP/LLDP text imports; per-network inventory (devices, hosts with the latest scan's ports, segments, scans) and a zoned topology drawn from reported links only; an investigation's infrastructure. SNMPv3, ARP, traceroute, packet capture and Zeek not built (after the first release); Cisco text built from Cisco's documented layout, not checked against a live device | Internal discovery only inside an approved scope; OmniOSINT never installs Nmap; the SNMP community is never stored and sysContact never read; private addresses and devices are keyed by their network and never merged with public assets |
| 8 | Social and public profile | 9 | Partial — public profiles on GitHub, GitLab, Codeberg, Hacker News, Keybase, Bluesky, mastodon.social and DEV through their official APIs, as candidate accounts; links a holder put on a profile kept as their claims. Other platforms need official API access; Sherlock and Maigret excluded (they fetch profile pages) | Official APIs and compliant public collection only; holders who opted out of indexing are recorded without profile details |
| 9 | Organisation | 9 | Partial — GLEIF LEI records (legal name, jurisdiction, legal form, status, addresses, registration, corroboration) with the direct and ultimate parents each entity reported, and name searches listing candidates; UK company search through Companies House with a free key (built from the documentation, not verified live). SEC EDGAR not built: its API asks every client for a contact e-mail address, an owner decision (after the first release) | Names give candidates only; officers, owners and other people are never looked up; sole proprietors' addresses are not kept; no ownership or employment inferred from shared contact data |
| 10 | Image | 9 | Partial — JPEG, PNG, GIF, WebP, TIFF and BMP: EXIF (camera, software, times, GPS), dimensions, SHA-256, perceptual hashes (aHash, dHash, pHash) and similar earlier images; OCR with Tesseract if installed. HEIF/AVIF not read; reverse image search not offered | Similarity is not proof of identity; names in metadata never become entities; parsing in a separate, limited process |
| 11 | Document | 9 | Partial — PDF (information, text, links, page count, JavaScript and embedded-file flags), DOCX/XLSX/PPTX (properties, text, revision authors, macro flag), text, HTML, SVG as text, and e-mail (.eml: headers, relays, text, links, attachment hashes); identifiers in the text as candidates. Legacy Office, RTF and archives refused | Safe parsing, size limits; nothing in a file is run or fetched; files kept encrypted as evidence |
| 12 | Geospatial | 9 | Partial — map of location evidence in layers (stated in files, IP estimates, places looked up), clustered, filtered by case and time, each point with its precision and caveat; place names through Nominatim on request; tiles only from a server an administrator sets | No live tracking; no locating of people or devices; tiles off by default |
| 13 | Threat | 6 | Partial — each service's own verdict on an address, domain, URL or file hash, kept side by side and never combined into a score: AlienVault OTX (keyless, verified live), VirusTotal, AbuseIPDB, GreyNoise, URLhaus, ThreatFox, MalwareBazaar (keyed, built from documentation, not yet verified live); tags, reports and earlier verdicts. MISP and OpenCTI are not built (after the first release) | Lookups only: nothing submitted, uploaded, downloaded or executed |
| 14 | Vulnerability | 6 | Partial — a CVE's NVD record (description, CVSS scores, affected CPEs, references), CISA KEV listing, EPSS probability, CWE weaknesses from MITRE, and OSV records with affected packages (following GHSA aliases); hosts and packages where a matching product was observed are listed as observed, not verified; findings in visible cases. Every fact cites its source | Name or version similarity is not evidence of vulnerability: observed products are labelled "not verified" |
| 15 | Software and supply chain | 6 | Partial — CycloneDX (1.2 to 1.6) and SPDX (2.2, 2.3) JSON SBOMs imported as encrypted evidence with components, licences and the dependency map (direct and transitive); package versions checked against OSV (opt-in per import); package lookups by package URL. Registry metadata and secret detection not built (after the first release); XML and tag-value SBOMs not read | Nothing in an SBOM is executed or fetched; only package URLs and versions are sent, to OSV |
| 16 | Brand abuse and impersonation | 11 | Partial — lookalike domains (typing errors, swapped and lookalike characters, IDN homographs, other suffixes, bit flips) checked in DNS for registration, addresses and mail servers, and watched for new registrations; new certificates for a domain through crt.sh and Cert Spotter watches. Who registered a name and why is not known; social-media impersonation and logo search are not built | |
| 17 | News and events | 9 | Partial — recent online news articles naming an organisation (GDELT DOC API; built from the documentation, not verified live): address, title, outlet, language and when seen. RSS feeds with monitoring (Phase 11); event timelines with historical intelligence (Phase 11) | A mention is not proof the article is about the organisation; article text is not fetched |
| 18 | Academic and research | 9 | Partial — works by DOI (Crossref registered metadata; OpenAlex citations, retraction, open access, authors with institutions) and researchers by ORCID iD (their public ORCID record; OpenAlex's author record, compared). Semantic Scholar remains planned | Authors linked only by ORCID iD, never by name; OpenAlex author groupings labelled as such; contact details in ORCID records not kept |
| 19 | Cloud and digital infrastructure | 8 | Partial — whether an address is in a range published by AWS, Google Cloud, Oracle Cloud, Cloudflare, Fastly or DigitalOcean, with the service and region the operator lists (official files, keyless, verified live); shown on the address profile. Azure ranges not built: Microsoft publishes them only as a weekly file behind a download page (after the first release) | A published range shows the operator, never the customer; no access to private cloud resources; private addresses are never looked up |
| 20 | Historical and temporal | 11 | Partial — timelines of every observation of an entity by source, first and last seen, comparison of any two observations, website snapshots (Wayback). History starts with the first collection: paid historical DNS and WHOIS (SecurityTrails, WhoisXML API) are not integrated | |

## Shared engines (brief sections 6 to 8)

| Engine | Phase | Status |
|---|---|---|
| Entity registry (29 entity types) | 2 and 7 | Available — entities are registered from evidence by type and canonical key; since Phase 7 duplicates are found by identifier rules or proposed by analysts and merged only on an analyst's decision with evidence, reversibly |
| Relationship engine (typed, evidence-linked) | 7 | Available — a registry of relation types with labels and inverses; every reported edge linked to its evidence; status derived from the evidence the reader may see; analyst assertions, decisions and reviews |
| Graph queries, filters, path analysis | 7 | Available — neighbourhoods of a case or an entity to depth 3, filters by status, entity and relation type, time, independent sources and simulated data; up to five shortest paths of up to six steps |
| Graph exports: PNG, SVG, JSON, GraphML, CSV | 7 | Available — data exports from the API and the command line, audited; images drawn in the browser |
| Entity resolution with analyst review | 7 | Available — see the entity registry |
| Confidence engine, six separate dimensions | 7 | Available — computed source reliability, relationship, factual verification and freshness, plus analyst assessments in all six with reasons; no blended score; source reliability set by administrators |
| Evidence and provenance engine | 2 and 3 | Available — append-only records linked to source, job, raw response, transformations and (Phase 3) the investigation that collected them, with an integrity check and append-only analyst reviews; linked to the relationships it reports since Phase 7 |
| Evidence explorer | 2 and 3 | Available — source, provider attribution, timestamps, normalised result, masked raw response, integrity check, related entities as observed, the findings that cite it, analyst notes and verification reviews; globally and inside an investigation |
| Temporal engine and snapshots | 11 | Available — timelines and comparisons computed from evidence; volatile values kept apart from changes |

## AI (brief section 9)

| Feature | Phase | Status |
|---|---|---|
| Lead orchestrator and specialist agents | 10 | Partial — a lead agent plans and reports; two specialists (evidence analyst, collection specialist) run the approved steps. The brief's other specialists (threat, vulnerability, network, geospatial and so on) are not separate agents; the analyst reads every module's evidence |
| Local and cloud model adapters, fallback | 10 | Available — Claude through the Anthropic SDK with Anthropic's server-side refusal fallback; any OpenAI-compatible local server; a labelled simulated model for tests. Not tested against a live model in this project |
| Permissioned tool registry, approval gates | 10 | Available — nine tools, each checked as the user; plan approval (whole or per step) and per-call approval for collection |
| Structured output validation | 10 | Available — strict tool schemas and Pydantic validation for plans and reports; schema-enforcement failures retried once |
| Verification of findings against evidence | 10 | Available — deterministic checks of cited evidence; unsupported claims flagged; promotion to a candidate finding by an analyst |
| Token and cost tracking | 10 | Available — per call, step and session, priced from `ai.pricing` |
| Local-only mode | 10 | Available — on by default; cloud use also needs a key and per-case consent |

## Providers (brief section 10)

See [PROVIDERS](PROVIDERS.md). The provider framework exists (Phase 2): the
adapter contract, registry, rate limits, circuit breaker, timeouts, cache and
guarded HTTP client. Phase 4 integrated 14 providers that need no paid account
(DNS, RDAP, crt.sh, Cert Spotter, Wayback Machine, RIPEstat, libphonenumber and
seven platform profile APIs). Phase 5 integrated seven internet asset
providers: Shodan InternetDB (keyless, verified live) and Shodan, Censys, FOFA,
ZoomEye, Netlas and ONYPHE (keyed; built from documentation and labelled "Not
verified live" until their opt-in live tests pass with real keys). Phase 6
integrated twelve threat and vulnerability sources: AlienVault OTX, NVD, CISA
KEV, EPSS, CWE and OSV (keyless, verified live and tested on recorded answers)
and VirusTotal, AbuseIPDB, GreyNoise, URLhaus, ThreatFox and MalwareBazaar
(keyed; built from documentation, not yet verified live). Keys are
stored by administrators from the Integrations page. Offline mode turns off
everything that uses the network. The rest of the catalogue is shown as
planned. The simulated provider used for testing remains, off by default.

## Case management, monitoring, workflows, reporting

| Feature | Phase | Status |
|---|---|---|
| Cases with members, scopes, indicators, evidence, findings and notes | 3 | Available — since Phase 6 a finding about a vulnerability says whether a vulnerable product was observed or the vulnerability verified, and a verified one needs evidence reviewed as verified; since Phase 7 the case's graph is kept in snapshots; reports since Phase 13 |
| Case status: draft, planned, running, paused, awaiting review, completed, archived | 3 | Available — collection starts a draft or planned case; completed and archived cases are read-only until an owner reopens them |
| Create, duplicate, archive, reopen, compare, search, filter by date and status, assign analyst | 3 | Available |
| Case export | 3 | Available — one JSON document whose SHA-256 is recorded in the audit trail; raw responses only on request and only masked; reports in five formats since Phase 13 |
| Delete according to retention policy | 3 | Available — see Platform |
| Per-case activity log and task execution history | 3 | Available |
| Watchlists, schedules, change detection, alerts | 11 | Available — watches for indicators, lookalike domains and feeds; runs as passive collections within quotas and an hourly cap; alerts with fixed-rule severity, explanation, both observations; acknowledgement and suppression |
| Desktop, email and webhook notifications | 11, 14 | Available — signed webhooks and e-mail, minimal by default; since Phase 14, opt-in system notifications from the browser when open alerts rise, counts only (not tested in the desktop shell's window) |
| Visual workflow builder | 12 | Partial — saved, versioned pipelines of five fixed stage types (collect, extract related entities, filter, set up watches, write a note) drawn as a diagram and edited stage by stage; runs in an investigation as the user who starts them, carried out by the worker with every attempt recorded; automatic retries with a growing wait, retry by hand, cancellation; command line `omniosint workflow`. No branches or scripts, runs started by hand |
| Advanced analytics | 12 | Partial — lookups, failures, durations and evidence per day and provider; evidence by entity type and observation kind; investigations, alerts and runs by status; entities in more than one investigation; a case graph's components, density, degree and betweenness centrality. Counts only: no scores, forecasts or anomaly detection |
| Report types | 13 | Partial — five fixed types (case summary, findings, evidence register, entities, collection log), each statement citing its evidence; supported findings kept apart from candidates; simulated evidence labelled; credentials masked by default; TLP marking; stored encrypted and audited; command line `omniosint report`. No template editor; the brief's other report types (executive, threat, vulnerability and so on) are not built |
| PDF, HTML, JSON, CSV, STIX 2.1 export | 13 | Available — PDF with the standard fonts (characters outside Western European scripts appear as ?); STIX describes observations and findings, never indicators |
| Digital intelligence twin | — | Planned after the first release — a combined, continuously updated model of an organisation's footprint; history, watches, workflows and analytics are its parts, not the model |

## Interface (brief section 13)

| Screen | Phase | Status |
|---|---|---|
| Application shell, navigation, themes | 1 | Available |
| First-run setup, sign-in, account settings | 1 | Available |
| Dashboard | 1 to 5 | Partial — system health, module availability, activity, collection, evidence and investigation figures, recent investigations, provider calls and credits today and each provider's last known quota (Phase 5); findings citing verified evidence, relationships marked for review and merge candidates (Phase 7), alerts in Phase 11 |
| Administration: users, roles, scopes, audit log, system status | 1 and 2 | Available |
| Integrations (provider control centre) | 1 to 6 | Partial — catalogue, the 33 adapters with their state, health checks with quota where the provider documents it, keys stored and removed by administrators (never shown again), "Not verified live" labels; the rest of the catalogue is listed as planned or excluded |
| Universal search, collection history, evidence pages | 2 | Partial — collects from the 14 Phase 4 providers; more sources arrived with Phases 5 to 9; a question is recognised and answered in the AI Investigation Center (Phase 10), not from the search box |
| Investigation workspace | 3, 7 and 13 | Available — all ten tabs (Overview, Entities, Results, Graph, Timeline, Evidence, Notes, Tasks, Reports, Activity) |
| Result views | 3 | Partial — table, card, timeline and evidence views with search, filters, sorting, pagination, column selection, CSV export and comparison of investigations; graph view (the Graph tab, Phase 7), map view in Phase 9 |
| Module workspaces | 4 to 9 | Partial — Identity Intelligence (email, phone, username) and Infrastructure Intelligence (domain, IP, autonomous system) in Phase 4; Internet Asset Intelligence (internet exposure of an address or a domain) in Phase 5; Threat Intelligence, Vulnerability Intelligence and Software and Supply Chain (with SBOM import) in Phase 6: lookup, collection from the module's own sources with costs shown, and profiles whose every statement cites its evidence; the other sections in their phases |
| Relationship graph workspace | 7 | Partial — Cytoscape.js graph in the case's Graph tab and at `/graph`, legend, table view, panels with provenance, decisions and confidence, assertions, entity resolution, paths, snapshots and exports; layouts are kept only in snapshots |
| Map workspace | 9 | Available — Leaflet map of locations in the evidence (Phase 9) |
| AI investigation centre | 10 | Available — models and consent, sessions, plan and tool-call approval, verified report, promotion, usage, transcript |
| Workflows | 12 | Available — saved workflows and recent runs, the builder (diagram, stage forms, versions, starting a run), and the run page with every attempt's input, output and error |
| Analytics | 12 | Available — period figures, lookups per day (chart with a table view), providers, evidence and status breakdowns, case graph measures, shared entities |
| Monitoring and alerts | 11 | Available — alerts with filters, watches, set-up form, watch and alert pages with the comparison, notification channels and secrets, open-alert badge in the navigation; history page linked from entity profiles and alerts |
| Reports and evidence centre | 13 | Available — generating a report from any readable investigation, the reports you may see with their markings, counts and hashes, download and deletion; evidence pages (Phase 2) and attachment (Phase 3) are in the investigation |
