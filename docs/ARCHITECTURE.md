# OmniOSINT architecture

Status of this document: Phase 0 deliverable, kept current as phases land.
Each section is tagged **[Implemented]** (code exists and is tested) or
**[Design]** (agreed target, built in the phase named).

Related documents: [ROADMAP](ROADMAP.md) · [FEATURE_INVENTORY](FEATURE_INVENTORY.md) ·
[DATABASE_SCHEMA](DATABASE_SCHEMA.md) · [PROVIDERS](PROVIDERS.md) ·
[UI_NAVIGATION](UI_NAVIGATION.md) · [RISK_REGISTER](RISK_REGISTER.md) ·
[SECURITY](../SECURITY.md) · [PRIVACY](../PRIVACY.md)

---

## 1. What OmniOSINT is

OmniOSINT is a local-first intelligence investigation platform. It collects
information from lawful public and authorised sources, normalises it into one
entity-and-relationship model, keeps the evidence for every claim, and helps an
analyst correlate, verify, visualise and report it.

Three properties drive most design choices:

1. **Evidence before conclusions.** Nothing is shown as a finding without a
   stored, attributable observation behind it. Observed facts, inferred
   relationships and AI summaries are different record types and never share a
   visual style.
2. **Safe by default.** Collection is passive unless the analyst defines a scope
   and approves an active operation. The interface listens on the loopback
   address only.
3. **Honest about coverage.** A provider that is not configured, not
   implemented or failing is shown as exactly that. No sample data is ever
   presented as a result.

## 2. System context and process model

```
  +---------------------+            +------------------------+
  |  Desktop shell      |            |  Browser               |
  |  (Tauri / WebView2) |            |  (local web interface) |
  +----------+----------+            +-----------+------------+
             | runs `omniosint start|status|stop`|
             | and shows the same web UI         | HTTP, loopback only
             v                                   v
  +-----------------------------------------------------------+
  |  API process  (FastAPI on uvicorn)                        |
  |    /api/v1/*   REST + OpenAPI                             |
  |    /           built React application (same origin)      |
  +-------+---------------------------------------+-----------+
          |                                       |
          v                                       v
  +----------------------+            +--------------------------+
  |  PostgreSQL          | <--------> |  Worker process          |
  |  system of record,   |            |  collection jobs,        |
  |  job queue, graph    |            |  heartbeat, housekeeping |
  +----------------------+            |  (watch scheduler)       |
          ^                           +------------+-------------+
          |                                        |
  +----------------------+            +------------v-------------+
  |  Redis (optional)    |            |  Provider adapters       |
  |  cache, rate limits, |            |  -> external APIs and    |
  |  pub/sub             |            |     local tools          |
  +----------------------+            +--------------------------+
```

**[Implemented]** Two long-running processes, both started and stopped by one
supervisor implemented in Python (`omniosint start` / `stop` / `status`):

| Process | Command | Responsibility |
|---|---|---|
| API | `omniosint serve` | REST API, authentication, serves the built web UI |
| Worker | `omniosint worker` | Collection jobs (Phase 2), heartbeat, housekeeping (ended sessions, raw responses past retention, deleted investigations past their restore window); monitoring schedules and report rendering in later phases |

The Windows `.bat` scripts and the desktop shell do not contain lifecycle logic
of their own. They call the same CLI commands, so there is one implementation
to test (ADR-010).

## 3. Repository layout

**[Implemented]**

```
omniosint/
├── src/omniosint/           Python package (backend, engine, CLI)
│   ├── ai/                  AI investigation engine: model providers (Claude,
│   │                        local, simulated), tools, agents, engine,
│   │                        verification, worker runner, service (Phase 10)
│   ├── api/                 FastAPI application, middleware, v1 routers, schemas
│   ├── auth/                passwords, sessions, CSRF, permissions, throttling
│   ├── audit/               audit trail service
│   ├── backup/              backup and restore (pg_dump / pg_restore, raw responses)
│   ├── cases/               investigations: case access and visibility, case
│   │                        service, findings and notes, result views, export
│   ├── cli/                 Typer command-line interface
│   ├── collection/          planner, job queue, executor, collection service
│   ├── core/                configuration, paths, logging, errors, ids, crypto,
│   │                        secret store, file locks, feature registry
│   ├── database/            SQLAlchemy models, engine, Alembic migrations, seeds
│   ├── evidence/            evidence records, entity registry, source registry,
│   │                        encrypted object store
│   ├── files/               submitted images and documents: parsers, the
│   │                        isolated parsing worker and its runner, OCR, the
│   │                        file service (Phase 9)
│   ├── geo/                 map points read from location evidence (Phase 9)
│   ├── indicators/          universal input classifier and parsers
│   ├── intelligence/        modules (domain, IP, ASN, email, phone, username,
│   │                        internet exposure, threat, vulnerability, software,
│   │                        file, geospatial, organisation, news, research),
│   │                        profiles built from evidence,
│   │                        labelled inference, provider comparison
│   ├── net/                 address classification, guarded outbound HTTP client
│   ├── providers/           adapter contract, registry, manager, rate limits,
│   │                        circuit breaker, simulated provider, catalogue, and
│   │                        the adapters: DNS, RDAP, certificate transparency,
│   │                        Wayback, RIPEstat, libphonenumber, platform profiles,
│   │                        and the internet asset providers (Shodan, InternetDB,
│   │                        Censys, FOFA, ZoomEye, Netlas, ONYPHE) with their
│   │                        shared asset shape (`assets.py`), threat and
│   │                        vulnerability sources, discovery (Nmap, SNMP), cloud
│   │                        ranges, Nominatim, organisation registries (GLEIF,
│   │                        Companies House), research (Crossref, OpenAlex,
│   │                        ORCID) and news (GDELT)
│   ├── scopes/              scope rules, the scope manager, scope service
│   ├── runtime/             process supervisor, shutdown signalling, server runner
│   ├── system/              health checks, diagnostics (`doctor`)
│   ├── users/               user administration service
│   └── workers/             worker process and housekeeping tasks
├── tests/                   unit/, integration/, security/, end_to_end/, live/
│                            (opt-in); fixtures/providers/ (recorded answers);
│                            documented.py (answers built from documentation)
├── frontend/                React + TypeScript + Vite web interface
├── desktop/                 Tauri desktop shell
│   ├── backend-control/     Rust library: locate, start, probe, stop (no Tauri)
│   ├── src-tauri/           window, notifications, two status-page commands
│   └── ui/                  bundled status page
├── config/                  settings.yaml, logging.yaml, providers.yaml (defaults)
├── scripts/                 windows/ (shared PowerShell and .cmd helpers),
│                            linux/install.sh, dev/ (docs generator, e2e runner,
│                            provider answer recorder)
├── .github/workflows/       CI: Linux checks, browser tests, Windows install,
│                            Windows desktop build
├── docs/                    this documentation
├── *.bat, setup.ps1         Windows entry points (thin wrappers)
└── docker-compose.yml       optional local PostgreSQL / Redis
```

### Mapping from the structure proposed in the brief

The brief proposed many top-level directories (`core/`, `providers/`,
`database/`, `ai/`, `cli/`, ...). As importable Python packages those names
collide easily with other distributions and cannot be installed safely into a
shared environment. They are kept as **subpackages of one distribution**,
which preserves the separation and makes imports unambiguous (ADR-001).

| Brief | Here |
|---|---|
| `backend/api`, `apps/api` | `src/omniosint/api` |
| `backend/authentication`, `backend/authorization` | `src/omniosint/auth` (case roles in `src/omniosint/cases/access.py`) |
| investigation management | `src/omniosint/cases` |
| `core/*` | `src/omniosint/core`, plus dedicated packages as each engine lands |
| `providers/*` | `src/omniosint/providers/<provider>` |
| `intelligence/*` | `src/omniosint/intelligence/<module>` (Phase 4+) |
| `graph_engine/` | `src/omniosint/graph_engine` (Phase 7) |
| `ai/` | `src/omniosint/ai` (Phase 10) |
| `database/` | `src/omniosint/database` |
| `workers/` | `src/omniosint/workers` |
| `cli/` | `src/omniosint/cli` |
| `frontend/`, `apps/web` | `frontend/` |
| `desktop/`, `apps/desktop` | `desktop/` |
| `reports/templates` | `src/omniosint/reporting` (report types in code, ADR-063) |

Packages for later phases are created when their first real code lands, not as
empty placeholders.

## 4. Backend architecture

**[Implemented]** Four layers; dependencies point downward only.

```
  api/            HTTP concerns only: routing, request/response schemas,
                  authentication dependencies, error mapping
     |
  services        auth.service, users.service, audit.service, backup.service,
                  system.health - business rules, transactions, audit events
     |
  core/           configuration, errors, ids, crypto, feature registry
     |
  database/       models, engine, migrations
```

Rules that keep this maintainable:

* Routers contain no business logic. They validate input, call a service and
  shape the response.
* Services take an `AsyncSession` and are used unchanged by the API and the CLI
  ("the CLI must use the same backend services and collection policies").
* Every mutating service call writes its audit event in the same transaction.
* Errors are raised as `OmniError` subclasses carrying a stable machine code;
  one handler turns them into the JSON error envelope.

### Request path

```
client -> RequestContext (request id, access log)
       -> HostValidation (DNS-rebinding defence)
       -> SecurityHeaders (CSP, nosniff, frame denial)
       -> BodySizeLimit
       -> OriginGuard (cross-site request defence)
       -> router -> dependency: principal (session + CSRF) -> permission check
       -> service -> database
```

### Error envelope

```json
{ "error": { "code": "permission_denied",
             "message": "You do not have permission to perform this action.",
             "details": [],
             "request_id": "0195c2f0-..." } }
```

Codes are stable identifiers the UI and CLI branch on. Messages are for people.
Stack traces never leave the process.

## 5. Shared intelligence foundation

**[Implemented in Phases 2 to 4 up to the evidence, entity registry, case
manager and the first modules; the rest is design for Phases 7 and 11]** One
pipeline serves every module. Modules contribute knowledge about an indicator
type; they do not own storage, HTTP, rate limiting or graph logic.

```
 input ─► classifier ─► planner ─► scope manager ─► job queue ─► provider adapters
                                       (approval)                      │
                                                                       v
 report ◄─ findings ◄─ confidence ◄─ entity resolution ◄─ normaliser ◄─ raw result
                          │                  │                │
                          └──── evidence and provenance ──────┘
                                         │
                                 entity / relationship graph
```

| Component | Responsibility | Phase |
|---|---|---|
| Classifier | Detect type(s) of an input, validate, normalise. Returns every plausible classification with a reason; never guesses silently (`indicators/`) | 2, **implemented** |
| Planner | Turn (indicator, mode, strategy, scope) into a collection plan with provider choice, cost, cache reuse and approval needs (`collection/planner.py`) | 2, **implemented** |
| Scope manager | Single gate for every active operation: approved targets, exclusions, validity, operation restrictions (`scopes/`) | 2, **implemented** |
| Provider framework | Adapter contract, registry, health, quota, rate limit, retry, circuit breaker, cache, joined calls (`providers/`) | 2, **implemented** |
| Normaliser | Provider output to common observation records without discarding original values (adapter `normalize`, validated by the manager) | 2, **implemented** |
| Evidence manager | Append-only evidence records, raw response references, hashes, transformation history, integrity check (`evidence/`); append-only analyst reviews (`evidence/reviews.py`) | 2 and 3, **implemented** |
| Case manager | Investigations with members and roles, scopes, indicators, attached evidence, findings, notes, activity, timeline and export; decides what of the shared collection data each user may see (`cases/`) | 3, **implemented** |
| Entity registry | One canonical entity per normalised identifier, shared by all modules | 2 (**registry implemented**), 7 (resolution) |
| Intelligence modules | What each module accepts, which capabilities serve it, its caveats, and its profile: sections of facts computed on request from the evidence the caller may read, each fact citing its evidence and derived statements labelled (`intelligence/`) | 4 and 5, **implemented** for domain, IP, ASN, email, phone, username, internet exposure |
| Relationship engine | Typed, evidence-linked edges; status derived from visible evidence (derived, candidate, observed, supported, needs review) or an analyst decision (verified, conflicting, rejected) | 7 (built) |
| Entity resolution | Candidate matching with analyst review; never merges on name, username, avatar or location alone | 7 |
| Confidence engine | Six separate dimensions, each with a stored rationale; no single blended score | 7 |
| Temporal engine | Timelines of an entity's observations by source, first and last seen, comparison of two observations with volatile values kept apart (`history/`) | 11, **implemented** |

Design rules fixed now because changing them later is expensive:

* **Entities are global, cases reference them.** An IP address is one entity
  however many investigations touch it. Case membership is a join table with
  permission checks. This is what makes a unified cross-investigation graph
  possible without duplicating nodes. Since Phase 3 a case reaches its entities
  through its indicators and its attached evidence; what a user sees of a
  shared entity is limited to evidence they may read (ADR-022).
* **Evidence is append-only.** Corrections are new records that supersede old
  ones; the history stays.
* **Source independence is modelled.** The source registry records upstream
  lineage, so two providers that resell the same dataset do not count as
  independent corroboration.
* **Raw responses are stored once**, content-addressed by SHA-256, with a
  retention period. Evidence rows point to them.
* **A module is adapters plus a profile, nothing more (Phase 4).** Its
  adapters implement the shared contract and run through the planner, queue,
  worker and provider manager; its profile reads the shared evidence store.
  No module stores anything of its own, so a statement in a profile always
  leads back to an evidence record, its source and its raw response (ADR-026).

## 6. Data architecture

| Concern | Choice | Status |
|---|---|---|
| Structured records | PostgreSQL 15+ (asyncpg driver, SQLAlchemy 2, Alembic) | **Implemented** |
| Job queue | PostgreSQL table with `FOR UPDATE SKIP LOCKED` leases, asyncio workers | **Implemented** (ADR-004) |
| Rate-limit state | Redis when configured (one Lua script per check), in-process fallback otherwise | **Implemented** |
| Result cache | Fresh results reused from PostgreSQL (`collection_results`), keyed by provider, capability, indicator and options | **Implemented** |
| Pub/sub | Redis when configured | Design, Phase 11 |
| Graph | PostgreSQL is the system of record and answers graph queries through `GraphStore`; measured in Phase 7, no graph database is needed | Phase 7 (ADR-005, ADR-037) |
| Search | PostgreSQL full-text and trigram indexes first; OpenSearch optional at scale | Design, Phase 12 (ADR-012) |
| Object storage | Local content-addressed store under the data directory, encrypted at rest; S3-compatible later | **Implemented** for raw responses (ADR-013) |
| Secrets | AES-256-GCM envelope, master key protected by Windows DPAPI | **Implemented** (ADR-011) |

The full data model is in [DATABASE_SCHEMA](DATABASE_SCHEMA.md).

## 7. Frontend architecture

**[Implemented]** React 19 + TypeScript 5.9, built with Vite, styled with
Tailwind CSS 4, served by the API process from the same origin. Interactive
primitives come from Radix UI (dialogs, menus) and cmdk (command palette);
icons from lucide-react. Building it needs Node.js 22.22 or later.

```
frontend/src/
├── app/            router, query client, route guard, shell context
├── api/            fetch client, generated OpenAPI types, query hooks
├── components/ui/  design-system primitives (button, form, surface, table, overlay)
├── components/layout/  shell, sidebar, top bar, command palette
├── pages/          dashboard, planned, integrations, auth/, admin/, search/,
│                   cases/ (investigation list, workspace and its ten tabs)
├── stores/         Zustand stores for UI state (theme, sidebar)
├── lib/            navigation spec, formatting, utilities
└── styles/         design tokens (dark default, light alternative)
```

* **Server state** lives in TanStack Query; **UI state** in small Zustand
  stores. Nothing is duplicated between them.
* **The API contract is generated.** `npm run gen:api` produces TypeScript
  types from the backend OpenAPI document, so a backend change that breaks the
  UI fails type-checking.
* **Navigation is data.** The 20 sections of the brief, and Workflows and
  Analytics added in Phase 12 (ADR-062), are one specification
  (`lib/navigation.ts`); availability comes from the backend feature registry
  (`GET /api/v1/system/features`). Since Phase 13 every section has its own
  page; the sidebar still marks a section the registry reports as planned. No
  control exists that does nothing.
* **Dashboard numbers are database records.** A metric whose module does not
  exist yet is shown as unavailable, not as zero.

Libraries added only when the feature that needs them lands: Cytoscape.js
(Phase 7), Leaflet (Phase 9). React Flow and Recharts, once planned for Phase
12, were not needed: the workflow diagram and the analytics charts are a few
hundred lines of SVG (ADR-062).

## 8. Desktop shell

**[Implemented — basic]** A Tauri 2 application (ADR-009). It:

1. shows a local status page while it runs `omniosint start`,
2. loads the local web interface from `http://127.0.0.1:<port>` once the
   backend reports ready,
3. probes the liveness endpoint every few seconds, raises a system
   notification and returns to the status page (with a restart button) if the
   backend stops,
4. stops the backend on quit if it was the one that started it.

The lifecycle work is in a separate Rust library, `desktop/backend-control`,
which has no Tauri dependency so that it is tested on every platform, including
against a real installation. The shell finds the program folder through
`OMNIOSINT_ROOT`, the `install.json` record that the installers write to the
data folder, or the folders above its executable.

The remote page gets no access to Tauri commands: the two commands are declared
in an app manifest and granted only to the bundled status page by the
capability file. Monitoring runs in the backend's worker (Phase 11), so it does not need the window open.

Since 1.0.0 the shell has a notification-area icon (ADR-068): its menu shows
the service's state and offers Open and Quit; closing the window hides it there,
and quitting stops the service only if the shell started it. Notifications of
new monitoring alerts are raised by the web interface itself (ADR-069) through
the browser's Notification API, which needs no IPC; whether the shell's WebView2
window shows them has not been verified.

## 9. AI investigation system

**[Built — Phase 10]** Code in `src/omniosint/ai/`; tables in migration 0007.

```
 objective ─► lead agent ─► submit_plan ─► analyst approves (all or some steps)
                                                │
                ┌───────────────────────────────┤
                v                               v
        evidence analyst                collection specialist
   (case_overview, get_profile,    (classify_input, preview_collection,
    list_evidence, get_evidence,    start_collection ◄── analyst decides,
    get_relationships)              collection_status)
                │                               │
                └──── tool registry: each call checked as the user,
                      recorded in ai_tool_calls, run by the same services
                      as the API and CLI
                                │
             lead agent ─► submit_report ─► verification (code) ─► report
```

* **Model access goes through one interface**, `LLMProvider`
  (`ai/providers/base.py`), with three adapters: Claude through the official
  Anthropic SDK (`claude.py`), an OpenAI-compatible server on this computer or
  network (`local.py`: Ollama, llama.cpp, LM Studio), and a scripted simulated
  model (`simulated.py`) for tests. Messages, tool calls and usage are kept in
  a neutral form; each adapter also keeps its provider's own form of an
  assistant message so it can be sent back unchanged (ADR-051).
* **Model settings are configuration** (`ai.cloud`, `ai.local`, `ai.pricing`):
  the model identifier, effort, output limit, timeout and prices. The Claude
  adapter uses adaptive thinking and an effort level, strict tool schemas, and
  Anthropic's server-side refusal fallback; it sends no sampling parameters,
  no forced tool choice and no prefill, which current Claude models reject.
* **Sessions are resumable and leased by the worker** (`ai/runner.py`, like
  collection jobs): a session is queued, planned, waits for approval, runs
  its approved steps, may wait again for a tool decision, and is reported.
  Every message, tool call and decision is stored as it happens; work resumes
  from the stored conversation, which is only ever appended to. No database
  transaction stays open while a model or tool works.
* **The tool loop is ours** (`ai/tools.py`, `ai/engine.py`). A tool call is
  recorded, checked against the user's permissions and case role, validated
  against its schema, and run by the same service layer as the API; calls
  that change anything (`start_collection`, passive only, inside the case)
  wait for an analyst, whose own permissions are checked too. Agents have no
  shell, no file access and no network access of their own. Tool results are
  masked for secrets (`ai/redaction.py`) and cut to `ai.tool_result_chars`.
* **Structured results are validated.** Plans and reports are the inputs of
  two engine tools (`submit_plan`, `submit_report`) with strict schemas and
  Pydantic validation; an invalid call goes back to the model as an error.
* **Verification is deterministic code** (`ai/verification.py`, ADR-052): a
  finding is supported only if it cites evidence the user can see that a
  tool returned in this session. Anything else is shown as a flagged claim.
* **Stop reasons are handled explicitly**: a refusal ends the step as
  declined (with its category), a schema-enforcement failure is discarded and
  retried once, truncation and context overflow fail the step, and limits
  (`ai.max_plan_steps`, `max_turns_per_step`, `max_tool_calls`) bound a run.
* **Usage is recorded per call** (input, output, cache read and write tokens
  as reported) on the session and the step, and priced from `ai.pricing`; a
  model without a price has no estimate.
* **Local-only mode** (on by default) means the cloud adapter is never built.
  Using the cloud model also needs a stored key and the case owner's consent,
  which records the provider's data note; both are checked again before every
  request, so withdrawing consent stops a running session (ADR-053).

## 9a. History and monitoring

**[Built — Phase 11]** Code in `src/omniosint/history/` and
`src/omniosint/monitoring/`; tables in migration 0008.

```
 watch (indicator | lookalikes | feed, interval, owner)
   │  scheduler pass in the worker (FOR UPDATE SKIP LOCKED, hourly cap)
   v
 prepare_collection ─► collection.submit (passive, free first, fresh, approval steps left out)
   │                       │ provider manager: quotas, rate limits, cache bypass
   v                       v
 watch_run (collecting) ◄─ jobs finish ─► evidence
   │  next pass: group evidence into series (provider|source|kind|entity)
   v
 compare(previous evidence of the series, new evidence) ─► changes?
   │ no: nothing          │ yes: severity rule ─► alert (open or suppressed)
   v                      v
 run evaluated        notifier (webhook signed / e-mail), minimal by default
```

* **History is computed from evidence, never stored separately.** A timeline
  groups an entity's evidence into series by provider, source and kind, oldest
  first, with a fingerprint per observation; consecutive equal fingerprints
  are "same as before". `history/diff.py` compares two normalised observations:
  attributes path by path, lists as sets, related entities separately, and
  volatile values (TTLs, resolver, timings, fetch times) as context only.
* **A watch is a collection run on a schedule** (ADR-055). Each run is an
  ordinary passive collection request in the watch's investigation, made on
  behalf of the user who set the watch up, with that user's current
  permissions. Steps that need approval (active or above the paid threshold)
  are left out; a watch whose plan has nothing that can run unattended is
  refused when it is created.
* **Alerts compare a series with its own previous observation** (ADR-056).
  The first run of a series is its baseline. An alert names both observations,
  their sources and collection times, and says that the change happened at
  some time between them.
* **Severity is a fixed rule by kind of data** (`monitoring/severity.py`): name
  servers, mail servers, lookalike registrations and threat listings are high;
  other DNS, certificate, registration and routing data medium; feed items low;
  a change that only removes things drops one level.
* **Notifications carry no case data by default** (ADR-057). Webhooks are
  signed with HMAC-SHA256 and go through the guarded HTTP client to one
  configured address; e-mail uses STARTTLS unless the server is on loopback.
  Nothing is sent in offline mode. Secrets are in the protected secret store.
* **Lookalike domains and feeds are adapters** like any other (ADR-058),
  marked to run only when chosen by name, so an ordinary search never makes
  hundreds of DNS queries or reads an address as a feed.

## 9b. Workflows and analytics (Phase 12)

```
 builder / API / CLI ─► parse_definition ─► workflow + version N (JSONB, immutable)
                                                  │
 start run (as the user, case editable) ─► workflow_run (queued, inputs resolved)
                                                  │ worker: WorkflowRunner
                                                  v
   claim lease ─► for each stage in order: latest attempt?
     completed ─► next stage   waiting ─► check again   failed+retryable+due ─► new attempt
                                                  │
     collect ─► collection.submit (passive, as the user) ─► jobs ─► evidence ids
     extract ─► related entities of the source's evidence ─► indicators (+ "from" evidence)
     filter  ─► indicators kept     watch ─► monitoring.create_watch     note ─► case note
                                                  │
   every attempt: workflow_run_step (input, state, output, error, timings)
```

* **Five fixed stage types, no scripts** (ADR-059). A definition is a list of
  stages, each with a key, a type, the earlier stage it reads (or the run's
  input) and typed parameters, validated when saved. Saving a changed
  definition adds a version; a run keeps the version it started with.
* **A run is a sequence of recorded attempts** (ADR-060). The runner holds a
  lease on the run, advances it one stage at a time, and records each attempt
  with its input, progress, output and error. Progress is saved before any
  side effect is awaited, so a new attempt continues instead of repeating:
  submitted collection requests, created watches and a written note are
  remembered by identifier.
* **Analytics are counts over visible records** (ADR-061): collection jobs,
  evidence, alerts and runs in the investigations the reader may see, by day
  and by category; a case graph's structure computed from the same graph the
  graph view draws.

## 9c. Reports, audit and backups (Phase 13)

```
 API / CLI: POST /reports {case, type, format, tlp, redact, ...}
        │  open_case(read) ─► export_case(visibility, no raw) ─► build_document
        │                                   (E-refs, sections, notices, masking)
        v
   render: html | pdf (in-house) | json | csv (neutralised) | stix 2.1 bundle
        │
   report store (AES-256-GCM, by SHA-256) + reports row + audit "report.generated"
        │
   download ─► audit "report.downloaded" + X-Content-SHA256 ; delete ─► audit

 backup create [--encrypt] ─► zip (dump, settings, objects/, reports/, manifest)
        └─ with a passphrase: zip in a private temp folder ─► verify ─► seal
           (scrypt key, 1 MiB AES-GCM chunks, header as associated data) ─► .zip.enc
 housekeeping ─► reports past reports.retention_days ; audit past audit.retention_days
```

* **One document, five renderings** (ADR-063). A report type selects sections
  of a case export the reader is allowed to see; the document gives each
  evidence record a reference and each finding the references it cites. HTML,
  PDF, JSON, CSV and STIX are renderings of that document, so they cannot
  disagree. The HTML is self-contained with a policy that forbids scripts; the
  PDF is written by a small in-house writer (ADR-064); STIX describes
  observations and findings, never indicators (ADR-065).
* **Reports are stored like raw responses**: encrypted, content-addressed, in
  their own object store (`storage/reports`), with a row per report recording
  its parameters, counts and hash. Access follows the case.
* **The audit trail** gains filters by actor, target and investigation and a
  CSV export that is itself audited.
* **Backups** include the reports and can be sealed with a passphrase
  (ADR-066). Retention of reports and audit events is configurable, off by
  default, and every purge is audited (ADR-067).

## 10. Security architecture

Summary only; the full design and threat model are in [SECURITY](../SECURITY.md).

| Control | Mechanism | Status |
|---|---|---|
| Local-only exposure | Binds `127.0.0.1`; refuses non-loopback unless explicitly enabled | Implemented |
| DNS-rebinding defence | `Host` header validated against an allow-list | Implemented |
| Authentication | Argon2id password hashes; opaque server-side sessions stored hashed | Implemented |
| CSRF | Token derived from the session, required on unsafe cookie-authenticated requests, plus `Origin` check | Implemented |
| First run | One-time local setup token; no default credentials | Implemented |
| Authorisation | Role-based permissions checked per endpoint; denials audited | Implemented |
| Case isolation | A role in each case (owner, editor, viewer) on top of the global permissions; a case the caller cannot read is reported as not found; requests, jobs, evidence and entities that belong to a case are hidden from non-members on every global endpoint, and the result cache is partitioned by case (ADR-021, ADR-022) | Implemented |
| Brute force | Per-client throttle and account lockout | Implemented |
| Audit trail | Append-only table enforced by a database trigger | Implemented |
| Secrets at rest | AES-256-GCM envelope; master key under Windows DPAPI | Implemented |
| Browser hardening | Strict CSP, no third-party origins, frame denial | Implemented |
| Active-operation gate | Scope manager, checked at plan, approval and run; database constraint that an active job names a scope | Implemented |
| Outbound request safety (SSRF) | Central HTTP client: destination policy, checked addresses pinned for the connection, redirects re-checked (ADR-019) | Implemented |
| Raw responses at rest | AES-256-GCM under a key held in the secret store; opaque file names | Implemented |
| File handling | Size limits, type detection from content, parsing in a separate limited process, nothing executed (ADR-044) | Implemented, Phase 9 |

## 11. Configuration

**[Implemented]** Sources, highest priority first:

1. environment variables (`OMNIOSINT_SERVER__PORT=9000`)
2. `.env` in the project directory or the data directory
3. user settings: `<data dir>/config/settings.yaml`
4. shipped defaults: `config/settings.yaml` and `config/logging.yaml`

Unknown keys are rejected with a message naming the key. Secrets never go in
YAML; they come from the environment or the protected secret store
(`omniosint secrets set database.password`).

The data directory is `%LOCALAPPDATA%\OmniOSINT` on Windows and
`~/.local/share/OmniOSINT` on Linux, overridable with `OMNIOSINT_HOME`. Program
files and user data are separate, so updating or reinstalling the program does
not touch investigations.

## 12. Observability

**[Implemented]**

* **Logs**: structured (structlog), JSON lines to rotating files per process,
  readable console output in a terminal. Every line carries the request id.
  A redaction step masks values of keys such as `password`, `token`,
  `authorization` and `api_key`.
* **Audit**: security-relevant actions in `audit_events`, queryable from the
  Administration section.
* **Health**: `GET /api/v1/system/health/live` (process is up) and `/ready`
  (database reachable and schema current). `omniosint doctor` checks the whole
  installation.

## 13. Testing strategy

| Layer | Tooling | What it proves |
|---|---|---|
| Unit | pytest | Pure logic: configuration, crypto, password policy, tokens, pagination, process state, the classifier (one sample per input type), scope rules, the provider framework, the object store; every provider adapter against recorded real answers (found, not found, errors, rate limits, edge cases), or for keyed providers without an account, against answers built from their documentation |
| Integration | pytest + real PostgreSQL | Migrations, authentication flows, RBAC, audit, health, backup round trip with raw responses, the collection pipeline with every simulated failure mode, investigations (status rules, collection inside a case, attachment, findings, notes, reviews, case permissions and isolation, export, purge, raw retention); each intelligence module collected through the real pipeline on recorded answers, its profile, its citations and its visibility; provider keys set and removed through the API; asset providers collected with approvals and compared in the exposure profile |
| Security | pytest | Headers, host and origin validation, CSRF, lockout, injection attempts, traversal, outbound HTTP (DNS rebinding, internal redirects, size limits) |
| Frontend | Vitest + Testing Library | Navigation, forms, guards, error states, search, plans, jobs, scopes, investigations, module lookup and profiles |
| End to end | Playwright + real backend and worker | First-run setup, sign-in, administration, sign-out; search, plans, collection, evidence, a provider failure, and a scoped active job with approval; an investigation collected for, cited and noted, searched, archived and reopened, and read by a viewer member; a phone number collected offline and its profile; network sources off in offline mode; the internet asset section's labels, and a provider key stored and removed |
| Live (opt-in) | pytest, real services | Each internet asset adapter's health check and one lookup, with keys from the environment; skipped without them |
| Lifecycle | pytest, real processes | `start`, health, `stop` leave no stray processes |
| Windows | GitHub Actions `windows-latest` | Install, start, health check and stop through the `.bat` scripts |

Integration tests use PostgreSQL, never a substitute database: the schema relies
on PostgreSQL behaviour (JSONB, triggers, row locking).

## 14. Dependency map

What must exist before what. An arrow means "is required by".

```
 Phase 1 foundation (config, auth, DB, API, UI shell, lifecycle)
   └─► Phase 2 core engine (classifier, providers, evidence, scope, jobs)
         ├─► Phase 3 case management
         │     └─► Phase 4 first modules (domain, IP, email, phone, username)
         │           ├─► Phase 5 internet asset providers
         │           ├─► Phase 6 threat, vulnerability, software
         │           └─► Phase 7 graph engine, resolution, confidence
         │                 ├─► Phase 8 network topology, cloud
         │                 ├─► Phase 9 social, organisation, image, document, geo, news
         │                 └─► Phase 10 AI investigation
         │                       └─► Phase 11 history, monitoring, brand
         │                             └─► Phase 12 analytics, workflows
         │                                   └─► Phase 13 reporting, enterprise
         │                                         └─► Phase 14 hardening, release
```

Decisions in Phase 1 that later phases depend on, and where rework would be
expensive if they were wrong: the driver and event-loop choice (ADR-003), the
job-queue design (ADR-004), global entities with case references (section 5),
the session and CSRF model (ADR-006), and the single lifecycle implementation
(ADR-010).

## 15. Architecture decision records

Each record states the decision, the alternatives considered and the reason.

### ADR-001 One Python distribution with subpackages
*Decision.* All backend code lives in `src/omniosint/`.
*Alternatives.* Separate top-level packages as sketched in the brief.
*Reason.* Names like `core`, `database` and `cli` collide with other packages
and make installation into a shared environment unsafe. Subpackages keep the
same separation with unambiguous imports and one version number.

### ADR-002 PostgreSQL only; no SQLite fallback
*Decision.* PostgreSQL is the only relational database supported, in tests too.
*Alternatives.* SQLite for zero-install use, with PostgreSQL optional.
*Reason.* The design relies on JSONB, triggers and `SKIP LOCKED`. Supporting two
dialects would double migration and test effort and hide PostgreSQL-only bugs.
*Consequence.* PostgreSQL must be installed (native installer, `winget`, or
Docker). A managed portable PostgreSQL for the packaged installer was not
built for 1.0.0 and is left for after the first release.

### ADR-003 asyncpg as the database driver
*Decision.* SQLAlchemy async engine on asyncpg, including for migrations.
*Alternatives.* psycopg 3.
*Reason.* On Windows, psycopg's async mode needs the selector event loop, but
running external tools as subprocesses (Nmap, Sherlock and others, Phase 4+)
needs the proactor event loop. asyncpg works on the proactor loop, so one
process can do both.

### ADR-004 Durable job queue in PostgreSQL, asyncio workers
*Decision.* Jobs are rows leased with `FOR UPDATE SKIP LOCKED` and executed by
asyncio workers. Redis is an optional accelerator for cache, rate-limit state
and progress fan-out.
*Alternatives.* Celery, Dramatiq, ARQ, Taskiq with Redis as broker.
*Reason.* Celery does not officially support Windows, the primary platform.
Collection work is I/O-bound and suits asyncio. Job state has to be in
PostgreSQL anyway for history, cancellation, approval gates and progress, and
enqueueing in the same transaction as the case change removes a class of
consistency bugs. The brief allows "Redis or supported queue alternative".
*Consequence.* We own roughly a few hundred lines of queue code and its tests.

### ADR-005 PostgreSQL as graph system of record, Neo4j optional
*Decision.* Entities and relationships are relational tables. A `GraphStore`
interface offers neighbourhood and path queries; the first implementation uses
recursive SQL and in-memory algorithms on case-sized subgraphs. Neo4j is an
optional projection, decided at a Phase 7 gate using measured graph sizes.
*Alternatives.* Neo4j as a required second database.
*Reason.* Evidence, permissions and graph must stay transactionally consistent.
A required second database would double installation and backup complexity on a
desktop. The brief says "Neo4j ... where justified".

### ADR-006 Server-side opaque sessions
*Decision.* A random 256-bit token per session, stored only as a SHA-256 hash.
Browsers get it in an `HttpOnly`, `SameSite=Strict` cookie; the CLI and desktop
shell use it as a bearer token. The CSRF token is an HMAC of the session token.
*Alternatives.* JWT access and refresh tokens.
*Reason.* Sessions can be listed, revoked and expired server-side at once, which
JWTs cannot do without a server-side list anyway. No signing key to protect.

### ADR-007 First run protected by a local setup token
*Decision.* While no user exists, the API accepts one administrator-creation
request, and only with a token written to a user-only file in the data
directory. The CLI can also create the first user directly.
*Alternatives.* Default credentials; an open bootstrap endpoint.
*Reason.* Default credentials are a known failure. An open endpoint could be
called by any web page the user visits during the first-run window.

### ADR-008 The API serves the web UI from the same origin
*Decision.* FastAPI serves the built single-page application.
*Alternatives.* A separate static server or the Vite dev server in production.
*Reason.* One port, no CORS in production, a strict content security policy,
and `SameSite=Strict` cookies work without exceptions.

### ADR-009 Tauri for the desktop shell
*Decision.* Tauri 2.
*Alternatives.* Electron.
*Reason.* The brief prefers a lightweight shell. Tauri uses the system WebView2
(present on Windows 11 and current Windows 10) and has a capability model that
keeps the remote page away from native commands.
*Cost.* Building it needs the Rust toolchain and MSVC build tools.

### ADR-010 One lifecycle implementation, file-based shutdown request
*Decision.* `omniosint start|stop|status|restart` implement process control.
Graceful shutdown is requested by writing a file in the run directory that both
processes watch; forced termination is the fallback.
*Alternatives.* Lifecycle logic in batch/PowerShell; POSIX signals.
*Reason.* Windows has no reliable equivalent of SIGTERM for a detached process
without a console. A file request behaves the same on every platform and can be
tested on Linux and Windows alike.

### ADR-011 Envelope encryption with a platform-protected master key
*Decision.* Secrets are encrypted with AES-256-GCM under a master key. On
Windows the master key is protected by DPAPI for the current user; elsewhere it
is a file readable only by the owner.
*Alternatives.* Plain `.env` files; a third-party keyring library.
*Reason.* The brief requires DPAPI or equivalent. One encryption format
everywhere, with only the key protection being platform-specific, keeps the
code small. The secret store also holds the object-store key (Phase 2) and
will hold provider credentials.

### ADR-012 PostgreSQL search first, OpenSearch optional
*Decision.* Full-text and trigram indexes in PostgreSQL until measurements show
they are insufficient.
*Reason.* A desktop installation should not need a JVM search cluster. The
search service sits behind an interface so the engine can change.

### ADR-013 Local content-addressed object store
*Decision.* Raw provider responses and uploaded files are stored under the data
directory by SHA-256, encrypted at rest, with retention metadata in PostgreSQL.
*Implementation (Phase 2).* Each object is compressed, then encrypted with
AES-256-GCM under a random key kept in the secret store; the associated data
binds the file to its hash. File names are an HMAC of the hash, so a directory
listing does not reveal what is stored. Because the key cannot leave the
machine's secret store, backups export objects decrypted and a restore encrypts
them again under the local key.
*Reason.* Deduplication and integrity checking come for free, and large blobs
stay out of the database.

### ADR-014 OpenAPI is the contract
*Decision.* The backend's OpenAPI document is the source of truth; frontend
types and the API reference are generated from it and checked in CI.

### ADR-015 Providers are adapters behind a registry
*Decision.* Intelligence modules never call a provider API directly. They ask
the provider manager for a capability; adapters declare capabilities, cost,
eligibility and rate limits as metadata.
*Reason.* Required by the brief, and it is what makes free-first routing, cost
approval and caching possible in one place.

### ADR-016 Third-party tools are detected, not bundled
*Decision.* Tools such as Nmap, Sherlock, Maigret, Gitleaks and TruffleHog are
optional, user-installed, version-checked and called through adapters.
*Reason.* Several have licences that restrict redistribution (Nmap's NPSL,
TruffleHog's AGPL), and the brief forbids installing software silently.

### ADR-017 Provider-neutral model interface with our own tool loop
*Decision.* See section 9.
*Alternatives.* A vendor's agent runner; a third-party agent framework.
*Reason.* Every tool call must pass our permission, scope and approval gates
and be recorded as evidence-linked history, across cloud and local models.

### ADR-018 A simulated provider, labelled by its registration
*Decision.* The pipeline is exercised end to end by a built-in `simulated`
adapter, off by default, that contacts nothing and generates data only in
documentation ranges. Whether a result is simulated is decided by the
provider's registration, not by anything the adapter returns, and the flag is
carried by evidence, entities, requests and jobs.
*Alternatives.* Mocks inside tests only; recorded responses from a real
provider.
*Reason.* Phase 2 must show the real pipeline working before any real provider
exists, without ever letting test data pass for a finding. Mocks alone would not
exercise the worker, the interface or the CLI; recordings would need a real
provider's terms and data.

### ADR-019 Outbound HTTP connects only to addresses it has checked
*Decision.* The shared HTTP client resolves names itself, checks every address
against the destination policy, and connects to the checked address (a custom
network backend under `httpx`). Redirects go through the same check.
*Alternatives.* Checking the hostname before the request and letting the HTTP
library resolve it again.
*Reason.* A second resolution can return a different, internal address (DNS
rebinding), which turns a provider call into a request to the local network.

### ADR-020 Scopes stand alone until cases exist
*Decision.* Phase 2 records scopes as their own objects, approved when they are
recorded with a written-authorisation statement and revoked rather than
deleted. Phase 3 attaches them to investigations.
*Reason.* No active operation may run without a scope, and the gate has to
exist before the first active capability does. Revocation instead of deletion
keeps every past active job explained.
*Outcome (Phase 3).* Scopes remain global objects; a case links to the ones its
owners attach, and active work in a case may use only those. Collection
outside any case can still use any active scope, as in Phase 2.

### ADR-021 Case roles on top of global permissions; unreadable cases do not exist
*Decision.* Global permissions decide what a user may do at all (`cases:read`,
`cases:create`, `cases:delete`, `evidence:review`, ...). Inside a case a
membership role decides how much: viewer reads, editor works (indicators,
collection, evidence, findings, notes, status), owner manages (details,
members, scopes, archive, reopen). `cases:read_all` (auditors) gives a viewer's
reach over every case, `cases:manage_all` (administrators) an owner's. A case
the caller cannot read answers "not found", never "forbidden".
*Alternatives.* Global roles only; per-object access lists.
*Reason.* The same analyst works on some cases and must not see others; a 403
would confirm that a case exists. Per-object lists would be far harder to
reason about and to audit.

### ADR-022 Case-owned collection is visible only through its case, and the cache is partitioned
*Decision.* Requests, jobs and evidence produced for a case carry its id.
Global endpoints (collection history, jobs, evidence, entities, dashboard
figures) show a user only what was collected outside any case or for a case
they may read, plus evidence attached to such a case. A cached result is reused
only inside the same case, or from collection made outside any case.
*Alternatives.* Global visibility of all collection, with cases as folders.
*Reason.* Without it, a non-member could read a confidential case's results
through Universal Search history, the evidence list or the cache (a "cached"
step would reveal that someone else looked the indicator up).

### ADR-023 Collection history is never edited
*Decision.* Evidence a collection attached to a case (`collected`, `reused`)
cannot be detached; only evidence an analyst attached by hand can. Archiving
and completing make a case read-only. Deleting a case is a soft delete with a
restore window; the purge removes the case's own records but keeps its
requests and jobs (unlinked), the evidence, the reviews and the audit trail.
*Reason.* "Preserve collection history" is an acceptance criterion, and the
evidence and audit stores are append-only by design (section 5).

### ADR-024 Verification is an append-only review log shared across cases
*Decision.* An analyst's verification decision is a new row in
`evidence_reviews` with a required rationale; the current status is the latest
row. A piece of evidence has one verification wherever it is used.
*Alternatives.* A status column on evidence (impossible: evidence is
append-only); a verification per case.
*Reason.* Every decision stays visible with who made it and why. Whether an
observation is true does not depend on which case looks at it.

### ADR-025 Case export is one hashed JSON document
*Decision.* An export is a single JSON document (case, members, scopes,
indicators, collection history, evidence with hashes and reviews, findings,
notes). The bytes sent are the bytes hashed; the SHA-256 is returned in a
header and recorded in the audit event. Raw responses are left out unless asked
for, and then included only masked.
*Alternatives.* Report formats (PDF, HTML) now.
*Reason.* A machine-readable, verifiable export is useful immediately and is
the input the Phase 13 reports are built from; masking by default follows the
rule that sensitive information is redacted unless a permitted user asks.

### ADR-026 Profiles are computed from evidence on request
*Decision.* A module's profile (domain, IP, ASN, email, phone, username) is
built when asked for, from the evidence the caller may read. Each fact cites
the evidence it came from; a fact worked out by OmniOSINT (a mail provider
recognised from host names, an SPF policy read from the record) is labelled
derived with its basis. Simulated evidence is left out and counted. Coverage
lists, per capability, whether it was collected, from the evidence's
transformation history.
*Alternatives.* Storing a profile per entity and updating it after each job.
*Reason.* A stored profile is a second copy of the evidence that can drift
from it, and would need its own access control: computed on request, a
profile can never say more than the evidence does, nor show a user what the
case rules hide (ADR-022).

### ADR-027 Adapters are tested on recorded real answers
*Decision.* Each adapter is run against its live service while it is written
(`verified_live`), and its tests replay recorded real exchanges
(`tests/fixtures/providers`, made by `scripts/dev/record_fixtures.py`). A
request nobody recorded fails the test. Individuals' details in registry
answers are replaced before a recording is written. No test calls a live
service.
*Alternatives.* Hand-written mock responses; live calls in CI.
*Reason.* Hand-written responses encode what the author believes a service
sends, which is exactly what goes wrong; live calls make CI depend on other
people's services and rate limits. Recordings are real and repeatable.

### ADR-028 Offline mode is declared by each adapter
*Decision.* Each adapter declares whether it uses the network
(`uses_network`). With `collection.offline_mode` on, every adapter that does
is disabled, says so in the plan and the interface, and nothing is sent.
*Alternatives.* A firewall rule; a list of allowed providers.
*Reason.* An analyst on a sensitive case needs to know that nothing leaves the
computer, and a declaration checked by the registry and the tests is
something the software itself can guarantee and explain.

### ADR-029 Concurrent jobs lock shared rows in one order
*Decision.* When a job stores its result it locks the raw responses by hash,
then the entities by type and key, in that order, in every job; a
serialisation failure or deadlock is retried a bounded number of times.
*Alternatives.* One job at a time; a table lock.
*Reason.* Jobs for the same target run together and mention the same
entities (a domain and its nameservers). A single global order makes
deadlocks impossible between them; the retry covers anything else.

### ADR-030 Usernames only through official public profile interfaces
*Decision.* Username lookups use each platform's documented public profile
API, keep only what the public profile shows, respect a holder's request not
to be indexed (Mastodon `noindex`, `discoverable: false`), and present every
match as a candidate. Account enumeration tools (Sherlock, Maigret) are
catalogued for Phase 9 as detected local tools, never bundled. (Superseded in
Phase 9 by ADR-049: they are excluded, because they fetch profile pages.)
*Alternatives.* Probing sign-up or password-reset pages; scraping profile
pages.
*Reason.* The brief forbids unauthorised scraping and anything close to
account access, and a matching name is not evidence that one person holds
both accounts.

### ADR-031 Adapters without a live account are built from documentation and say so
*Decision.* When no account is available to record real answers, an adapter is
built from the provider's published documentation (API reference, OpenAPI
description, official clients), tested against answers constructed in the
documented shapes, and marked `verified_live: false`, which the interface
shows as "Not verified live". Constructed answers use documentation addresses
and reserved names only. Opt-in live tests (`tests/live/`) run with real keys
from the environment and are what lift the label. Fields a provider does not
document are not read, and values it does not state (a transport, a cost) are
never filled in.
*Alternatives.* Waiting for accounts before building; writing fixtures from
memory of the API.
*Reason.* The brief asks for the providers and forbids fabricated provider
responses and capabilities. Building from documentation and saying so is
honest about the evidence; recording or live checks replace the constructed
answers as soon as an account exists.

### ADR-032 Provider keys are set through the API into the secret store
*Decision.* An administrator (`system:manage`) stores or removes a provider's
key through `PUT/DELETE /providers/{id}/credentials/{name}` or the Integrations
page. The value goes to the protected secret store (DPAPI on Windows) and is
never returned, logged or written to the audit trail. The audit event names
the credential and who changed it. Collection reads keys at call time, so a
change takes effect at once in the API and the worker. Keys a provider takes
in the URL are removed from every URL kept with the evidence.
*Alternatives.* Keys in the configuration file; command line only.
*Reason.* Configuration files are copied and shared, and the brief asks for
key configuration in the provider control centre with protected local storage.

### ADR-033 Modules choose their sources; agreement counts independent sources
*Decision.* Two modules may cover one entity type (an IP address's
registration, and its internet exposure); each draws on providers by catalogue
category, and the profile endpoints take the module. In the exposure profile,
providers are compared port by port, and agreement is counted by independent
source: a provider whose catalogue entry names an upstream (InternetDB:
Shodan) counts as that upstream.
*Alternatives.* One profile per entity mixing every provider; counting
providers rather than sources.
*Reason.* Mixed profiles bury what each provider said, and a provider that
repeats another's data would otherwise look like corroboration.

### ADR-034 Threat services give verdicts side by side, never one score
*Decision.* Each threat intelligence adapter records one `threat.verdict`
observation: the service's own status (flagged, not flagged, benign, no
record), its own summary in its own terms, tags, dates and a link to its page.
The Threat Intelligence profile lists the verdicts by service and counts how
many flag the indicator; it never combines them into a score. An allowlist
entry (OTX, AbuseIPDB, GreyNoise's known services) is "benign"; a popularity
rank is context, not innocence.
*Alternatives.* A weighted reputation score; only the worst verdict.
*Reason.* Services measure different things (engine detections, abuse
reports, scanning, community pulses); a combined number would state a
confidence no source gave.

### ADR-035 An SBOM is evidence; checking it sends only package URLs
*Decision.* An imported SBOM (CycloneDX or SPDX, JSON) is stored encrypted
with its raw bytes and recorded as a DOCUMENT keyed by its SHA-256, with one
observation per component that has a package URL and the dependency edges
between them. Nothing in it is executed or fetched. The optional OSV check is
an ordinary collection request for the document whose only option is the list
of versioned package URLs. File bodies have their own size limit
(`server.max_upload_bytes`, 20 MB) on the upload path only.
*Alternatives.* Keeping SBOMs outside the evidence store; resolving
dependencies from registries.
*Reason.* The brief asks for SBOM ingestion with evidence-backed results and
no data sent beyond what a lookup needs; registry resolution belongs to
Phase 12.

### ADR-036 Findings say whether a vulnerability was observed or verified
*Decision.* A finding has a kind: general, product observed or vulnerability
verified, with the vulnerability identifier for the last two. Product observed
needs real evidence of the observation; vulnerability verified needs cited
evidence whose latest review is "verified". Evidence that stops being verified
leaves the kind as the analyst set it, with a warning on the finding.
*Alternatives.* A free-text tag; inferring verification from version matches.
*Reason.* The acceptance criterion: a version in an affected range, a banner or
an SBOM line shows a product was observed; only an analyst's review of the
evidence shows the vulnerability is real.

### ADR-037 No graph database: PostgreSQL answers the graph (the ADR-005 gate)
*Decision.* The Phase 7 gate is decided against Neo4j. The relationship graph
is read through `GraphStore` from PostgreSQL only: neighbourhoods are expanded
one layer per query with the evidence aggregated per edge, and shortest paths
are found by a bidirectional breadth-first search over the same queries.
*Measurements.* `scripts/dev/graph_benchmark.py` on PostgreSQL 16 in the
development container, with synthetic entities wired at random (out-degree 4,
one evidence row per relationship):

| Entities | Relationships | 10 seeds, depth 1 | 10 seeds, depth 2 (cap 1,000) | Shortest paths, up to 6 steps |
|---|---|---|---|---|
| 10,000 | 39,990 | 69 ms median (181 ms max) | 460 ms (548 ms) | 77 ms (84 ms), 506 entities explored |
| 50,000 | 199,991 | 88 ms (156 ms) | 530 ms (564 ms) | 174 ms (204 ms), 905 explored |

A case's graph is typically tens to a few hundred entities; the drawn graph is
capped at 1,000. Growing the store five times added about 25% to each query.
*Alternatives.* A Neo4j projection kept in step with the relational tables.
*Reason.* The numbers are well inside interactive limits at sizes far beyond a
desktop installation's, and a second database would have to repeat every
permission and retention rule that the relational queries apply directly.
The interface stays; the gate is re-run if a measured installation exceeds
these sizes (RISK_REGISTER T-09).

### ADR-038 A relationship's status is derived from the evidence the reader may see
*Decision.* Relationships store their type, endpoints, origin (reported by
evidence, or asserted by an analyst in one case) and an analyst decision, but
no status. Status is derived per request: derived (from the identifiers),
candidate (inferred by a provider, or an assertion with no evidence), observed
(one source, or sources sharing an upstream), supported (two or more
independent sources), needs review (disputed evidence), or the analyst's
decision. Verified needs cited evidence reviewed as verified. Inferred
relations (reported vulnerabilities, candidate accounts, number range holders)
stay candidates until an analyst verifies them.
*Alternatives.* A stored status updated by triggers.
*Reason.* Readers see different evidence (case scopes, simulated data,
retention purges); a stored status would show one reader's view to another and
go stale when evidence is purged. "Candidate and confirmed relationships look
different" can only hold if confirmed means an analyst's verified decision.

### ADR-039 Entity resolution merges by pointer and can always be undone
*Decision.* Merge candidates come from identifier rules (a name and its
`www.` form; an IPv4-mapped IPv6 address and the IPv4 address) or from an
analyst's proposal. Only an analyst with `entities:resolve` merges, with a
rationale and cited evidence (not needed when an identifier rule found the
pair; people and organisations need verified evidence). A merge sets
`merged_into_id` on the absorbed entity; nothing is moved or deleted, the
graph draws the survivor with its aliases, and an unmerge clears the pointer.
*Alternatives.* Rewriting foreign keys to the survivor.
*Reason.* The brief: resolution never merges on a name, username, avatar or
location alone, and every analyst decision must be reversible and audited.

### ADR-040 Internal addresses and devices belong to the network they were found in
*Decision.* An address that is not globally routable (RFC 1918, shared address
space, link-local, unique local and the like), a prefix of such addresses, and
every device (router, switch, firewall, access point, server, endpoint) is
keyed with the network context it was observed in: `10.0.0.1@scope:<scope id>`.
The context is the authorised scope that discovery ran in or that a file was
imported into. Public addresses never get a context and keep their bare key.
A private address seen outside any scope (a DNS answer, a provider's report)
stays bare and is drawn as "not placed in a network". Zones follow from the
key: the public Internet, one internal network per context, and unplaced.
Entity resolution refuses to propose or merge across the internet and internal
zones, and a device identifier (a MAC address, a chassis id, a name) only
matches another device in the same context (`omniosint.net.context`).
*Alternatives.* One entity per address with the network as an attribute; a
separate device table outside the entity graph.
*Reason.* The acceptance criterion: public assets are never confused with
private devices. 10.0.0.1 in two customers' networks is two machines; a key
that carries the network keeps them apart in every query, merge and export
without each reader having to remember to filter.

### ADR-041 Discovery uses tools the user installs, inside a scope, on the ports it permits
*Decision.* Active discovery is two adapters: Nmap (host discovery and TCP
connect scans, with the executable the user installed; OmniOSINT never
installs it) and a read-only SNMPv2c walk of a fixed list of MIB-II, IF-MIB,
IP-MIB and LLDP-MIB tables, written in-house over GETBULK. Both are active
operations: they need an authorised scope that covers the target and an
approval, and each job records the ports it contacts so the scope's port rules
are checked per port (a scope that permits 22 and 80 blocks a default port
list and accepts `{"ports":[22,80]}`). Nmap runs with a fixed argument list
and no shell, limits on rate, time and hosts, and its XML is parsed with
defusedxml. The SNMP community is sent only in requests and never stored;
sysContact is never read. Offline mode disables both.
*Alternatives.* Bundling a scanner; ARP and traceroute probes now; SNMPv3.
*Reason.* The brief excludes unauthorised internal discovery and silent
installs. A scope that names a range and ports is the only authorisation the
platform can check, so every packet it sends must be traceable to one. ARP,
traceroute, packet capture and SNMPv3 moved to Phase 12, and are not built (left for after the first release).

### ADR-042 Topology edges are evidence that a source reported, and nothing else
*Decision.* The topology view is the relationship graph (ADR-038) filtered to
relations a source reported (`basis = evidence`), not inferred, with status
observed, supported or verified, and with derived edges left out. Analyst
assertions, provider inferences and candidates stay in the relationship graph
and are not drawn as links. Device links come from what a device reported about
itself (SNMP, `lldpcli show chassis`) or about its neighbours (LLDP and CDP
tables); a neighbour table says what that device saw, not that the link is
up now. Imports of LLDP/CDP and Nmap files are evidence like any other: the
file is kept encrypted with its hash, nothing is contacted, and an Nmap file's
hosts outside the scope are dropped with a warning.
*Alternatives.* Inferring links from shared subnets or traceroute hops;
drawing candidates dashed as the relationship graph does.
*Reason.* The acceptance criterion: edges represent supported observations
only. A network map is read as fact by whoever repairs or attacks the network,
so a link nobody observed has no place on it.

### ADR-043 Cloud attribution says whose range an address is in, not who uses it
*Decision.* Six operators publish their address ranges as files (AWS, Google
Cloud, Oracle Cloud, Cloudflare, Fastly, DigitalOcean); one keyless adapter per
operator downloads the official file, caches it and reports whether an address
is in a listed range, with the service and region the file names. A match is
recorded as "in a range published by <operator>": the operator, never the
customer. No match means only that the address is not in that operator's
published list. Private addresses are never looked up. Azure (whose list is a
weekly download behind a confirmation page) was deferred to Phase 12 and is not built (left for after the first release).
*Alternatives.* WHOIS-based guessing; commercial attribution services.
*Reason.* "Do not fabricate relationships": a cloud range shows who runs the
network, and anyone can rent an address in it.

### ADR-044 Submitted files are parsed in a separate, limited process
*Decision.* Images and documents an analyst submits are read by
`omniosint.files.worker`, started for each file as an isolated interpreter
(`python -I`) with a minimal environment, the file on standard input and a
wall-clock timeout (`files.parse_timeout_seconds`); on Linux and macOS the worker
also lowers its own memory and CPU limits (`files.parse_memory_mb`) before
reading. The type is detected from the content, never the name; executables,
legacy Office, RTF, HEIF and archives are refused with a reason. Images are
capped in pixels (decompression bombs), PDFs in pages, text in characters.
Nothing in a file is run, rendered or fetched: no macros, scripts, remote
images or links. The service sees a result, a refusal or a failure, never an
exception from a parser. The file is then stored encrypted as evidence.
*Alternatives.* Parsing inside the API process; a container per file.
*Reason.* Acceptance: "uploads are parsed safely within limits". Parsers of
complex formats are a common attack surface; a crashed or hung worker cannot
take the service with it, and a container runtime is not assumed on Windows.

### ADR-045 Names a file claims never become entities
*Decision.* Authors, editors, companies, camera owners and similar names in
file metadata are kept as attributes of the file. Only identifiers with a
defined form (e-mail addresses, domains, URLs, IP addresses and networks, ASNs,
hashes, packages, CVEs, LEIs, DOIs, ORCID iDs, and coordinates written into an
image) found in a file become related entities (`mentions`, `links_to`,
`embedded_location`); two images with close perceptual hashes are linked by an
inferred `visually_similar_to`, never as the same image or the same source.
*Alternatives.* Person entities from document authors; merging images on a
perceptual-hash match.
*Reason.* "No unsupported identification claim is generated" and entity
resolution never merges on a name: a metadata name is whatever the software
or its user typed.

### ADR-046 A map point says what kind of location it is
*Decision.* The map draws evidence only, in three layers: positions stated in a
file (EXIF GPS), estimates of where an IP address's network is, and places an
analyst looked up. Each point carries its accuracy and a caveat ("a position
the file states, not proof that any person was there"; "the provider's estimate
of the network"), its time where one is stated, and links to its evidence. Case
filters and permissions are the evidence's own. There is no live tracking and
no locating of people or devices. Map tiles are off until an administrator sets
a tile server (`geo.tile_url`, HTTPS only), because the browser sends that
server the area being viewed; the security policy allows only that origin.
Place names come from Nominatim on request, cached for a day and audited.
*Alternatives.* A bundled public tile server; one "location" layer.
*Reason.* Locations of different kinds mean different things; drawing them
alike would invent a claim. A default tile server would disclose what an
analyst looks at to a third party without consent.

### ADR-047 Registry identifiers are checked; names give candidates
*Decision.* LEIs (ISO 17442, ISO 7064 mod 97-10), DOIs and ORCID iDs (ISO 7064
MOD 11-2) are indicator types recognised only with valid check digits; each is a
strong reading and keys its entity. A registry or index searched by name
(GLEIF full text, Companies House) answers candidates, related by the inferred
`name_matches`; a news article that names an organisation is related by the
inferred `mentioned_in`. Parent relations come from what an entity reported to
GLEIF, at the corroboration level GLEIF states. Company officers, owners and
other people in registries are never looked up. OpenAlex author records are its
own automatic grouping; the profile shows when its name differs from the
researcher's ORCID record.
*Alternatives.* Treating the best name match as the organisation; scraping
registries for officers.
*Reason.* "Do not fabricate identities or relationships": organisations share
names, and a person's role in a company is beyond what this module needs.

### ADR-048 Contact details are removed from stored answers
*Decision.* Where a source returns personal contact details the module does not
need, they are removed from the raw answer before it is stored, and the
removal is recorded in the answer (`omniosint_withheld`): e-mail and postal
addresses in ORCID records, and the addresses of sole proprietors in GLEIF
records and search results. Hashes are taken of what is stored.
*Alternatives.* Redacting only in the interface.
*Reason.* "Sensitive information must be redacted by default"; data that is
never stored cannot leak through an export, a backup or a raw-response view.

### ADR-049 Usernames are checked only through official APIs
*Decision.* Username platforms are queried through their own public APIs
(GitHub, GitLab, Codeberg, Hacker News, Keybase, Bluesky, mastodon.social,
DEV). Sherlock and Maigret are excluded: most of their checks fetch profile
pages and infer an account from the page, which many sites' terms forbid.
*Alternatives.* Running them as local tools.
*Reason.* No unauthorised scraping or circumvention of provider restrictions.

### ADR-050 The AI engine's own tool loop, run by the worker
*Decision.* OmniOSINT runs the agent loop itself on the Messages API (and the
OpenAI-compatible chat API for local models), in the worker, with sessions
leased from the database like collection jobs.
*Alternatives.* A hosted agent service; an SDK tool runner; an agent framework.
*Reason.* Every tool call must be checked against the user's permissions and
the case, approved by an analyst where it changes anything, recorded, and
resumable after a restart or a wait for approval of hours or days. A hosted
agent would hold case data outside the user's control and could not reach the
local service layer; a tool runner has no pause for human approval between a
call and its execution.

### ADR-051 Neutral messages, with the provider's own form kept for replay
*Decision.* Conversations are stored in a neutral form (text, tool calls, tool
results) that the engine and the interface read, and each assistant message
also keeps the provider's exact content blocks (`native`), sent back unchanged
on the next request. Blocks written before a server-side refusal fallback that
must not be sent back are dropped from `native`, and their tool calls are not
run.
*Alternatives.* Storing only the neutral form; storing only the native form.
*Reason.* Claude's thinking blocks must be passed back unchanged in an
append-only conversation; the neutral form keeps the engine independent of
any one provider.

### ADR-052 Findings are verified by code, not by another model
*Decision.* After the report, each finding is checked deterministically: it
must cite at least one evidence identifier, every identifier must be evidence
the user may see, and every one must have been returned by a tool during the
session. Findings that fail are stored and shown as flagged claims with the
reasons. Supported findings become case findings only when an analyst promotes
them, as candidates, after their evidence is attached to the case.
*Alternatives.* A verification agent (a model judging the report).
*Reason.* A model judging another model's claims can be wrong in the same way;
the check that matters for "every result links to evidence" is exact and
cheap. Whether the evidence means what the finding says remains an analyst's
judgement, which promotion keeps with a person.

### ADR-053 Local-only by default; cloud use needs a key and per-case consent
*Decision.* `ai.local_only` is on by default and the cloud adapter is never
built while it is. Turning it off is not enough: a key must be stored and the
case's owner must consent, after reading the provider's data note, which is
stored with the consent. Before every cloud request the adapter checks again
that local-only mode is off and consent is active. The local adapter refuses
any address outside `ai.local.allowed_networks`, and public networks cannot be
listed there.
*Alternatives.* A global switch only; consent per user.
*Reason.* "Do not transmit sensitive investigation information to external AI
providers without an explicit configuration and appropriate user consent";
case data belongs to the case, so its owner decides, and withdrawing consent
must take effect immediately.

### ADR-054 A scripted simulated model, labelled everywhere
*Decision.* A built-in "model" follows a fixed script that calls the engine's
tools in order, so the whole pipeline can be exercised with no model and
nothing contacted. It is off unless `ai.simulated` is set; its sessions are
flagged simulated from creation (a database constraint enforces this), its
text is prefixed "[Simulated model]", its report always includes a claim
without evidence so flagging is visible, and its findings can never be
promoted.
*Alternatives.* Testing only against recorded model answers.
*Reason.* Browser journeys and demonstrations need the real engine end to
end; a simulated result must never pass for a real one.

### ADR-055 A watch is a passive collection on a schedule, run as its owner
*Decision.* A watch stores what to collect, how often and for which
investigation. The worker's scheduler claims due watches (`FOR UPDATE SKIP
LOCKED`), and each run submits an ordinary collection request: passive, free
sources first, the cache bypassed, and approval-needing steps left out. It runs
with the permissions of the user who set the watch up, checked at every run; a
missing user, a lost permission or a case the user can no longer change pauses
the watch with the reason, and a paused or awaiting-review case skips the run.
Runs are capped per hour across all watches.
*Alternatives.* A separate monitoring collector with its own adapters and
storage; system-owned watches.
*Reason.* "Scheduled jobs respect quotas and rate limits": reusing the
collection pipeline means the provider manager's quotas, rate limits and
circuit breakers apply unchanged, and every observation is ordinary evidence
with provenance. Running as a person keeps the access model whole.

### ADR-056 An alert compares a series with its own previous observation
*Decision.* Evidence is grouped into series by provider, source, kind and
entity. A run's observation is compared with the most recent earlier
observation of the same series in the watch's recent runs; the first is a
baseline and raises nothing. Volatile values are reported as context, never as
changes. An alert stores both evidence identifiers and their collection times.
*Alternatives.* Comparing with the first observation ever; comparing across
providers.
*Reason.* Providers disagree with each other for reasons that are not changes;
comparing a source with itself is the only comparison that means "this source
now reports something different". The exact moment of a change is unknown and
the alert says so.

### ADR-057 Notifications are minimal unless an administrator chooses otherwise
*Decision.* A notification carries the alert identifier, severity, the watch's
name, the investigation identifier, whether the data is simulated and, when
`monitoring.public_url` is set, a link. Titles and explanations, which name the
watched indicator, are included only with `monitoring.notification_detail:
full`. Webhooks are signed (`X-OmniOSINT-Signature`, HMAC-SHA256), refuse
redirects and go only to the configured address through the guarded client;
e-mail requires STARTTLS except on loopback. Offline mode sends nothing.
*Alternatives.* Full alert text by default.
*Reason.* "Sensitive information must be redacted by default": a chat channel
or mailbox is outside the investigation's access control.

### ADR-058 Lookalike and feed checks run only when chosen
*Decision.* Lookalike names are generated locally (`brand/lookalikes.py`:
twelve techniques, taken in turn, at most 400 names) and checked in DNS through
the configured resolver: name servers first, then addresses and mail servers
for the names that exist. Feeds are fetched through the guarded client and
parsed with `defusedxml`; linked pages are never fetched. Both capabilities are
marked `when_named`: they appear in a plan only when their provider is chosen,
as lookalike and feed watches do.
*Alternatives.* Registrar or zone-file feeds (paid); making them part of every
domain or URL search.
*Reason.* A lookalike check is up to three DNS queries per name; doing that on
every search would be a surprise to the user and to the resolver. A
registration says nothing about who registered a name or why, and the
observation says so.

### ADR-059 Workflows are fixed stage types, versioned, run as a person
*Decision.* A workflow is a list of stages of five types: collect, extract
related entities, filter, set up watches, write a note. Each stage reads the
indicators of the run's input or an earlier stage; extraction reads a collect
stage. Definitions are validated when saved and every change adds an
immutable version. A run is started by a user with `collection:run` and edit
rights on the case, and every stage acts with that user's current permissions
and case rights; collection is passive with approval-needing steps left out,
as for watches.
*Alternatives.* User-written scripts or expressions; a general graph of
branches and joins; system-owned runs.
*Reason.* Scripts would run arbitrary code inside the platform, and arbitrary
graphs make "what did this run do" hard to answer. Fixed stages cover the
brief's pipelines (collect, pivot to related entities, narrow, watch,
summarise) and keep every action one the user could take by hand.

### ADR-060 A run records every attempt and resumes from what it recorded
*Decision.* Each stage attempt is a row (`workflow_run_steps`) with its input,
recorded progress (`state`), output, error, whether it may be retried, and the
time of the next attempt. Retryable failures (unexpected errors, lookups that
all failed) wait `retry_base_seconds × 2^(attempt−1)` and are tried again up to
`max_attempts`; a new attempt starts from the previous attempt's input and
progress. Progress is saved before side effects are awaited. The runner leases
a run (`lease_owner`, `lease_expires_at`) so two workers never advance it
together. An analyst can retry a failed run's failed stage or cancel a run
before its next stage.
*Alternatives.* Re-running a failed stage from scratch; a job queue per stage.
*Reason.* "Failed stages retry safely": a retry must not submit lookups twice,
create duplicate watches or write a second note, and an analyst inspecting a
run must see every attempt, not only the last.

### ADR-061 Analytics count records and describe structure, nothing more
*Decision.* Analytics are counts over collection jobs, evidence, alerts,
workflow runs and investigations visible to the reader, per day and category,
with failure rates and median durations per provider, entities found in more
than one visible investigation, and a case graph's components, density, degree
and betweenness centrality (Brandes, normalised; skipped above 1,500
entities). Simulated evidence is counted apart.
*Alternatives.* Risk scores, forecasts or anomaly detection.
*Reason.* "Do not fabricate statistics": every figure is a count a user can
check against the records. Centrality says how the collected data is
connected, not how important an entity is, and the page says so.

### ADR-062 Two navigation sections, drawn without new libraries
*Decision.* Workflows (Operations) and Analytics (Analysis) are sections of
their own, making 22. The workflow diagram (stage cards with SVG connectors)
and the charts (stacked daily bars with a table view, ranked bars) are drawn
with plain SVG and HTML; their colours are tokens checked for colour-vision
deficiency in both themes.
*Alternatives.* React Flow for the diagram and Recharts for the charts, as
planned in Phase 0.
*Reason.* A pipeline that runs in order is a column, not a free-form graph, and
the analytics need two chart forms. Two libraries and their dependencies would
add more to audit than the code they replace.

### ADR-063 Report types are code; one document, five renderings
*Decision.* Five report types (case summary, findings, evidence register,
entities, collection log) are defined in code. Each builds one document from
the case export the reader may see: sections of paragraphs, notices, facts,
tables and evidence references, plus the evidence register and findings with
their references. HTML, PDF, JSON, CSV and STIX are written from that
document. Values that look like credentials are masked by default; raw
provider responses are never included, only their hashes; supported findings
are kept apart from candidates and rejected findings are left out unless
asked for.
*Alternatives.* User-editable templates (Jinja2 or similar); one renderer per
format working from the database.
*Reason.* "Reports include evidence references": building the references once
means every format cites the same evidence the same way. Templates written by
users would be code running over case data and could drop the references or
the simulated labels; they can come later if needed.

### ADR-064 An in-house PDF writer with the standard fonts
*Decision.* PDFs are written by `reporting/pdf_writer.py`: PDF 1.4, A4,
Helvetica, Helvetica-Bold and Courier with WinAnsi encoding and their AFM
widths, wrapped text, tables with repeated headers, the TLP label at the top
and bottom of every page and "page N of M". Characters outside Windows-1252
are drawn as ? and the first page says so.
*Alternatives.* ReportLab, WeasyPrint (needs Pango and Cairo on Windows),
headless Chromium printing.
*Reason.* The layout is simple and fixed, and about 400 lines avoid a large
dependency, native libraries on Windows or a browser process. The cost is
scripts beyond Western European; the HTML and JSON forms keep every character.

### ADR-065 STIX output describes observations and findings, never indicators
*Decision.* The STIX 2.1 bundle has a producer identity, the TLP marking
definition, cyber observables with deterministic identifiers (UUIDv5 in the
STIX namespace) for domains, addresses, e-mail addresses, URLs, autonomous
systems, single-hash files and user accounts, an observed-data object per
evidence record (with its source, times, hash and a simulated flag), a
vulnerability object per CVE, a note per finding citing its observed data, and
a grouping (context "unspecified") holding everything.
*Alternatives.* Indicator objects with patterns; reports with
`report_types`.
*Reason.* An indicator says "this is malicious"; OmniOSINT's evidence says
"this was observed". Mapping findings to notes keeps their status and wording
without turning a candidate into a detection rule. The bundle was checked
against the stix2 library (identifiers, markings, required properties).

### ADR-066 Backups sealed with a passphrase
*Decision.* `backup create --encrypt` writes the archive to a private
temporary folder, verifies it, and seals it: a key from the passphrase with
scrypt (N=2^17, r=8, p=1, random salt), the archive in 1 MiB chunks each
encrypted with AES-256-GCM under a nonce of a random prefix, the chunk number
and a last-chunk flag, with the JSON header (parameters and a non-secret
summary) as associated data. Verify and restore decrypt to a private temporary
folder that is removed afterwards. The passphrase comes from a prompt or
`OMNIOSINT_BACKUP_PASSPHRASE` and is never stored. Reports are included in
backups and re-encrypted under the restoring installation's key, like raw
responses.
*Alternatives.* A key from the secret store (lost with the machine); zip
encryption (ZipCrypto is broken, AES zip needs a non-standard library); age or
GPG (an external tool to install).
*Reason.* A backup is most needed when the machine is gone, so its key cannot
live on the machine. Chunking keeps memory flat for large dumps; numbering and
flagging the last chunk detects reordering and truncation, which a single GCM
stream per chunk would not.

### ADR-067 Retention is off by default; purges are audited
*Decision.* `reports.retention_days` and `audit.retention_days` (at least 30)
are unset by default, so nothing is deleted. When set, housekeeping deletes
older reports (and their files at once) and older audit events, inside a
transaction that opts in to the audit table's delete guard, and records the
purge as a new audit event. Files no report refers to are removed after an
hour.
*Alternatives.* A default retention period.
*Reason.* Deleting records is a data-handling decision for the owner, and the
audit trail is evidence of what happened; the purge itself must stay visible.

### ADR-068 The desktop shell lives in the notification area
*Decision.* The shell builds a tray icon whose menu shows the service's state
(starting, running at its address, could not start, stopped), Open and Quit.
Closing the window hides it; the first time, a notification says OmniOSINT is
still running. Where no tray is available (some Linux desktops), closing quits
as before.
*Alternatives.* Closing quits (the earlier behaviour); a tray with service
controls such as restart.
*Reason.* Monitoring and workflows run in the background; a closed window
should not stop the service the shell started, and the shell must still be
visibly running. Restart and stop stay in the status page and the command line,
where their effect is explained.
*Consequence.* Quit is the only way to stop a service the shell started without
the command line.

### ADR-069 Alert notifications come from the web interface, with counts only
*Decision.* The interface raises a system notification through the browser's
Notification API when the number of open alerts it polls (every minute)
rises. It is off until the user turns it on under My account, which also asks
the browser for permission; the choice is stored in that browser only. The
text holds counts and the highest severity, nothing about a case, a watch or an
indicator. Alerts open at load are the baseline and never notify.
*Alternatives.* The desktop shell polling the API (it has no session and
should not get one); a push channel from the server.
*Reason.* The operating system's notification centre is visible to anyone at
the screen and may be synced elsewhere, so it gets the same minimal content as
default webhook notifications. Using the interface's own session keeps
permissions exactly as they are.
*Consequence.* Notifications appear only while the interface is open in a
browser on that computer. The interface tests stub the browser API; neither a
real browser's nor the desktop shell's WebView2 display has been tested. An alert that opens while another closes between two
polls is not announced.

### ADR-070 Release dependency policy
*Decision.* Every published vulnerability in a shipped dependency fails CI:
`pip-audit` (runtime lock), `npm audit` (web interface and desktop shell) and
`cargo audit` (both Rust lock files). An advisory with no fixed release may be
exempted only by its identifier, with the reason in the workflow and in
RISK_REGISTER S-11. Nothing shipped may be under a strong copyleft licence or an
unknown licence; a unit test classifies the licences of the Python runtime and
the bundled npm packages.
*Alternatives.* Periodic manual audits.
*Reason.* The audits found real advisories in Phase 3 and Phase 14 that the
other checks did not.

## 16. Runtime dependencies

The exact, hash-pinned set is in `requirements.txt` (backend) and
`frontend/package-lock.json` (frontend). A generated inventory with licences is
in [DEPENDENCIES](DEPENDENCIES.md).

| Area | Dependency | Purpose |
|---|---|---|
| API | FastAPI, uvicorn, Pydantic | HTTP API, validation, OpenAPI |
| Data | SQLAlchemy, asyncpg, Alembic | ORM, driver, migrations |
| Cache | redis | Optional Redis client |
| Security | argon2-cffi, cryptography | Password hashing, authenticated encryption |
| Configuration | pydantic-settings, PyYAML, platformdirs | Layered settings, data directory |
| Operations | structlog, psutil, httpx | Logging, process control, health checks |
| AI | anthropic | Claude through the official Anthropic SDK (local models use httpx) |
| Intelligence | dnspython, phonenumbers, publicsuffixlist, email-validator | DNS queries and DNS over HTTPS, phone number metadata (offline), registrable domains, address parsing |
| CLI | Typer | Command-line interface |
| Web UI | React, React Router, TanStack Query, Zustand, Tailwind CSS, Radix UI primitives, cmdk, lucide-react | Interface |
| Desktop | Tauri 2, tauri-plugin-notification, serde | Desktop shell |

Tenacity, Celery, Neo4j drivers, OpenSearch clients and the visualisation
libraries named in the brief are deliberately not installed yet; each is added
by the phase that first uses it.
