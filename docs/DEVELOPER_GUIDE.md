# Developer guide

Read [ARCHITECTURE.md](ARCHITECTURE.md) first. This guide covers the working
setup, conventions and checks.

## Setting up

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pip install --no-deps -e .
(cd frontend && npm ci)
```

A PostgreSQL server is needed for anything beyond the unit tests. Create a
development database and two test databases (their names must contain `test`
or `e2e`, because the test tools drop their schema):

```sql
CREATE ROLE omniosint LOGIN PASSWORD 'dev-password' CREATEDB;
CREATE DATABASE omniosint OWNER omniosint;
CREATE DATABASE omniosint_test OWNER omniosint;
CREATE DATABASE omniosint_e2e OWNER omniosint;
```

```bash
.venv/bin/omniosint secrets set database.password
.venv/bin/omniosint db upgrade
```

## Running in development

```bash
OMNIOSINT_ENVIRONMENT=development .venv/bin/omniosint serve --reload   # API on :8765, /api/docs enabled
(cd frontend && npm run dev)                                            # interface on :5173
```

The Vite development server forwards `/api` to the backend without changing
the `Host` header, so the backend's host and origin checks pass without extra
configuration.

## Tests

| Suite | Command | Needs |
|---|---|---|
| Backend unit | `pytest tests/unit` | nothing |
| Backend integration, security, lifecycle | `pytest` | `OMNIOSINT_TEST_DATABASE_URL` |
| Database bootstrap | (part of `pytest`) | `OMNIOSINT_TEST_ADMIN_DATABASE_URL`, a role allowed to create roles |
| Redis check | (part of `pytest`) | `OMNIOSINT_TEST_REDIS_URL` (optional) |
| Coverage | `pytest --cov` | as above; measures subprocesses too |
| Frontend | `cd frontend && npm test` | nothing |
| Browser end-to-end | `OMNIOSINT_E2E_DATABASE_URL=... scripts/dev/run-e2e.sh` | a disposable database, Chromium; the script enables the simulated provider for that run |
| Desktop control library | `cargo test --manifest-path desktop/backend-control/Cargo.toml` | Rust |
| Live provider checks (opt-in) | `OMNIOSINT_LIVE_TESTS=1 pytest tests/live` | network; keys in `OMNIOSINT_LIVE_*` variables for the keyed providers |

Example:

```bash
export OMNIOSINT_TEST_DATABASE_URL=postgresql://omniosint:dev-password@127.0.0.1:5432/omniosint_test
.venv/bin/pytest -q
```

Without the variable, the database tests are skipped and say why.

Tests run with offline mode on unless a test turns it off
(`make_settings(..., collection={"offline_mode": False})`), and those that
collect answer every request from recordings, so no test contacts a provider.
`tests/conftest.py` loads libphonenumber's range tables before measurement
starts: on Python 3.12 importing them under a trace function (coverage) takes
minutes instead of a fraction of a second.

Test layout:

* `tests/unit` - no external services.
* `tests/integration` - API, services and command line against PostgreSQL.
* `tests/security` - host and origin checks, CSRF, injection, traversal,
  secret leakage, body limits, outbound HTTP (SSRF, DNS rebinding, redirects).
* `tests/end_to_end` - starts and stops the real processes.
* `tests/fixtures/providers` - recorded real provider answers, replayed by
  `tests/replay.py` (see [Recorded provider answers](#recorded-provider-answers)).
* `frontend/src/**/*.test.tsx` - components and routing with a mocked API.
* `frontend/e2e` - Playwright journeys against a real backend.
* `tests/fixtures/network` - discovery output recorded in the discovery test
  lab, and Cisco text built from Cisco's documented layout.

### Discovery test lab

The Nmap, SNMP and LLDP fixtures were recorded against real Nmap 7, net-snmp
`snmpd` and `lldpd` running in a private network that
`scripts/dev/discovery-lab.sh` builds out of Linux network namespaces (root
only; nothing leaves the machine):

| Namespace | Addresses | Runs |
|---|---|---|
| (host) | `labbr0` 10.77.0.1/24 | Nmap |
| `lab-r1` | 10.77.0.2/24, 10.77.1.1/30 | `snmpd` (community `omni-lab-ro`, read-only, from 10.77.0.0/24), `lldpd` with the SNMP AgentX subagent |
| `lab-h1` | 10.77.0.3/24, 10.77.1.2/30 | `lldpd`, listeners on TCP 22 and 80 |

To record again: build the lab, then run, as root on the host,
`nmap -sn -oX - 10.77.0.0/24` and `nmap -sT -p 22,80 -oX - 10.77.0.3` (the
two Nmap fixtures), `ip netns exec lab-h1 lldpcli -u /run/omnilab/lldpd-h1.sock -f json show chassis show neighbors details`
(the lldpd fixtures), and walk lab-r1 with `omniosint.net.snmp` as
`tests/unit/test_phase8_discovery.py` does (the SNMP fixture, which keeps the
answers but never the community). The unit tests replay the SNMP walk through
a UDP stand-in agent and run a stand-in `nmap` script that prints the recorded
XML, so they need neither the lab nor Nmap. `sudo scripts/dev/discovery-lab.sh down` removes the lab.

## Checks before committing

```bash
.venv/bin/ruff check src tests scripts
.venv/bin/ruff format --check src tests scripts
.venv/bin/mypy
.venv/bin/pytest -q
(cd frontend && npm run lint && npm run typecheck && npm test && npm run build)
python scripts/dev/gen_docs.py --check
```

CI (`.github/workflows/ci.yml`) runs all of these, the browser tests, a Windows
install-and-lifecycle job and a Windows desktop build.

## Conventions

### Backend

* **Layers:** routers -> services -> core -> database. Routers contain no
  business logic. Services take an `AsyncSession` and commit their own unit of
  work, including the audit event.
* **Errors:** raise an `OmniError` subclass with a stable `code`. Never return
  error dictionaries by hand.
* **Permissions:** every protected endpoint declares its permission with
  `require(Permission.X)` and `openapi_extra=permission_doc(...)`. New
  permissions are added to `auth/permissions.py` and to the roles that need
  them; `db upgrade` synchronises the database.
* **Database changes:** change the models, then add an Alembic migration in
  `src/omniosint/database/migrations/versions/`. A test fails if models and
  migrations disagree. Migrations must also downgrade.
* **Case access:** anything that reads or changes an investigation goes through
  `cases.service.open_case(session, case, caller, need)` with the smallest need
  (`read`, `edit` or `manage`); it answers "not found" for a case the caller may
  not read. Routers build the caller with `api.deps.caller_of(principal)`; the
  command line uses `Caller.local_operator()`.
* **Case visibility:** any list or lookup of collection requests, jobs,
  evidence or entities outside a case must take the `Visibility` from
  `cases.access.visibility_for(session, caller)`, or it would show one case's
  data to non-members. Dashboard counts too. The tests in
  `tests/integration/test_investigations_api.py` check every global endpoint
  that exists today; add a check there for a new one.
* **Case history:** record case events with the case's `investigation_id` on
  the audit event (the service helper `_audit` does), so they appear in the
  case's activity log.
* **Time:** timezone-aware UTC only (`core.timeutil.utcnow`).
* **Identifiers:** UUIDv7 (`core.ids.uuid7`) for append-heavy tables.
* **Secrets:** never in settings files, logs, API responses or exceptions.
* **Honesty:** a feature that is not built is reported as planned
  (`NotImplementedYet`, the feature registry), never simulated. The one
  exception is the simulated provider, which exists to test the pipeline: it is
  off by default, contacts nothing, and its output is marked by its
  registration and labelled everywhere (ADR-018). Generate no data anywhere
  else.

### Frontend

* Server state in TanStack Query (`src/api/queries.ts`), interface state in
  Zustand (`src/stores`). Do not copy server data into stores.
* API types come from the backend: after changing the API run
  `omniosint openapi -o frontend/src/api/openapi.json` and `npm run gen:api`.
  A backend test fails if the copy is stale.
* The navigation is defined once in `src/lib/navigation.ts`; whether a section
  is built comes from `GET /system/features`.
* No inline scripts: the backend's Content-Security-Policy forbids them.
* Design tokens are CSS variables in `src/styles/index.css`; use the Tailwind
  names (`bg-surface`, `text-fg-muted`, ...) rather than raw colours.

### Adding a provider adapter

Providers are adapters behind the provider framework. An adapter never stores
data, opens its own HTTP connections or rate-limits itself. See
[PROVIDERS.md](PROVIDERS.md) for the contract; `providers/simulated.py` is a
complete example.

1. Read the provider's official API documentation and terms. Only documented
   endpoints and authentication; nothing behind a login or anti-abuse control.
2. Subclass `IntelligenceProvider` in `src/omniosint/providers/<id>.py`. The
   `id` is the catalogue id in `config/providers.yaml`. Declare each capability
   (accepted types, operation, cost, cache lifetime, timeout, limits), the rate
   limit, the credential names (required in `credential_names`, optional ones
   in `optional_credential_names`; secret names are lowercase, such as
   `github.token`), the terms note, `source_kind`, `uses_network` (false only
   if nothing leaves the computer) and `verified_live=False`. Override
   `from_settings` if the adapter reads settings, and `not_applicable` to skip
   targets the provider cannot help with (private addresses, impossible
   usernames) before anything is sent; `providers/common.py` has the shared
   checks (`public_domain`, `check_status`, `fetch`, `page_of`).
3. In `collect`, use `context.http` (the guarded client) and
   `context.credentials`; stop at `context.max_pages` and
   `context.max_results`; check `context.is_cancelled()` between pages; raise
   the typed errors from `providers/errors.py` with the provider's real reason.
4. In `normalize`, return `Observation`s: keep the provider's values in
   `original`, record `observed_at` when the provider gives it, and list
   mentioned entities as `related` (candidates, never confirmed links). Raise
   on data you cannot interpret; do not guess.
5. Register the class in `BUILTIN_ADAPTERS` (`providers/registry.py`) and set
   its catalogue entry's `phase` to the current one.
6. Test with recorded answers (below): found, not found, error and edge
   answers, rate limiting, malformed data and pagination; error paths the
   service will not produce on request can use `httpx.MockTransport`. Set
   `verified_live=True` only after running it against the live service.
7. Run `python scripts/dev/gen_docs.py` and update the phase report.

### Graph benchmark

`scripts/dev/graph_benchmark.py` fills a **test** database (its name must
contain `test`; the graph and evidence tables are emptied) with 10,000 and
50,000 synthetic entities wired at random, times neighbourhood and path
queries, and empties it again. The data is marked simulated. Its results are
the basis of ADR-037; re-run it after changing `graph_engine/store.py` or the
graph indexes, and not while the test suite uses the same database:

```bash
python scripts/dev/graph_benchmark.py "$OMNIOSINT_TEST_DATABASE_URL"
```

### API benchmark

`scripts/dev/api_benchmark.py` rebuilds a **test** database (its name must
contain `test`; its schema is dropped), fills it with synthetic evidence
marked simulated, and times the main reads and report generation through the
application in-process. Options set the size (`--entities`, `--case-evidence`,
`--audit`). Re-run it after changing queries behind these pages, and not while
the test suite uses the same database:

```bash
python scripts/dev/api_benchmark.py "$OMNIOSINT_TEST_DATABASE_URL"
```

Measured for 1.0.0 (Linux container, PostgreSQL 16, defaults: 20,000
entities, 40,000 evidence records of which 2,000 are in one investigation,
100,000 audit events; median of several runs, single runs for exports and
reports):

| Request | Time |
|---|---|
| Dashboard | 63 ms |
| Evidence list, entities list, audit log (one page) | 7–8 ms |
| Investigation; its evidence (50); its timeline | 24 ms; 42 ms; 31 ms |
| Analytics overview (30 days) | 61 ms |
| Audit export (50,000 rows, 5.3 MB) | 1.5 s |
| Investigation export (JSON) | 0.33 s |
| Reports: summary as HTML, PDF and STIX; evidence register as PDF and CSV | 0.34–0.48 s each |

### Recorded provider answers

`scripts/dev/record_fixtures.py` runs an adapter against the live service
through the guarded HTTP client and writes every exchange to
`tests/fixtures/providers/<name>.json`. Add an entry to its `CASSETTES` table
(adapter, capability, input), then, with network access:

```bash
python scripts/dev/record_fixtures.py 'rdap_*'
```

A recording too large to keep whole is trimmed in `postprocess()`, which
writes a `trimmed` note into the cassette saying what was removed (the KEV
catalogue, OTX pulses). DNS is recorded over DNS over HTTPS. The IANA RDAP bootstrap files are kept
once, in `rdap_bootstrap.json`. Before a recording is written, the names and
contact details of individuals in RDAP answers are replaced; check every new
recording before committing it, and record only reserved names,
organisations or project accounts, never a private person. In a test,
`replay_client(*names)` (`tests/replay.py`) returns a client that answers from
the recordings and fails on any request nobody recorded.

### Answers built from documentation

When no account is available to record from, an adapter is tested against
answers constructed from the provider's documentation (`tests/documented.py`,
ADR-031). Write each answer in the documented response shape, with the field
names the documentation uses, about documentation addresses (192.0.2.0/24,
198.51.100.0/24) and reserved names (example.com) only. Note in the module
docstring which documentation each answer follows and which details the
documentation left open. Set `verified_live=False` and say "not verified" in
the terms note: the interface then labels the adapter. `documented_client()`
serves the answers and fails on any request without one.

### Live provider tests

`tests/live/` runs each internet asset adapter's health check and one lookup
of 8.8.8.8 against the real service. It is skipped unless
`OMNIOSINT_LIVE_TESTS=1`, and a keyed provider is skipped unless its key is in
the environment:

```bash
OMNIOSINT_LIVE_TESTS=1 OMNIOSINT_LIVE_SHODAN_KEY=... .venv/bin/pytest tests/live -rs
```

The variables are `OMNIOSINT_LIVE_SHODAN_KEY`, `OMNIOSINT_LIVE_CENSYS_TOKEN`
(and `OMNIOSINT_LIVE_CENSYS_ORGANIZATION_ID` for organisation accounts),
`OMNIOSINT_LIVE_FOFA_KEY`, `OMNIOSINT_LIVE_ZOOMEYE_KEY`,
`OMNIOSINT_LIVE_NETLAS_KEY` and `OMNIOSINT_LIVE_ONYPHE_KEY`; for the Phase 6
threat services (`tests/live/test_live_phase6.py`, which also runs the
keyless vulnerability sources) `OMNIOSINT_LIVE_VIRUSTOTAL_KEY`,
`OMNIOSINT_LIVE_ABUSEIPDB_KEY`, `OMNIOSINT_LIVE_GREYNOISE_KEY` and
`OMNIOSINT_LIVE_ABUSECH_KEY`. A lookup may cost a credit. When a keyed adapter's live test passes, record its answers
with `scripts/dev/record_fixtures.py`, replace the constructed ones, and set
`verified_live=True`.

### Adding an intelligence module (Phase 4 onward)

Modules contribute knowledge of an indicator type (what to collect, how to
present it); they ask the provider manager for capabilities and read evidence.
They do not call providers directly, and store nothing of their own.

1. Declare the `Module` in `intelligence/modules.py`: key, title, sidebar
   section, entity and indicator types, summary and caveats. Caveats are part
   of every profile, so state there what the result does not mean. When
   another module already covers the entity type, choose sources by catalogue
   category (`provider_categories`, `excluded_categories`) and list the new
   module after the main one.
2. Write its profile builder in `intelligence/profile.py`: sections of
   `Fact`s and `Table`s read from the evidence `load()` returns. Every fact
   cites the evidence ids it rests on; a statement OmniOSINT works out itself
   is `derived`, with its basis; inference tables go in
   `intelligence/inference.py`.
3. The sources are the adapters whose capabilities accept the module's
   indicator types; the module list, the plan and the coverage panel follow
   from the registry.
4. In the interface, the section's route is in `app/router.tsx`
   (`BUILT_SECTIONS`); set the section's status in `core/features.py`.
5. Test the profile through the real pipeline on recordings
   (`tests/integration/test_intelligence_api.py`, and for Phase 6
   `tests/integration/test_phase6_api.py`).

A capability that needs input besides the indicator declares it in
`Capability.options` (OSV's SBOM batch takes `purls`); the planner passes a
real adapter only the options its capability declares.

## Dependency management

* Python ranges are in `pyproject.toml`; exact versions with hashes in
  `requirements.txt` (runtime) and `requirements-dev.txt`. Regenerate with:

  ```bash
  uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes -o requirements.txt
  uv pip compile pyproject.toml --extra dev --universal --python-version 3.12 --generate-hashes -o requirements-dev.txt
  ```

  Keep the comment header at the top of each file.
* Frontend versions are exact in `frontend/package.json`, locked in
  `package-lock.json`.
* Prefer releases that have been public for at least two weeks.
* `pip-audit` and `npm audit` run in CI.

## Generated documentation

`python scripts/dev/gen_docs.py` regenerates the provider table in
`docs/PROVIDERS.md`, `docs/API_REFERENCE.md` and `docs/DEPENDENCIES.md`. Run it
after changing the provider catalogue, the API or dependencies.
