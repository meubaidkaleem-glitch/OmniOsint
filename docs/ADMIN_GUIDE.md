# Administrator guide

For whoever installs and looks after an OmniOSINT installation. Installation
itself is in [INSTALLATION.md](INSTALLATION.md).

## Processes

`start` launches two background processes and records them in
`run/state.json` in the data folder:

| Process | Command | Logs |
|---|---|---|
| API and web interface | `omniosint serve` | `logs/api.log`, `logs/api.out.log` |
| Background worker | `omniosint worker` | `logs/worker.log`, `logs/worker.out.log` |

`stop` asks both to shut down through a request file in `run/`, waits up to
`runtime.shutdown_timeout_seconds` (30 s by default), and only then terminates
what is left. `status` checks the recorded processes (by PID and creation time,
so a reused PID is never mistaken for OmniOSINT) and queries the readiness
endpoint.

Both processes write a heartbeat to the database; the system status page shows
whether the worker is alive. The worker runs collection jobs, and its
housekeeping removes expired sessions (kept for
`worker.session_retention_days` after they end, 7 by default), raw provider
responses past their retention period, and, when a retention period is set,
old reports and audit events (see Reports and the audit trail).

**Collection needs the worker.** The API only plans and queues; if the worker
is not running, jobs stay queued. A job whose worker disappears (crash, power
loss) is recovered when its lease expires (`collection.job_lease_seconds`) and
retried or failed with the reason "worker lost".

## Health endpoints

| Endpoint | Meaning |
|---|---|
| `GET /api/v1/system/health/live` | The API process is running |
| `GET /api/v1/system/health/ready` | 200 when the database is usable (`ok` or `degraded`), 503 otherwise |
| `GET /api/v1/system/status` | Details; needs `system:read` |

`degraded` means an optional component (Redis, worker, web interface) is
unavailable or disk space is low.

## Accounts

* Create the first administrator through first-run setup, or with
  `omniosint admin create-user NAME` (no running server needed).
* Lost the only administrator password: `omniosint admin reset-password NAME`
  on the machine itself. It ends the user's sessions and clears any lockout.
* Sign-in lockout: `auth.max_failed_logins` (5) failures lock the account for
  `auth.lockout_minutes` (15). Sign-in attempts are also limited per address and
  username (`auth.login_rate_limit_per_minute`, 10).

## Collection

### What collection sends, and offline mode

Since Phase 4, running a collection plan sends the indicator to each provider
the plan names (the list, and what each receives, is in
[PROVIDERS](PROVIDERS.md#integrated-providers-phase-4)). For work where nothing
may leave the computer, turn on offline mode:

```bash
omniosint config set collection.offline_mode true
```

```bash
omniosint restart
```

Every provider that uses the network is then disabled, and says so in plans,
on the module pages and under Integrations; libphonenumber, which runs locally,
keeps working. Turning it off again restores them. Each adapter declares
whether it uses the network, so a new adapter cannot be forgotten.

### DNS

The DNS provider asks the system's resolvers unless told otherwise:

| Setting | Default | Notes |
|---|---|---|
| `dns.resolvers` | `[]` (the system's) | Up to 8 resolver IP addresses, for example `[9.9.9.9, 149.112.112.112]` |
| `dns.doh_url` | unset | A DNS-over-HTTPS service (RFC 8484), `https://` only, for example `https://dns.google/dns-query`. Queries then go over HTTPS through the guarded HTTP client, hidden from the local network but visible to that service. Takes precedence over `dns.resolvers` |
| `dns.timeout_seconds` | 5 | Per query |

With the system resolver, a local network's DNS server sees every name looked
up. Choose deliberately; restart after a change.

### Provider keys

Store keys from **Integrations** (each adapter lists its credentials, with a
password field for administrators), or from the command line, where the value
is read from a prompt and never from the arguments:

```bash
omniosint secrets set shodan.api_key
```

| Secret name | Provider | Needed | Notes |
|---|---|---|---|
| `certspotter.api_key` | Cert Spotter | optional | Higher hourly limit than anonymous use |
| `github.token` | GitHub | optional | 5,000 requests an hour instead of 60. A token with no scopes is enough: only public profiles are read |
| `gitlab.token` | GitLab | optional | Authenticated rate limits. A token with `read_user` or `read_api` is enough |
| `shodan.api_key` | Shodan | required | From account.shodan.io. Sent in the URL, as Shodan requires; removed from every URL kept |
| `censys.token` | Censys | required | A personal access token (accounts.censys.io, Account > API Access) |
| `censys.organization_id` | Censys | optional | Your organisation ID, for Starter, Search and Core accounts; leave it unset on a Free account |
| `fofa.api_key` | FOFA | required | From your FOFA personal centre. Sent in the URL; removed from every URL kept |
| `zoomeye.api_key` | ZoomEye | required | From your ZoomEye profile page |
| `netlas.api_key` | Netlas | required | From your Netlas profile page |
| `onyphe.api_key` | ONYPHE | required | From your ONYPHE account page |
| `nvd.api_key` | NVD | optional | 50 requests in 30 seconds instead of 5 (nvd.nist.gov/developers/request-an-api-key) |
| `otx.api_key` | AlienVault OTX | optional | Indicator lookups work without one |
| `virustotal.api_key` | VirusTotal | required | From your VirusTotal profile (API key). The public API allows 500 lookups a day and 4 a minute, for non-commercial use |
| `abuseipdb.api_key` | AbuseIPDB | required | From your AbuseIPDB account (API tab) |
| `greynoise.api_key` | GreyNoise | optional | The Community API answers a few lookups a day without one |
| `abusech.auth_key` | URLhaus, ThreatFox, MalwareBazaar | required | One free abuse.ch Auth-Key (auth.abuse.ch) serves all three; non-commercial use |

A key identifies your account to that provider, and is sent only to it. The
value is never shown again, logged or written to the audit trail; the audit
trail records who set or removed which credential. A key the provider refuses
fails the job as "authentication failed" with the provider's reason. Use
**Check** on the Integrations page, or `omniosint providers test ID`, to try a
key: it calls the provider's account endpoint, and shows the plan and what is
left where the provider documents it.

Lookups that cost credits wait for approval above
`collection.approval_credit_threshold` (default 0, so all of them); lookups
whose cost the provider does not state always wait. The six keyed internet
asset adapters and the six keyed threat adapters (VirusTotal, AbuseIPDB,
GreyNoise, URLhaus, ThreatFox, MalwareBazaar) were built from documentation and
are labelled "Not verified live". To verify one with your key, run its live test (see the developer
guide, "Live provider tests").

### The simulated provider

`collection.enable_simulated_provider: true` adds the simulated provider to
plans, for trying the pipeline without contacting real providers. It
contacts nothing and generates data in documentation ranges only. Everything it
touches is stored with a simulated flag and labelled in the interface, the
command line and the API; the dashboard counts it apart from real records.
Leave it off on an installation used for real work, so plans are not cluttered
with test steps. Turning it off later does not delete what it produced; that
data stays labelled.

### Scopes and approvals

Active operations need a scope and an approval:

* **Recording a scope** (`scopes:manage`, administrators): name, mode
  (authorised discovery, or active assessment, which also permits assessment),
  who authorised it, a reference, validity (at most a year), targets and
  exclusions, and the statement that written authorisation exists for every
  target. In the interface: **Administration > Scopes**; on the command line:
  `omniosint scopes create --name ... --authorized-by ... --rule cidr=198.51.100.0/24
  --exclude ip=198.51.100.66 --confirm-authorization`.
* Targets: `domain` (the domain and its subdomains), `wildcard` (`*.example.com`,
  subdomains only), `ip`, `cidr` (no broader than /8 for IPv4 or /16 for IPv6)
  and `url_prefix`. Exclusions always win.
* **Revoking** a scope stops every job that depends on it at its next check.
  Scopes cannot be deleted, so past active jobs stay explained.
* **Approving** an active job (`collection:approve`) is a separate, audited
  step. The scope is checked when the plan is made, when the job is approved
  and immediately before it runs.

### Collection settings

| Setting | Default | Notes |
|---|---|---|
| `collection.enable_simulated_provider` | false | See above |
| `collection.offline_mode` | false | Turns off every provider that uses the network; see above |
| `collection.default_phone_region` | unset | ISO 3166 code (`GB`) assumed for phone numbers without a country code |
| `collection.raw_retention_days` | 90 | Raw responses are deleted after this, unless a finding cites evidence derived from them; evidence keeps their hashes |
| `collection.max_concurrent_jobs` | 4 | Jobs one worker runs at a time |
| `collection.max_attempts` | 3 | Attempts for retryable failures |
| `collection.retry_base_seconds` / `retry_max_seconds` | 5 / 300 | Exponential backoff with jitter; a provider's Retry-After is respected |
| `collection.approval_credit_threshold` | 0 | Paid calls estimated above this many credits wait for approval (0: all of them) |
| `collection.rate_limit_max_wait_seconds` | 30 | Longest wait for a provider's rate limit before the call fails as rate limited |
| `collection.http_timeout_seconds` / `http_max_response_bytes` | 30 / 10 MiB | Limits of the outbound HTTP client |

Outbound provider requests never go to loopback, private, link-local or other
special-use addresses, whatever a name resolves to, and private or reserved
targets are never sent to a provider at all. This is not configurable;
authorised internal discovery arrives with Phase 8.

## AI investigation

The AI engine runs in the worker, next to collection. It is on (`ai.enabled`)
but can only use a model once one is set up.

### Local-only mode and the cloud model

`ai.local_only: true` (the default) means nothing is ever sent to a cloud
model: the cloud adapter is not even built. To use Claude:

1. Store the Anthropic key on the AI Investigation Center page (**Model keys**,
   administrators only) or with `omniosint secrets set anthropic.api_key
   --stdin`. It goes to the protected secret store (DPAPI on Windows) and is
   never shown again; storing it is audited, the value is not.
2. Set `ai.local_only: false` (`omniosint config set ai.local_only false`) and
   restart.
3. Each case's owner then gives consent on the page, after reading the data
   note. Without it, no session of that case can use the cloud model.

Claude Opus 5.6 (the default `ai.cloud.model`) requires 30-day data retention
by Anthropic; an organisation under zero data retention should set
`ai.cloud.model: claude-opus-5-5`. `ai.cloud.effort` (`low` to `max`,
default `medium`) trades depth against tokens. `ai.cloud.refusal_fallback`
lets Anthropic retry a refused request on another model; a session records
which model answered each step. Requests go only to `ai.cloud.base_url` (HTTPS) through
the same guarded HTTP layer as collection.

### A local model

Install a server with an OpenAI-compatible API yourself (OmniOSINT installs
nothing), for example Ollama, llama.cpp's server or LM Studio, pull a model
that supports tool calls, then set `ai.local.base_url` (Ollama's default is
already set) and `ai.local.model`. A server elsewhere on your network needs
its network in `ai.local.allowed_networks`; public networks are refused. If
the server wants a key, store `local_model.api_key`. How well a local model
plans and calls tools depends on the model; a small one may fail steps.

### Limits, cost and the simulated model

`ai.max_plan_steps`, `ai.max_turns_per_step` and `ai.max_tool_calls` bound a
session; `ai.tool_result_chars` caps what one tool result sends to the model.
`ai.max_concurrent_sessions` sessions run at once in the worker, each leased
for `ai.session_lease_seconds` (a session whose worker stopped is retried up
to three times). Cost estimates use `ai.pricing` (US dollars per million
tokens); check the provider's current prices, and remove a model's entry to
show no estimate rather than a wrong one.

`ai.simulated: true` offers a scripted *simulated model* that contacts
nothing, for demonstrations and the browser tests. Its sessions are labelled
everywhere and their findings cannot be promoted. Leave it off on an
installation used for real work.

Analysts have the `ai:use` permission; viewers do not. Withdrawing a case's
consent stops its cloud sessions before their next request. Removing the key
takes effect from the next step of a running session.

## Monitoring

Watches run in the worker (`omniosint start` starts it). Settings are under
`monitoring` in `config/settings.yaml`:

* `min_interval_minutes` (60) is the shortest interval a watch may have and
  `max_runs_per_hour` (60) caps runs across all watches; more wait for the next
  hour. Every run is a collection that counts against provider quotas.
* `enabled: false` stops the scheduler; watches can still be set up.
* **Webhook.** Set `monitoring.webhook.url` (https, or http on loopback) and
  store a signing secret as `monitoring.webhook_secret` (in **Monitoring and
  Alerts → Notifications**, or `omniosint secrets set
  monitoring.webhook_secret`). Each request carries
  `X-OmniOSINT-Signature: sha256=<HMAC-SHA256 of the body>`; verify it on the
  receiving side. Redirects are refused. A receiver on a private network needs
  its network in `monitoring.webhook.allowed_networks`.
* **E-mail.** Set `monitoring.email.smtp_host`, `sender` and `recipients`,
  and `username` with the password stored as `monitoring.smtp_password`.
  STARTTLS is required unless the server is on loopback.
* `notification_detail: minimal` (the default) sends no case data: the
  severity, the watch's name, identifiers and, with `public_url` set, a link.
  `full` adds the alert's title and explanation, which name the watched
  indicator and what changed; choose it only for a channel you would trust
  with case data.
* **Send a test** on the Monitoring page checks a channel. Nothing is sent in
  offline mode.

A watch runs as the user who set it up. If that user is deactivated, loses
`collection:run`, or can no longer change the case, the watch pauses with the
reason; whoever resumes it becomes its owner. `omniosint monitoring run-due`
runs one scheduler pass by hand.

## Workflows

Workflow runs are carried out by the worker. Settings are under `workflows` in
`config/settings.yaml`:

* `tick_seconds` (5) is how often the worker looks for runs to advance;
  `max_concurrent_runs` (4) how many it advances in one pass.
* `lease_seconds` (120): a worker holds a run while advancing it; a run whose
  worker stopped is picked up by another once the lease expires.
* `max_attempts` (3) and `retry_base_seconds` (30): a stage that fails with an
  error that may pass is tried again after 30 s, 60 s, ... up to three
  attempts in all.
* `enabled: false` stops the runner; workflows can still be saved and runs
  queued.

Saving workflows needs `workflows:manage` (analysts and administrators);
running needs `collection:run` and edit rights on the case. A run acts as the
user who started it, so a run started by someone who later loses access fails
at its next stage with the reason. `omniosint workflow run-pending` advances
runs once by hand; `omniosint workflow save FILE --as USER` saves a definition
from a JSON file (`{"name", "description", "definition": {"stages": [...]}}`,
the same shape as `GET /api/v1/workflows/stages` shows in its example).

## Reports

Reports are generated on request by the API process and stored encrypted in
`storage/reports` of the data folder, under the same protected key as raw
responses. Settings are under `reports` in `config/settings.yaml`:

* `organisation` (unset): a name printed on every report.
* `retention_days` (unset: kept until deleted): reports generated longer ago
  are deleted by the worker's housekeeping, with their files; the deletion is
  audited as `report.purged`.

Generating needs `cases:read` and read access to the case; a report shows only
what its generator may see. Deleting needs edit rights on the case or having
generated it. Generation, every download and every deletion are audited with
the file's SHA-256. `omniosint report generate --case CASE --as USER --type T
--format F` generates one from the command line as that user.

## Investigations

* **Who sees what.** Users see the investigations they are members of. Members
  are added by a case owner, with the role viewer, editor or owner. The built-in
  auditor role reads every investigation (`cases:read_all`) and the
  administrator role manages every investigation (`cases:manage_all`); give
  those roles only to people who need that oversight. The viewer role sees only
  the investigations it is a member of.
* **Creating** needs `cases:create` (administrators and analysts).
  `omniosint cases create --title ... --owner USERNAME` creates one on behalf of
  a user (the command line acts as the local operator, recorded as `cli`).
* **Deleting** needs `cases:delete` (administrators). A deleted investigation
  disappears from every list at once and can be restored, in the interface
  (**Deleted, awaiting purge** in the list) or with `omniosint cases restore`,
  until `cases.deleted_retention_days` (default 30) have passed. The worker then
  purges it: members, scope links, indicators, attachments, findings and notes
  go; collection requests (unlinked), evidence, reviews and the audit trail stay.
* **Scopes in investigations.** An investigation's active work can use only
  the scopes its owners attached. A revoked, expired or unapproved scope cannot
  be attached. Collection outside any investigation can still use any active
  scope.
* **Raw responses cited by findings** are kept beyond
  `collection.raw_retention_days` for as long as a finding cites evidence derived
  from them.
* **Exports** are JSON files written to the user's browser downloads or to a
  path on the command line. Each one is audited (`case.exported`) with the
  SHA-256 of the file, so a copy that turns up later can be identified.

| Setting | Default | Notes |
|---|---|---|
| `cases.deleted_retention_days` | 30 | Days a deleted investigation can be restored before it is purged (1 to 3650) |

## Audit trail

Security-relevant actions are recorded in the `audit_events` table: sign-ins
(successful, failed, throttled), setup, logouts, session revocations, password
changes and resets, user creation, changes, lockouts and deletions, permission
denials, backups and restores, collection requests, approvals, cancellations
and retries, scope creation, rule changes, checks and revocations, every
unmasked view of a raw response, and everything done in an investigation
(creation, status changes, members, scopes, indicators, evidence, findings,
notes, reviews, exports, deletion, restore and purge). Investigation events
carry the case's id, which is how each case shows its own activity log. The table is append-only: database triggers
reject updates, deletes and truncation. Entries never contain passwords,
tokens or secrets.

A restore replaces the audit trail with the one in the backup (see
[INSTALLATION.md](INSTALLATION.md#backup-and-restore)).

![The audit log filtered to reports](images/audit.png)

Since Phase 13 the audit log page filters by actor, target and investigation,
and **Export CSV** downloads every matching entry (at most 50,000), with cells a
spreadsheet would run as formulas prefixed by an apostrophe; the export is
itself audited with its SHA-256 and filters
(`GET /api/v1/admin/audit-events/export`).

**Retention.** `audit.retention_days` is unset by default, so the trail is kept
in full. Set it (at least 30) and the worker's housekeeping deletes older
events, the only code allowed past the append-only guard, and records the
purge as an `audit.purged` event. Updates stay impossible. Deleting audit
history is a decision for whoever answers for the installation's records.

## Configuration reference

All settings with their defaults are in `config/settings.yaml` and
`config/logging.yaml`; `omniosint config show` prints the effective values with
secrets masked. Notable ones:

| Setting | Default | Notes |
|---|---|---|
| `server.host` | `127.0.0.1` | Non-loopback addresses are refused unless `server.allow_non_loopback` is true |
| `server.port` | `8765` | |
| `server.allowed_hosts` | `127.0.0.1, localhost, ::1` | Host header allow-list (DNS-rebinding defence) |
| `server.cors_origins` | empty | Extra browser origins; only for development |
| `database.*` | local `omniosint` database | Password through the secret store or environment |
| `database.pg_bin_dir` | auto-detected | Folder of `pg_dump`, `pg_restore`, `psql` |
| `redis.url` | unset | Optional. When set, provider rate limits are shared through it |
| `auth.session_ttl_hours` / `auth.session_idle_minutes` | 12 / 120 | |
| `auth.cookie_secure` | false | Set to true only behind an HTTPS reverse proxy |
| `logging.level` | `INFO` | |
| `server.max_upload_bytes` | `20971520` (20 MB) | Largest uploaded file (SBOMs, network imports, images and documents); other requests keep the general body limit |
| `files.parse_timeout_seconds` / `files.parse_memory_mb` | 60 / 1024 | The parsing process is stopped after this long; the memory and CPU limits apply on Linux and macOS |
| `files.max_image_pixels` / `files.max_pdf_pages` / `files.max_text_chars` | 60,000,000 / 500 / 500,000 | Larger images are refused; PDFs and text are read up to the limit |
| `files.tesseract_path` / `files.ocr_languages` | PATH / `eng` | OCR with the Tesseract you installed; OmniOSINT never installs it |
| `files.similarity_max_distance` | 8 | Perceptual-hash distance (of 64 bits) under which images are listed as similar |
| `geo.tile_url` | unset (no tiles) | An HTTPS tile template such as `https://tile.example.org/{z}/{x}/{y}.png`. The browser fetches tiles from it, so it learns the areas viewed; the security policy allows only its origin. Check the server's usage policy, and set `geo.tile_attribution` |
| `ai.local_only` | true | Nothing is sent to a cloud model. Cloud use also needs the key and each case owner's consent |
| `ai.cloud.model` / `ai.cloud.effort` | `claude-opus-5-6` / `medium` | Claude Opus 5.6 requires 30-day data retention |
| `ai.local.base_url` / `ai.local.model` / `ai.local.allowed_networks` | Ollama on loopback / unset / loopback | A local model is used only once `ai.local.model` is set |
| `ai.max_plan_steps` / `ai.max_turns_per_step` / `ai.max_tool_calls` | 6 / 10 / 60 | Bounds on one session |
| `ai.pricing` | Claude Opus 5.6 and Sonnet 5.6 | For cost estimates only |
| `ai.simulated` | false | The scripted simulated model, for tests |
| `monitoring.min_interval_minutes` / `monitoring.max_runs_per_hour` | 60 / 60 | Shortest watch interval; runs per hour across all watches |
| `monitoring.notification_detail` | `minimal` | `full` adds alert titles and explanations to notifications |
| `monitoring.webhook.url` / `monitoring.email.smtp_host` | unset | Notification channels; secrets `monitoring.webhook_secret` and `monitoring.smtp_password` |
| `workflows.tick_seconds` / `workflows.max_concurrent_runs` | 5 / 4 | How often the worker advances workflow runs, and how many per pass |
| `workflows.max_attempts` / `workflows.retry_base_seconds` | 3 / 30 | Attempts per stage for errors that may pass, and the first wait (doubling) |
| `reports.organisation` / `reports.retention_days` | unset / unset (kept) | Name printed on reports; days after which reports are deleted (1 to 36500) |
| `audit.retention_days` | unset (kept) | Days after which audit events are deleted (30 to 36500); the purge is audited |
| `geo.nominatim_url` / `geo.reverse_zoom` | public Nominatim / 14 | Place names; point it at your own Nominatim instance for more than occasional use |

### Exposing the interface to other machines

Not recommended, and off by default. OmniOSINT has no TLS of its own. If you
must, put it behind a reverse proxy that terminates TLS, and set
`server.host`, `server.allow_non_loopback: true`, `server.allowed_hosts` (the
public host name) and `auth.cookie_secure: true`. `omniosint doctor` warns about
this configuration.

## Database maintenance

* `omniosint db current` shows the schema revision; `omniosint db upgrade`
  applies migrations and refreshes built-in roles and permissions. Run it after
  every update (`update.bat` does).
* Regular backups: schedule `backup.bat` (Windows Task Scheduler) or
  `omniosint backup create` (cron). Add `--encrypt` and set
  `OMNIOSINT_BACKUP_PASSPHRASE` for the scheduled task to seal them with a
  passphrase (kept by you, never by OmniOSINT); unencrypted archives include
  password hashes and the raw provider responses in readable form. Add
  `--no-raw-responses` to leave those out. A restore writes the raw responses
  back encrypted under the local key and removes stored ones the restored
  database does not refer to.

## Exit codes of the command line

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The operation failed |
| 2 | Usage error, or the feature is not implemented yet |
| 3 | Invalid configuration |
| 4 | A required service (the database) is unavailable |
| 130 | Interrupted |
