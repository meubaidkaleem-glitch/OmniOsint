# Database schema

PostgreSQL 15 or later is the system of record. This document has two parts:

* **Part A** — tables that exist today, exactly as created by the migrations.
* **Part B** — the target model for later phases. It fixes names, ownership and
  the relationships that matter; column detail is finalised by the phase that
  creates each table, in its own migration.

Migrations live in `src/omniosint/database/migrations/versions/` and are applied
with `omniosint db upgrade`. A test fails if the models and the migrations ever
disagree.

## Conventions

| Topic | Rule |
|---|---|
| Primary keys | `uuid`. Version 7 (time-ordered) for append-heavy tables so new rows stay adjacent in the index |
| Timestamps | `timestamptz`, stored in UTC, default `now()` |
| Text identifiers | Normalised before storage (usernames lower-case), enforced by a `CHECK` |
| Provider-specific data | `jsonb`; core entity and evidence fields stay as typed columns |
| Deletion | Soft delete (`deleted_at`) where history matters; hard delete only through retention jobs |
| Constraint names | Generated from one naming convention so migrations are deterministic |
| Enumerations | `text` plus `CHECK`, not PostgreSQL enum types, so values can be added without a table rewrite |
| Extensions | None required so far |

---

## Part A — Implemented (Phases 1 to 13)

```
 users ──< user_roles >── roles ──< role_permissions >── permissions
   │
   ├──< user_sessions
   ├──< search_history, saved_searches
   │
 audit_events          (append-only, no foreign keys by design)
 system_settings       (key/value)
 service_instances     (process heartbeats)

 Phase 2: collection, evidence and scopes

 scopes ──< scope_rules
   │
 collection_requests ──< collection_jobs ──< collection_job_events
                              │
                              ├──< collection_results ──(raw_sha256)── raw_objects
                              │
 entities ──< evidence >── evidence_sources
                 │
                 └── job, collection result, raw response hash, superseded row

 providers ──< provider_usage

 Phase 3: investigations

 investigations ──< investigation_members >── users
   │  ├──< investigation_scopes >── scopes
   │  ├──< indicators ──(entity_id)── entities
   │  ├──< investigation_evidence >── evidence ──< evidence_reviews
   │  ├──< findings ──< finding_evidence >── evidence
   │  └──< analyst_notes
   │
   └── referenced (no cascade) by collection_requests, collection_jobs,
       evidence.investigation_id and audit_events.investigation_id

 Phase 11: monitoring

 investigations ──< watches ──< watch_runs ──(request_id)── collection_requests
                       └──< alerts ──(earlier/later_evidence_id)── evidence

 Phase 12: workflows

 workflows ──< workflow_versions
     └──< workflow_runs >── investigations
              └──< workflow_run_steps   (one row per stage attempt)

 Phase 13: reports

 investigations ──< reports ──(sha256)── report store (encrypted files)
```

### users

| Column | Type | Notes |
|---|---|---|
| id | uuid | PK |
| username | text | unique; lower-case; 3 to 64 chars of `a-z 0-9 . _ -` |
| display_name | text | |
| email | text | optional; unique when present (case-insensitive) |
| password_hash | text | Argon2id encoded hash |
| is_active | boolean | inactive users cannot sign in |
| must_change_password | boolean | set when an administrator resets the password |
| failed_login_count | integer | reset on successful sign-in |
| locked_until | timestamptz | temporary lockout after repeated failures |
| last_login_at | timestamptz | |
| password_changed_at | timestamptz | |
| created_at, updated_at | timestamptz | |
| deleted_at | timestamptz | soft delete; the username stays reserved so audit attribution is unambiguous |

### roles, permissions, role_permissions, user_roles

| Table | Columns | Notes |
|---|---|---|
| roles | id, name (unique), description, is_system, created_at | Built-in roles have `is_system = true` and are kept in step with the code on every upgrade |
| permissions | id, code (unique, `resource:action`), description | |
| role_permissions | role_id, permission_id | composite PK, cascade on delete |
| user_roles | user_id, role_id, granted_at, granted_by | composite PK, cascade on delete |

Built-in roles:

| Role | Purpose |
|---|---|
| administrator | Everything, including user management and system settings |
| analyst | Investigation work: search and run collection, read evidence (masked raw responses) and scopes; more permissions as modules land |
| auditor | Read-only access including the audit trail, collection history, evidence and scopes |
| viewer | Read-only access to what they are assigned (cases, from Phase 3) |

### user_sessions

| Column | Type | Notes |
|---|---|---|
| id | uuid | PK |
| user_id | uuid | FK users, cascade |
| token_hash | text | unique; SHA-256 of the session token. The token itself is never stored |
| client_type | text | `web`, `cli`, `desktop` or `api` |
| auth_method | text | `cookie` or `bearer` |
| ip_address | text | as seen by the server |
| user_agent | text | truncated to 255 chars |
| created_at, last_seen_at | timestamptz | |
| expires_at | timestamptz | absolute lifetime |
| revoked_at, revoke_reason | timestamptz, text | |

Indexes: `user_id`, `expires_at`.

### audit_events

Append-only. A trigger rejects `UPDATE` always and `DELETE` unless the session
has set `omniosint.audit_purge = on`, which only the retention job does.
There are deliberately no foreign keys: an audit row must outlive the row it
describes and must never be changed by a cascade.

| Column | Type | Notes |
|---|---|---|
| id | uuid (v7) | PK |
| occurred_at | timestamptz | |
| category | text | `auth`, `authz`, `user`, `system`, `backup`, ... |
| action | text | stable code such as `auth.login.failure` |
| outcome | text | `success`, `failure` or `denied` |
| actor_user_id | uuid | null for anonymous or system actions |
| actor_label | text | username at the time, or `system` / `cli` |
| target_type, target_id | text | what was acted on |
| ip_address, user_agent, request_id | text | |
| details | jsonb | never contains secrets |
| investigation_id | uuid | the case the event belongs to (Phase 3); no foreign key, so the case's activity log outlives the case |

Indexes: `(occurred_at desc, id desc)`, `(actor_user_id, occurred_at)`,
`(action, occurred_at)`, `(investigation_id, occurred_at)`.

### system_settings

| Column | Type | Notes |
|---|---|---|
| key | text | PK |
| value | jsonb | |
| updated_at | timestamptz | |
| updated_by | uuid | |

Used for the instance identifier and first-run setup state.

### service_instances

One row per running API or worker process, updated by a heartbeat. The health
check reads it to report whether a worker is alive.

| Column | Type |
|---|---|
| id | uuid PK |
| service | text (`api` or `worker`) |
| pid | integer |
| version | text |
| started_at, last_heartbeat_at, stopped_at | timestamptz |
| details | jsonb |

### Phase 2 tables

Migration `0002_intelligence_foundation` creates the collection, evidence and
scope tables. Identifiers are UUIDs (v7 for the append-heavy tables). Every
enumeration is `text` with a `CHECK`.

#### evidence_sources

The source registry: one row per provider adapter and catalogue entry, plus
`omniosint.input` for what an analyst typed. Kept in step with the code and
`config/providers.yaml` on every upgrade.

| Column | Notes |
|---|---|
| id | text PK, the provider id (`simulated`, `shodan`, ...) |
| name, homepage_url, terms_note | |
| kind | `api`, `dataset`, `tool`, `local`, `analyst`, `upload`, `simulated` |
| provider_id | the adapter, when there is one |
| reliability | `unassessed`, `high`, `medium`, `low`; set by an administrator with a reason since Phase 7 (`PUT /sources/{id}/reliability`, recorded as a confidence assessment) |
| upstream_source_ids | jsonb array: sources this one derives from, so two reports from the same upstream are not counted as independent |
| is_simulated | true only for the simulated provider |

#### entities

One row per thing observed, shared by everything that refers to it.

| Column | Notes |
|---|---|
| id | uuid PK |
| type | one of 29 entity types (`email`, `domain`, `ip_address`, `network_prefix`, ...) |
| canonical_key | normalised identifier; unique together with `type` |
| display_name, attributes | as first seen; attributes are jsonb |
| first_observed_at, last_observed_at | widened by every observation |
| is_simulated | true while only simulated evidence refers to it; cleared by the first real observation |
| merged_into_id | self reference set when an analyst merges this entity into another (Phase 7); kept flat (never a chain) and cleared by an unmerge |
| deleted_at | soft delete |

Entities are created with `INSERT ... ON CONFLICT (type, canonical_key)`, so two
workers observing the same thing at once get one row.

#### raw_objects

A stored raw response, addressed by the SHA-256 of its content. The bytes live
in the object store under `data/storage/objects`, compressed and encrypted with
AES-256-GCM under a key kept in the secret store (ADR-013).

| Column | Notes |
|---|---|
| sha256 | PK, lower-case hex (checked) |
| size, content_type | |
| encryption | `aes-256-gcm` |
| retain_until | when housekeeping deletes the bytes and this row (`collection.raw_retention_days`, default 90) |

#### evidence

One attributable observation. **Append-only:** triggers reject `UPDATE` and
`TRUNCATE` always, and `DELETE` unless the session has set
`omniosint.evidence_purge = on` (only retention does). A correction is a new
row naming the one it supersedes.

| Column | Notes |
|---|---|
| id | uuid (v7) PK |
| entity_id | FK entities (restrict) |
| source_id | FK evidence_sources (restrict); `provider_id` repeats the adapter |
| job_id, collection_result_id | FK to what produced it (restrict) |
| observation_kind | what was observed (`simulated.attribute`, later `dns.a_record`, ...) |
| source_url, provider_object_id | where the provider says it came from |
| collected_at, observed_at, verified_at | collection time; the time the provider says it was true; `verified_at` is reserved and set by no current code path: analyst verification is recorded in `evidence_reviews` (Phase 3), which keeps every decision |
| normalized | jsonb: attributes and the mentions it carries (candidate relationships, not confirmed links) |
| content_hash | SHA-256 of the canonical JSON of the evidence content; recomputed by the integrity check |
| raw_sha256, raw_pointer | the raw response it was derived from, and the page within it |
| verification_status | as collected (`unverified`); the current status is the latest row in `evidence_reviews`, since this table cannot be updated |
| is_redacted, is_simulated | `is_simulated` comes from the provider's registration, never from the adapter |
| transformation_history | jsonb array of the steps that produced the row (normaliser and version) |
| supersedes_id | self reference for corrections |
| investigation_id | the case the collection ran for (Phase 3), indexed. No foreign key: evidence is append-only, so a cascade could never clear it, and it should record where it was collected even after that case is purged |
| relationship_id | unused: an edge's evidence is the `relationship_evidence` table, since one piece of evidence can report several edges (Phase 7) |

#### providers and provider_usage

`providers` holds one row per adapter or catalogue entry: name, category,
adapter version, `enabled`, `priority`, non-secret `config` and the last health
check. `provider_usage` counts requests, failures, cache hits and credits per
provider, capability and day (primary key `(provider_id, day, capability)`).
API keys are never stored in the database; they go to the secret store.
Since Phase 5 the last health check (`last_health`) also holds the quota the
provider reported (plan, remaining, limit, unit), which the dashboard shows;
Phase 5 added no tables or columns. Internet asset observations are ordinary
evidence rows of the kinds `asset.host`, `asset.service`, `asset.event`,
`asset.subdomains` and `asset.search`.
Phase 6 added the finding kind (above) and no other tables. Its observations
are evidence rows of the kinds `threat.verdict`, `vuln.nvd`, `vuln.kev`,
`vuln.epss`, `vuln.cwe`, `vuln.osv`, `software.affected`,
`software.sbom_check`, `software.sbom` (an imported SBOM, a `document` entity
keyed by the file's SHA-256, whose raw bytes are the stored file) and
`software.component` (a `package` entity keyed by its package URL).

#### scopes and scope_rules

Recorded authorisation for active work. From Phase 3 a case's active work may
use only the scopes attached to it (`investigation_scopes`).

| Column (scopes) | Notes |
|---|---|
| id | uuid PK |
| name, description | |
| mode | `passive`, `authorized_discovery`, `active_assessment` |
| authorized_by, authorization_reference, authorization_note | who gave the written authorisation and where it is; `authorized_by` must not be blank |
| valid_from, valid_until | `valid_until > valid_from` (checked) |
| created_by, approved_by, approved_at | recording a scope requires the authorisation statement and records who made it |
| revoked_at, revoked_by, revoke_reason | scopes are revoked, never deleted, so the jobs that used them stay explained |

`scope_rules` (cascade with their scope): `kind` (`domain`, `wildcard`, `ip`,
`cidr`, `url_prefix`), normalised `value`, `is_exclusion`, `restrictions` (jsonb,
for ports and protocols in later phases). Unique per scope, kind, value and
exclusion flag. Exclusions always win; CIDR rules may be no broader than /8
(IPv4) or /16 (IPv6).

#### collection_requests

One row per plan that was run.

| Column | Notes |
|---|---|
| id | uuid (v7) PK |
| input_text, indicator_type, indicator_value | what the analyst entered and the reading used |
| entity_id | the entity the indicator became |
| mode, strategy | `passive` or `active`; `free_first` or `include_paid` |
| scope_id | the scope chosen for active work (restrict) |
| investigation_id, indicator_id | the case and the case indicator it ran for (Phase 3); `SET NULL` when the case is purged, so the request survives as history |
| options, plan | jsonb: the options given and the plan exactly as shown, including the sources that were not used and why |
| status | derived from its jobs: `pending`, `awaiting_approval`, `running`, `completed`, `partial`, `failed`, `cancelled` |
| is_simulated, created_by, created_at, finished_at | |

#### collection_jobs

The queue and its history: one row per provider capability to call.

| Column | Notes |
|---|---|
| id | uuid (v7) PK |
| request_id | FK collection_requests (cascade) |
| indicator_type, indicator_value, entity_id | |
| provider_id, capability | |
| investigation_id | copied from the request (Phase 3), so a result is reused from the cache only inside the same case or from collection outside any case; `SET NULL` on purge |
| is_active, scope_id | `CHECK (NOT is_active OR scope_id IS NOT NULL)`: an active job cannot exist without a scope |
| is_simulated | |
| status | `queued`, `awaiting_approval`, `running`, `succeeded`, `failed`, `cancelled`, `skipped` |
| priority, attempt, max_attempts, scheduled_at | retries are scheduled with exponential backoff, only for retryable errors |
| lease_owner, lease_expires_at | the worker holding it; an expired lease is recovered |
| started_at, finished_at, cancel_requested_at | |
| options, progress, error, outcome, cost | jsonb; `error` keeps the provider's real code and message |
| cache_key | identifies an identical call, for reuse and joining |
| requested_by, approved_by, approved_at | |

Jobs are leased with `SELECT ... FOR UPDATE SKIP LOCKED`. A partial index on
`(priority, scheduled_at) WHERE status = 'queued'` keeps dequeueing cheap, and
one on `lease_expires_at WHERE status = 'running'` finds abandoned leases.

#### collection_job_events

The job history shown in the interface: `kind` (`created`, `approved`,
`started`, `scope_checked`, `retry_scheduled`, `retry_requested`,
`cancel_requested`, `succeeded`, `failed`, `cancelled`, `skipped`), `message`,
`details` (jsonb), `occurred_at`. Cascade with the job.

#### collection_results

What one call returned, page by page: `raw_sha256`, `raw_size`, `content_type`,
`status_code`, `normalized` (jsonb) and `item_count`, or `normalization_error`
when the response could not be normalised (the raw response is kept for
inspection). `from_cache` and `reused_result_id` record reuse of a fresh earlier
result; `cache_key` with `expires_at` is indexed for that lookup.

#### search_history and saved_searches

Per user (cascade with the user). History keeps the query, the classification
status and the candidate types of the newest 200 searches; saved searches have
a unique name per user, the query, an optional chosen type and options.

### Phase 3 tables

Created by migration `0003_investigation_management`. Every investigation is an
independent case; everything below belongs to one, and is removed with it when
a deleted case is purged, except what records history (requests, jobs,
evidence, reviews and audit events).

#### investigations

| Column | Notes |
|---|---|
| id | uuid (v7) PK |
| case_ref | `CASE-YYYY-NNNN`, unique; the number comes from the sequence `investigation_case_number` |
| title, description, objective | title required (checked) |
| status, status_changed_at | `draft`, `planned`, `running`, `paused`, `awaiting_review`, `completed`, `archived` (checked); allowed transitions are enforced by the service |
| tags | jsonb array (checked), lower-case, at most 20; GIN index for tag filters |
| assignee_id, created_by | FK users (`SET NULL`) |
| duplicated_from_id | FK investigations (`SET NULL`) |
| created_at, updated_at, archived_at | |
| deleted_at, deleted_by, purge_after | soft delete; `deleted_at` and `purge_after` are set together (checked). Housekeeping purges the case when `purge_after` passes |

#### investigation_members

Primary key `(investigation_id, user_id)`; `role` is `owner`, `editor` or
`viewer` (checked); `added_by`, `added_at`. A case always keeps one owner (the
service refuses to remove or demote the last one). Cascade with the case and
the user.

#### investigation_scopes

Primary key `(investigation_id, scope_id)`; `added_by`, `added_at`. `RESTRICT`
on the scope (scopes are revoked, never deleted). Only scopes that can still
authorise work are attached; revoked, expired and unapproved ones are refused,
and not carried over when a case is duplicated.

#### indicators

What a case starts from: `input_text` as entered, the `type`, `value` and
`display` of the reading used, the `entity_id` it became, every reading the
classifier offered (`readings`, jsonb), an optional `note`, `created_by`,
`created_at`. Unique per case, type and value.

#### investigation_evidence

Primary key `(investigation_id, evidence_id)`. `reason` is `collected`
(collection ran for this case), `reused` (a fresh cached result was reused for
it) or `attached` (an analyst added it); only `attached` rows can be removed,
so collection history stays intact. Optional `note`, `added_by`, `added_at`.

#### findings and finding_evidence

`findings`: `title`, `summary`, `category`, `severity` (`info`, `low`, `medium`,
`high`, `critical`), `status` (`candidate`, `needs_review`, `supported`,
`rejected`), `created_by`, timestamps and a soft `deleted_at`. A supported
finding must cite at least one piece of evidence, and only evidence attached to
its case (service rules). Since Phase 6 (migration `0004`), `kind` is
`general`, `product_observed` or `vulnerability_verified` (checked) and
`vulnerability` names the vulnerability for the last two (checked: required
for them, null for `general`; indexed). A product observed finding must cite
real evidence, and a vulnerability verified one evidence whose latest review is
`verified` (service rules). `finding_evidence` links a finding to the evidence it
cites (`added_by`, `added_at`); while a live finding cites evidence, the raw
response behind it is kept past its retention period.

#### analyst_notes

`target_type` (`investigation`, `indicator`, `evidence`, `finding`, `entity`;
checked) and `target_id` say what the note is about; `body` (required),
`author_id`, `author_label` (the name at the time), timestamps and a soft
`deleted_at`. Authors and case owners may edit or delete a note.

#### evidence_reviews

Verification decisions, **append-only** (the same trigger as `evidence`): a
review is never changed; a new one supersedes it. `evidence_id` (cascade only
through the evidence purge), `investigation_id` where it was recorded (no
foreign key), `status` (`unverified`, `corroborated`, `verified`, `disputed`),
`rationale` (required), `reviewer_id`, `reviewer_label`, `reviewed_at`. The
current verification of a piece of evidence is its latest review. Simulated
evidence cannot be reviewed.

---

### Phase 7 tables

Created by migration `0005_relationship_graph`, which also creates an edge for
every related entity already recorded in stored evidence, linked to that
evidence. No table stores a relationship's status: it is derived when read,
from the evidence the reader may see and the analyst's decision (ADR-038).

#### relationships

| Column | Notes |
|---|---|
| id | uuid (v7) PK |
| source_entity_id, target_entity_id | FK entities (`RESTRICT`); never equal (checked) |
| type | a registered relation name (`resolves_to`, `registrant`, `number_range_holder`, `associated_with`, ...; checked format, the registry is `graph_engine/relations.py`) |
| origin | `evidence` (reported by collected evidence) or `analyst` (asserted in one case) |
| is_inferred | the relation is a provider's inference, so it stays a candidate until verified |
| decision | null, or the latest analyst decision: `verified`, `conflicting`, `rejected`, `needs_review` |
| investigation_id | the case an assertion belongs to (FK, `SET NULL`); null for reported edges |
| note, created_by_id, created_by_label | an assertion's reason and author |
| created_at, updated_at | |

One reported edge per `(source, target, type)` (partial unique index where
`origin = 'evidence'`) and one assertion per case and edge (where
`origin = 'analyst'`). Indexed by source, target and case.

#### relationship_evidence

Primary key `(relationship_id, evidence_id)`, both cascading; `created_at`.
Indexed by evidence. Recorded by the evidence service as each observation is
stored, so every reported edge has its evidence.

#### relationship_reviews

Append-only (trigger): `decision` (the four above, or `cleared`),
`rationale` (required), `evidence_ids` cited (jsonb), `investigation_id`,
`reviewer_id`, `reviewer_label`, `reviewed_at`. The newest review sets
`relationships.decision`. `verified` needs cited evidence whose latest review is
`verified` (service rule).

#### entity_candidates

Pairs that may be one entity: `entity_a_id < entity_b_id` (checked, unique
pair), `rule` (`same_name_domain_and_subdomain`, `ipv4_mapped_address` or
`analyst_proposal`), `features` (jsonb: what the two share), `status`
(`pending`, `merged`, `rejected`, `unmerged`), `investigation_id`,
`proposed_by_label`, `proposed_at`, and the decision: `survivor_id`,
`evidence_ids`, `rationale`, `reviewed_by_id`, `reviewed_by_label`,
`reviewed_at`.

#### confidence_assessments

Append-only (trigger) analyst assessments: `target_type` (`relationship`,
`entity`, `source`) and `target_id`, `dimension` (`source_reliability`,
`identity_match`, `relationship`, `factual_verification`, `freshness`,
`completeness`), `value` (`high`, `medium`, `low`, `unknown`), `rationale`
(required), `investigation_id`, `assessed_by_id`, `assessed_by_label`,
`assessed_at`. Computed dimensions are worked out when read and not stored.
There is no blended score.

#### graph_snapshots

A case's graph kept as it was drawn: `investigation_id` (cascade), `label`,
`stats` and `content` (jsonb: the query, the graph with each edge's status and
evidence ids, and node positions; at most 5 MB, 100 per case),
`created_by_id`, `created_by_label`, `created_at`.

### Phase 8: no new tables

Network topology needs no migration. Internal addresses, prefixes and devices
are ordinary entities whose canonical key carries the network they were found
in (`10.0.0.1@scope:<scope id>`, `mac:02:00:00:00:00:01@scope:<scope id>`;
ADR-040), and the device types (router, switch, firewall, access point,
server, endpoint) are entity types like any other. Scan results, SNMP walks
and imported neighbour tables are evidence with an `attributes.network_context`
naming the scope, and the links they report are relationships with their
evidence (Phase 7 tables). Inventory and topology are queries over these.
Cloud range files are cached in the provider cache, not in tables.

### Phase 9: migration `0006_registry_identifiers`

No new tables. Submitted files are uploads (Phase 2 `raw_objects`, encrypted)
with evidence about an `image` or `document` entity keyed by the file's
SHA-256; locations, organisations, works and researchers are entities and
evidence like any other, and the map is a query over location evidence.
Migration 0006 widens the indicator-type check constraints on
`collection_requests`, `collection_jobs` and `indicators` to admit `lei`, `doi`
and `orcid`. Its downgrade refuses while any row uses those types, rather than
deleting collection history (`tests/integration/test_identifier_migration.py`).

### Phase 10 tables (migration `0007_ai_investigation_engine`)

AI sessions and everything in them. All cascade with their investigation, so a
purged case leaves no AI transcript behind; users are `SET NULL`.

#### ai_case_consents

A case owner's consent to send a case to a cloud model: `investigation_id`,
`provider`, `terms` (the provider's data note as it was shown), `granted_by`,
`granted_at`, `revoked_by`, `revoked_at`. One active consent per case and
provider (partial unique index on `revoked_at IS NULL`); withdrawn consents
are kept as history.

#### ai_sessions

One objective on one case: `investigation_id`, `created_by`, `objective`,
`provider`, `model`, `mode` (`local`, `cloud`, `simulated`; checked),
`is_simulated` (a check makes every simulated session flagged), `status`
(`queued`, `running`, `awaiting_approval`, `completed`, `failed`,
`cancelled`), `stage` (`plan`, `execute`, `report`, `done`), `status_message`,
`cancel_requested`, `plan` (jsonb, with each step's approval),
`plan_decided_by`/`_at`, `report` (jsonb: findings with their cited evidence,
verification and any promoted finding), usage counters (`input_tokens`,
`output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `model_calls`,
`tool_calls`), `cost_estimate` (null without a configured price), and the
worker lease (`lease_owner`, `lease_expires_at`, `attempt`). Indexed by case
and time, and by status.

#### agent_runs

One agent's part of a session: the lead's planning and reporting runs and one
run per approved step. `session_id`, `parent_run_id`, `agent`, `seq` (unique
per session), `objective`, `status` (`pending`, `running`,
`awaiting_approval`, `completed`, `failed`, `refused`, `skipped`), `summary`,
`evidence_ids` (what its tools returned), `usage` (jsonb), `error`, times.

#### ai_messages

The conversation of a run, **appended only**: `agent_run_id`, `seq` (unique
per run), `role` (`user`, `assistant`), `content` (jsonb: neutral blocks, and
for assistant messages the provider's own blocks for replay, ADR-051),
`created_at`.

#### ai_tool_calls

Every tool call a model proposed: `agent_run_id`, `tool_use_id` (unique per
run), `tool`, `arguments` (jsonb, masked for secrets), `status` (`proposed`,
`approved`, `denied`, `executed`, `failed`, `refused`), `needs_approval`,
`decided_by`/`_at`, `decision_note`, `result` (jsonb: the masked, truncated
text the model saw, whether it was an error, and the evidence it returned),
times.

### Phase 11 tables (migration `0008_monitoring`)

History needs no table of its own: timelines and comparisons are computed from
`evidence` (ADR-056). Watches, their runs and their alerts cascade with their
investigation; deleting a watch deletes its runs and alerts. Users and
evidence are `SET NULL`, so an alert outlives the deletion of the evidence it
compared and says so.

#### watches

What to collect again and how often: `investigation_id`, `name`, `kind`
(`indicator`, `lookalikes`, `feed`; checked), `input_text`, `indicator_type`,
`indicator_value`, `providers` (jsonb, null for "the plan chooses"), `options`
(jsonb: feed keywords), `interval_minutes` (positive; the configured minimum
is enforced by the service), `notify` (jsonb channels), `notify_min_severity`
(checked), `enabled`, `paused_reason` (set when the scheduler pauses it),
`next_run_at`, `last_run_at`, `runs`, `created_by` (the user it runs as), times.
A partial index on `next_run_at` where enabled serves the scheduler.

#### watch_runs

One scheduled collection: `watch_id`, `request_id` (the collection request,
`SET NULL`), `status` (`collecting`, `evaluated`, `skipped`, `failed`;
checked), `message`, `observations` (jsonb: series key to the evidence of this
run), `series`, `changes`, `alerts`, `started_at`, `evaluated_at`. A partial
index finds runs still collecting.

#### alerts

A difference between a series' previous observation and its new one:
`watch_id`, `run_id`, `investigation_id`, `entity_id`, `series`, `provider`,
`kind`, `severity` and `status` (`open`, `acknowledged`, `suppressed`;
checked), `title`, `explanation`, `earlier_evidence_id`/`later_evidence_id`
with their `_collected_at` times, `changes` (jsonb: the comparison as
computed), `is_simulated`, `status_by`/`_at`/`_note`, `suppressed_until`,
`notifications` (jsonb: what was sent and how it went), `created_at`.
Indexed by case and time, by watch and series (for suppression), and open
alerts.

### Phase 12 tables (migration `0009_workflows`)

Analytics need no table: every figure is computed from the existing records
(ADR-061). A workflow's versions and runs cascade with it; a run and its steps
cascade with their investigation. Users are `SET NULL`.

#### workflows

`name`, `description`, `current_version` (positive), `archived_at`,
`created_by`, times.

#### workflow_versions

An immutable definition: `workflow_id`, `version` (unique per workflow),
`definition` (jsonb: the validated stages with their parameters filled in),
`note`, `created_by`, `created_at`.

#### workflow_runs

One run of one version in one investigation: `workflow_id`, `version_id`,
`version`, `investigation_id`, `inputs` (jsonb: as typed), `indicators` (jsonb:
as resolved when the run was started), `status` (`queued`, `running`,
`completed`, `failed`, `cancelled`; checked), `message`, `cancel_requested`,
`lease_owner` and `lease_expires_at` (the runner holding it), `created_by` (the
user it runs as), `started_at`, `finished_at`, times. Indexed by case and by
workflow with time, and a partial index on active runs for the runner.

#### workflow_run_steps

One attempt of one stage: `run_id`, `seq`, `stage_key`, `stage_type`,
`attempt` (positive; unique with run and stage), `status` (`running`,
`waiting`, `completed`, `failed`, `cancelled`; checked), `message`, `input`,
`output`, `state` (jsonb: progress recorded before side effects, such as
submitted request ids, created watches and the written note), `error`,
`retryable`, `next_attempt_at`, `started_at`, `finished_at`, `updated_at`.

### Phase 13 table (migration `0010_reports`)

#### reports

One generated report: `investigation_id` (cascade: a purged case's reports go
with it, their files at the next housekeeping), `report_type` (`summary`,
`findings`, `evidence`, `entities`, `collection`; checked), `format` (`html`,
`pdf`, `json`, `csv`, `stix`; checked), `title`, `parameters` (jsonb: TLP,
masking and the other choices), `sha256` (the file in the encrypted report
store), `size`, `media_type`, `file_name`, `evidence_count`, `finding_count`,
`includes_simulated`, `generated_by` (`SET NULL`) and `generated_by_label`,
`generated_at`. Indexed by case with time and by time. The file itself is not
in the database: it is stored like a raw response, encrypted and addressed by
its hash, and included in backups.

No other table: the audit trail's new filters and export read `audit_events`,
and retention settings live in the configuration.

## Part B — Target model (after the first release)

### Providers (Phases 4 to 6)

| Table | Purpose | Key columns |
|---|---|---|
| provider_health | Historical health checks (Phase 2 keeps the latest on `providers`) | provider_id, checked_at, status, latency_ms, detail, quota (jsonb) |

Provider keys stay in the protected secret store, not in the database.

### Entities and history (Phase 11, built differently)

The planned `historical_observations` table was not needed: history is
computed from evidence, which already records what each source said and when
(Part A, Phase 11). `entity_identifiers` (alternative identifiers of an entity)
remains planned with entity resolution work. The relationship graph tables
were built in Phase 7 (Part A).

### Files (Phase 9, built differently)

The planned `uploaded_files` and `file_metadata` tables were not needed:
submitted files are stored as encrypted uploads with evidence about the file's
entity (Part A, Phase 9). Uploading a scope's authorisation document is not built (after the first
release).

### Monitoring (Phase 11, built)

Built as `watches`, `watch_runs` and `alerts` (Part A, Phase 11).

### Workflows (Phase 12, built)

Built as `workflows`, `workflow_versions`, `workflow_runs` and
`workflow_run_steps` (Part A, Phase 12).

### Reporting (Phase 13, built differently)

Built as `reports` (Part A, Phase 13). Report types are defined in code
(ADR-063), so the planned `report_templates` table was not needed; reports are
generated at once, so there is no `status`.

---

## Retention

| Data | Default | Mechanism |
|---|---|---|
| Expired and revoked sessions | 7 days after expiry | Worker housekeeping (implemented) |
| Audit events | Kept; `audit.retention_days` (at least 30) deletes older events, and the purge is itself audited | Worker housekeeping with the purge flag (implemented) |
| Generated reports | Kept until deleted; `reports.retention_days` deletes older reports and their files | Worker housekeeping (implemented) |
| Raw provider responses | 90 days (`collection.raw_retention_days`); kept while a live finding cites evidence derived from them | `raw_objects.retain_until`, purged by worker housekeeping (implemented) |
| Investigations | Until deleted; a deleted one can be restored for 30 days (`cases.deleted_retention_days`), then it is purged with its members, scopes links, indicators, attachments, findings and notes. Its collection requests and jobs (unlinked), evidence, reviews and audit events stay | `investigations.purge_after`, purged by worker housekeeping (implemented) |
| AI sessions, their conversations, tool calls and consents | With their investigation: purged with it | Foreign keys cascade from `investigations` (implemented) |


Raw responses are not kept indefinitely by default: they can contain personal
data and grow without bound. See [PRIVACY](../PRIVACY.md).
