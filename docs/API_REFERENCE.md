# API reference

Generated from the OpenAPI document by `scripts/dev/gen_docs.py`. Do not edit by
hand. The live document is served at `/api/v1/openapi.json`; interactive
documentation is available at `/api/docs` in development mode.

API version: `0.12.0`

## Conventions

* Base path: `/api/v1`. All request and response bodies are JSON.
* **Authentication**: a session cookie (browsers) or
  `Authorization: Bearer <token>` (CLI, desktop, scripts). Obtain either from
  `POST /api/v1/auth/login`.
* **CSRF**: cookie-authenticated `POST`, `PUT`, `PATCH` and `DELETE` requests
  must send the `X-CSRF-Token` header with the value returned by login or
  `GET /api/v1/auth/me`. Bearer-authenticated requests do not need it.
* **Errors** use one envelope:

  ```json
  { "error": { "code": "permission_denied", "message": "...",
               "details": [], "request_id": "..." } }
  ```

  `code` is stable and safe to branch on; `message` is for people.
* **Pagination**: list endpoints take `limit` (1 to 200, default 50) and an
  opaque `cursor`, and return `items` and `next_cursor` (null on the last page).
* Every response carries an `X-Request-ID` header; quote it when reporting a
  problem.

## auth

First-run setup, sign-in and the caller's own account.

### `GET /api/v1/auth/setup-status`

**Whether first-run setup is still needed**

No authentication required.

Responses: `200` `SetupStatus`

### `POST /api/v1/auth/setup`

**Create the first administrator**

Works exactly once, while no user exists, and only with the setup token that OmniOSINT wrote to a file readable by the installing user.

No authentication required.

Request body: `SetupRequest`

Responses: `201` `SetupResponse`, `403` `ErrorResponse`, `409` `ErrorResponse`, `429` `ErrorResponse`

### `POST /api/v1/auth/login`

**Sign in**

No authentication required.

Request body: `LoginRequest`

Responses: `200` `LoginResponse`, `401` `ErrorResponse`, `429` `ErrorResponse`

### `POST /api/v1/auth/logout`

**Sign out**

Requires a signed-in user.

Responses: `204`, `401` `ErrorResponse`

### `GET /api/v1/auth/me`

**The signed-in user, their permissions and CSRF token**

Requires a signed-in user.

Responses: `200` `AuthState`, `401` `ErrorResponse`

### `POST /api/v1/auth/change-password`

**Change your password**

Ends every other session of the same user.

Requires a signed-in user.

Request body: `ChangePasswordRequest`

Responses: `200` `ChangePasswordResponse`, `401` `ErrorResponse`

### `GET /api/v1/auth/sessions`

**Your active sessions**

Requires a signed-in user.

Responses: `200` `SessionList`, `401` `ErrorResponse`

### `DELETE /api/v1/auth/sessions/{session_id}`

**End one of your sessions**

Requires a signed-in user.

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `404` `ErrorResponse`

## admin

User accounts, roles and the audit trail.

### `GET /api/v1/admin/users`

**List users**

Requires permission: `users:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no | Maximum number of items to return. |
| `cursor` | query | no | Opaque cursor from a previous page's `next_cursor`. |
| `search` | query | no | Matches username, display name or email. |

Responses: `200` `UserList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/admin/users`

**Create a user**

Requires permission: `users:manage`

Request body: `UserCreate`

Responses: `201` `UserOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/admin/users/{user_id}`

**Get a user**

Requires permission: `users:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `user_id` | path | yes |  |

Responses: `200` `UserOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PATCH /api/v1/admin/users/{user_id}`

**Change a user**

Only the fields sent are changed. A change that would leave no active administrator is refused.

Requires permission: `users:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `user_id` | path | yes |  |

Request body: `UserUpdate`

Responses: `200` `UserOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/admin/users/{user_id}`

**Delete a user**

The account is deactivated and can no longer sign in. Its username stays reserved so that earlier audit entries remain unambiguous.

Requires permission: `users:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `user_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/admin/users/{user_id}/reset-password`

**Set a new password for a user**

Ends all of the user's sessions and clears any lockout.

Requires permission: `users:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `user_id` | path | yes |  |

Request body: `PasswordReset`

Responses: `200` `UserOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/admin/users/{user_id}/unlock`

**Clear a sign-in lockout**

Requires permission: `users:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `user_id` | path | yes |  |

Responses: `200` `UserOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/admin/roles`

**List roles and their permissions**

Requires permission: `roles:read`

Responses: `200` `RoleList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/admin/audit-events`

**Read the audit trail**

Newest first. Filters combine: category, action, outcome, the actor (by id, or by a part of their label), the target, an investigation and a time range.

Requires permission: `audit:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no | Maximum number of items to return. |
| `cursor` | query | no | Opaque cursor from a previous page's `next_cursor`. |
| `category` | query | no |  |
| `action` | query | no |  |
| `outcome` | query | no |  |
| `actor_user_id` | query | no |  |
| `actor` | query | no | Part of the label. |
| `target_type` | query | no |  |
| `target_id` | query | no |  |
| `investigation_id` | query | no |  |
| `since` | query | no | Inclusive lower bound. |
| `until` | query | no | Exclusive upper bound. |

Responses: `200` `AuditEventList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/admin/audit-events/export`

**Export the audit trail as CSV**

The events matching the same filters as the listing, newest first, at most 50,000. Cells a spreadsheet would run as a formula are prefixed with an apostrophe. The export itself is audited with the file's SHA-256, which `X-Content-SHA256` also carries.

Requires permission: `audit:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `category` | query | no |  |
| `action` | query | no |  |
| `outcome` | query | no |  |
| `actor_user_id` | query | no |  |
| `actor` | query | no |  |
| `target_type` | query | no |  |
| `target_id` | query | no |  |
| `investigation_id` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |

Responses: `200`, `401` `ErrorResponse`, `403` `ErrorResponse`

## system

Health, version, the feature registry and system status.

### `GET /api/v1/system/health/live`

**Liveness: the API process is running**

No authentication required.

Responses: `200` `LiveResponse`

### `GET /api/v1/system/health/ready`

**Readiness: the API can serve requests**

Returns 200 when the database is reachable and its schema is current (status `ok` or `degraded`), otherwise 503. Component names and states only; details are in `/system/status`.

No authentication required.

Responses: `200` `ReadyResponse`, `503` `ReadyResponse`

### `GET /api/v1/system/info`

**Service name, version and whether first-run setup is pending**

No authentication required.

Responses: `200` `SystemInfo`

### `GET /api/v1/system/features`

**What is available and what is planned**

The feature registry. The interface uses it to show unbuilt sections as planned instead of presenting controls that do nothing.

Requires a signed-in user.

Responses: `200` `FeatureList`, `401` `ErrorResponse`

### `GET /api/v1/system/status`

**Detailed system and service status**

Requires permission: `system:read`

Responses: `200` `SystemStatus`, `401` `ErrorResponse`, `403` `ErrorResponse`

## dashboard

Dashboard data. Every number is a database record.

### `GET /api/v1/dashboard`

**Dashboard data**

Requires a signed-in user.

Responses: `200` `DashboardResponse`, `401` `ErrorResponse`

## providers

The provider catalogue, the adapters that exist, their state and their health checks.

### `GET /api/v1/providers`

**List the provider catalogue**

The inventory of data sources and tools the platform is designed to integrate, each with its real status. `counts` and `categories` describe the whole catalogue, not only the filtered items.

Requires a signed-in user.

| Parameter | In | Required | Description |
|---|---|---|---|
| `category` | query | no |  |
| `status` | query | no |  |
| `q` | query | no | Matches name, identifier or notes. |

Responses: `200` `ProviderList`, `401` `ErrorResponse`

### `GET /api/v1/providers/adapters`

**List installed adapters and their state**

Adapters are the code that can collect. Each has its real status, circuit breaker state, capabilities and today's usage.

Requires permission: `collection:read`

Responses: `200` `AdapterList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/providers/{provider_id}/health`

**Run a provider's health check**

Only adapters can be checked; catalogue entries report their planned status.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `provider_id` | path | yes |  |

Responses: `200` `HealthOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `GET /api/v1/providers/{provider_id}`

**Get one catalogue entry**

Requires a signed-in user.

| Parameter | In | Required | Description |
|---|---|---|---|
| `provider_id` | path | yes |  |

Responses: `200` `ProviderOut`, `401` `ErrorResponse`, `404` `ErrorResponse`

### `PUT /api/v1/providers/{provider_id}/credentials/{name}`

**Store a provider credential**

Stores a key or token in the protected secret store (Windows DPAPI on Windows). The value is never returned, logged or written to the audit trail; the audit event records who set which credential. Collection and health checks use it at once.

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `provider_id` | path | yes |  |
| `name` | path | yes |  |

Request body: `CredentialSet`

Responses: `200` `CredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `DELETE /api/v1/providers/{provider_id}/credentials/{name}`

**Remove a provider credential**

Deletes the stored value. The provider then reads as not configured.

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `provider_id` | path | yes |  |
| `name` | path | yes |  |

Responses: `200` `CredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## intelligence

The intelligence modules (domain, IP, autonomous system, email, phone, username) and entity profiles built from the evidence you may see.

### `GET /api/v1/intelligence/modules`

**The intelligence modules**

Each module with the indicator and entity types it serves and the provider capabilities that collect for it, with their real status.

Requires permission: `evidence:read`

Responses: `200` `ModuleList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/intelligence/profiles/{entity_id}`

**The profile of an entity**

What the evidence you may see says about one entity, section by section. Every statement cites its evidence; statements worked out from the evidence say how. Simulated evidence is left out and counted. `module` chooses among the modules that cover the entity (an IP address's main profile, or its internet exposure); the main one by default.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `entity_id` | path | yes |  |
| `module` | query | no |  |

Responses: `200` `ProfileOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/intelligence/profiles`

**Find an entity's profile by module and value**

The profile of the entity a module would record for `value` (for example module=domain, value=example.com). 404 when nothing is known about it yet.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `module` | query | yes |  |
| `value` | query | yes |  |

Responses: `200` `ProfileOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## investigations

Cases: members, scopes, indicators, collection history, evidence, findings, notes, activity, timeline, export and comparison. A case you cannot open answers 404.

### `GET /api/v1/investigations`

**Search investigations**

The investigations you can open. `q` matches the title, reference, description, objective, tags and indicator values; filter by status, tag, assignee and creation date. `deleted=true` lists deleted investigations awaiting purge (needs cases:delete).

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `q` | query | no |  |
| `status` | query | no |  |
| `tag` | query | no |  |
| `assignee` | query | no |  |
| `created_from` | query | no |  |
| `created_to` | query | no |  |
| `deleted` | query | no |  |
| `sort` | query | no |  |
| `offset` | query | no |  |
| `limit` | query | no |  |

Responses: `200` `CaseListOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/investigations`

**Create an investigation**

You become its owner. An assignee is added as an editor.

Requires permission: `cases:create`

Request body: `CaseIn`

Responses: `201` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/compare`

**Compare two investigations**

Indicators, entities and sources the two share, and those only one has.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `a` | query | yes |  |
| `b` | query | yes |  |

Responses: `200` `CompareOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}`

**Open an investigation**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PATCH /api/v1/investigations/{case}`

**Change an investigation's details**

Title, description, objective, tags and assignee. Owners only.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `CaseUpdateIn`

Responses: `200` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}`

**Delete an investigation**

It disappears from lists and can be restored until it is purged after `cases.deleted_retention_days`. Its collection history and evidence are kept.

Requires permission: `cases:delete`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `CaseOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/investigations/{case}/status`

**Change an investigation's status**

Draft and planned move to running; running to paused, awaiting review or completed; paused back to running; awaiting review to running or completed. Archiving and reopening have their own actions.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `StatusIn`

Responses: `200` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/archive`

**Archive an investigation**

An archived investigation is read-only until it is reopened. Owners only.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/reopen`

**Reopen a completed or archived investigation**

It returns to running, with its history intact. Owners only.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `ReasonIn` or `null`

Responses: `200` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/duplicate`

**Duplicate an investigation**

A new draft with the same description, objective, tags, indicators and (if you may read scopes) scopes. Evidence, findings, notes and members are not copied.

Requires permission: `cases:create`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `DuplicateIn` or `null`

Responses: `201` `CaseDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/restore`

**Restore a deleted investigation**

Requires permission: `cases:delete`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `CaseOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PUT /api/v1/investigations/{case}/members`

**Add a member or change their role**

Owners only. An investigation always keeps at least one owner.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `MemberIn`

Responses: `200` `MemberOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/members/{user}`

**Remove a member**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `user` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/scopes`

**Attach a recorded scope**

Active collection in the investigation may use only its attached scopes. Owners with scopes:read; a revoked or expired scope cannot be attached.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `CaseScopeIn`

Responses: `201` `ScopeOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/scopes/{scope_id}`

**Detach a scope**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `scope_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/indicators`

**Add an input indicator**

Classified like a search; an ambiguous input needs `type`. Editors and owners.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `IndicatorIn`

Responses: `201` `IndicatorOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/indicators/{indicator_id}`

**Remove an indicator**

Its collection history stays with the investigation.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `indicator_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/{case}/requests`

**Collection history**

Every collection run for the investigation, newest first, with its jobs.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `CaseRequestList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}/evidence`

**Results: the evidence attached to the investigation**

Filter, sort and page the results. `format=csv` downloads every matching row (cells that a spreadsheet would run as formulas are neutralised).

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `q` | query | no |  |
| `kind` | query | no |  |
| `source` | query | no |  |
| `entity_type` | query | no |  |
| `verification` | query | no |  |
| `simulated` | query | no |  |
| `sort` | query | no |  |
| `order` | query | no |  |
| `offset` | query | no |  |
| `limit` | query | no |  |
| `format` | query | no |  |

Responses: `200` `ResultListOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/investigations/{case}/evidence`

**Attach evidence to the investigation**

Evidence you can see elsewhere (needs evidence:read). Editors and owners.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `AttachIn`

Responses: `201` `ResultRowOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/evidence/{evidence_id}`

**Detach evidence an analyst attached**

Evidence the investigation collected stays: it is part of its history.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `evidence_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/{case}/evidence/{evidence_id}`

**Evidence in the investigation**

Provenance, integrity, verification history, the findings citing it and the notes about it. Members need no global evidence permission to see their case's evidence.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `evidence_id` | path | yes |  |

Responses: `200` `CaseEvidenceDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}/evidence/{evidence_id}/raw`

**The raw response behind evidence in the investigation**

Masked; `unmasked=true` needs evidence:read_raw and is audited.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `evidence_id` | path | yes |  |
| `unmasked` | query | no |  |

Responses: `200` `RawOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/evidence/{evidence_id}/reviews`

**Review evidence in the investigation**

Needs evidence:review and an editor role. Simulated evidence cannot be reviewed.

Requires permission: `evidence:review`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `evidence_id` | path | yes |  |

Request body: `ReviewIn`

Responses: `201` `ReviewOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/{case}/findings`

**Findings**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `status` | query | no |  |

Responses: `200` `FindingList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/investigations/{case}/findings`

**State a finding**

It may cite evidence attached to the investigation; a supported finding must cite some. Editors and owners.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `FindingIn`

Responses: `201` `FindingOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `PATCH /api/v1/investigations/{case}/findings/{finding_id}`

**Change a finding**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `finding_id` | path | yes |  |

Request body: `FindingUpdateIn`

Responses: `200` `FindingOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/findings/{finding_id}`

**Delete a finding**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `finding_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/investigations/{case}/findings/{finding_id}/evidence`

**Cite evidence in a finding**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `finding_id` | path | yes |  |

Request body: `CiteIn`

Responses: `200` `FindingOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/findings/{finding_id}/evidence/{evidence_id}`

**Stop citing evidence in a finding**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `finding_id` | path | yes |  |
| `evidence_id` | path | yes |  |

Responses: `200` `FindingOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/{case}/notes`

**Analyst notes**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `target_type` | query | no |  |
| `target_id` | query | no |  |

Responses: `200` `NoteList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/investigations/{case}/notes`

**Add a note**

About the investigation, or one of its indicators, evidence, findings or entities.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `NoteIn`

Responses: `201` `NoteOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `PATCH /api/v1/investigations/{case}/notes/{note_id}`

**Edit a note**

Its author, or an owner of the investigation.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `note_id` | path | yes |  |

Request body: `NoteUpdateIn`

Responses: `200` `NoteOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/investigations/{case}/notes/{note_id}`

**Delete a note**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `note_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/investigations/{case}/activity`

**Activity log**

Everything done in the investigation, newest first, from the audit trail.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `ActivityList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}/timeline`

**Timeline**

Observations (by the time the source says they were true, else when collected), collection runs, findings and status changes, newest first.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `TimelineOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}/entities`

**Entities in the investigation**

From its indicators and its evidence, with how much evidence each has.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `CaseEntityList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/investigations/{case}/export`

**Export the investigation**

One JSON document with the case, members, scopes, indicators, collection history, evidence (with hashes and reviews), findings and notes. Raw responses are left out unless `include_raw=true`, and then included only masked. Every export is audited.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `include_raw` | query | no |  |

Responses: `200`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## history

Observations of an entity over time and what changed between two.

### `GET /api/v1/history/entities/{entity_id}`

**An entity's observations over time**

Observations grouped by source and kind, oldest first, each marked if it differs from the one before it.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `entity_id` | path | yes |  |
| `include_simulated` | query | no |  |

Responses: `200` `HistoryTimelineOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/history/compare`

**Compare two observations**

What changed between two observations of the same entity. The earlier one is whichever was collected first, whatever the order given. Each side shows its source and when it was collected.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `earlier` | query | yes | An evidence id. |
| `later` | query | yes | Another evidence id of the same entity. |

Responses: `200` `HistoryComparisonOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## monitoring

Watches on indicators, run on a schedule within quotas and rate limits, and the alerts raised when what a source reports changes.

### `GET /api/v1/monitoring/settings`

**Monitoring limits and notification channels**

Requires permission: `cases:read`

Responses: `200` `MonitoringSettingsOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `PUT /api/v1/monitoring/credentials/{name}`

**Store a notification credential**

The webhook signing secret or the SMTP password. Never returned or logged.

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `name` | path | yes |  |

Request body: `MonitoringCredentialIn`

Responses: `200` `MonitoringCredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `DELETE /api/v1/monitoring/credentials/{name}`

**Remove a notification credential**

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `name` | path | yes |  |

Responses: `200` `MonitoringCredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/monitoring/test-notification`

**Send a test notification**

Sends a notification that names no case, to check a channel's set-up.

Requires permission: `system:manage`

Request body: `TestNotificationIn`

Responses: `200` `TestNotificationOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/monitoring/watches`

**Watches**

Watches in the cases the caller can read, newest first.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `investigation_id` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `WatchList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/monitoring/watches`

**Create a watch**

The watch's first run starts on the scheduler's next pass and records a baseline. Refused when nothing in the plan could run without approval.

Requires permission: `collection:run`

Request body: `WatchIn`

Responses: `201` `WatchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/monitoring/watches/{watch_id}`

**Get a watch**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `watch_id` | path | yes |  |

Responses: `200` `WatchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PATCH /api/v1/monitoring/watches/{watch_id}`

**Change a watch**

Turning a paused watch back on makes it run on the caller's behalf.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `watch_id` | path | yes |  |

Request body: `WatchPatch`

Responses: `200` `WatchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `DELETE /api/v1/monitoring/watches/{watch_id}`

**Delete a watch**

Deletes the watch with its runs and alerts. The evidence collected stays.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `watch_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/monitoring/watches/{watch_id}/run`

**Run a watch now**

Makes the watch due; the scheduler starts it on its next pass.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `watch_id` | path | yes |  |

Responses: `202` `WatchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/monitoring/watches/{watch_id}/runs`

**A watch's runs**

Newest first, with why a run was skipped or failed.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `watch_id` | path | yes |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `WatchRunList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/monitoring/alerts`

**Alerts**

Alerts in the cases the caller can read, newest first.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `investigation_id` | query | no |  |
| `watch_id` | query | no |  |
| `status` | query | no |  |
| `severity` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `AlertList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/monitoring/alerts/summary`

**Open alerts by severity**

Requires permission: `cases:read`

Responses: `200` `AlertSummaryOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/monitoring/alerts/{alert_id}`

**Get an alert**

The alert with the two observations it compares, each with its source and time.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `alert_id` | path | yes |  |

Responses: `200` `AlertDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/monitoring/alerts/{alert_id}/status`

**Acknowledge, suppress or reopen an alert**

Suppressing an alert also suppresses new alerts of the same watch and series until the given time: they are still recorded, but not notified.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `alert_id` | path | yes |  |

Request body: `AlertStatusIn`

Responses: `200` `AlertOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## analytics

Counts and graph measures over recorded data the caller may see; nothing is estimated or sampled.

### `GET /api/v1/analytics/overview`

**Collection, evidence, alerts and workflow figures**

Counts per day and per provider over the last `days` days (at most 365).

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `days` | query | no |  |

Responses: `200` `OverviewOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/analytics/shared-entities`

**Entities observed in more than one investigation**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no |  |

Responses: `200` `SharedEntities`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/analytics/cases/{case_id}/graph`

**Structure of a case's relationship graph**

Measures describe the case's graph as drawn from collected evidence: a central entity is well connected in the data, which says nothing about its importance or role.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case_id` | path | yes |  |
| `depth` | query | no |  |

Responses: `200` `GraphMeasuresOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## reports

Reports rendered from a case as HTML, PDF, JSON, CSV or STIX 2.1, citing their evidence; stored encrypted, every generation and download audited with its hash.

### `GET /api/v1/reports/types`

**Report types and formats**

The report types, what each shows, and the formats each can be written in.

Requires permission: `cases:read`

Responses: `200` `ReportTypeList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/reports`

**List reports**

Newest first; only reports of cases the caller may read.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `investigation` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `ReportList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/reports`

**Generate a report**

Renders the report from the case as it is now and stores it encrypted. Raw provider responses are never included. Credential-like values are masked unless `redact` is false. Audited with the file's SHA-256.

Requires permission: `cases:read`

Request body: `ReportIn`

Responses: `201` `ReportOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/reports/{report_id}`

**A report's record**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `report_id` | path | yes |  |

Responses: `200` `ReportOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `DELETE /api/v1/reports/{report_id}`

**Delete a report**

Needs the right to change the case, or having generated the report. Audited.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `report_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/reports/{report_id}/download`

**Download a report**

The file as generated. `X-Content-SHA256` carries its hash, which matches the record and the audit trail. Audited.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `report_id` | path | yes |  |

Responses: `200`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## workflows

Saved, versioned pipelines of fixed stage types, run in a case by the worker; every stage attempt is recorded with its input, output and error.

### `GET /api/v1/workflows/stages`

**Stage types**

The fixed stage types a workflow is built from, with their parameters.

Requires permission: `cases:read`

Responses: `200` `StageCatalogueOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/workflows`

**Saved workflows**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `include_archived` | query | no |  |

Responses: `200` `WorkflowList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/workflows`

**Save a workflow**

Requires permission: `workflows:manage`

Request body: `WorkflowIn`

Responses: `201` `WorkflowDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/workflows/runs`

**Workflow runs**

Runs in the cases the caller can read, newest first.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `workflow_id` | query | no |  |
| `investigation_id` | query | no |  |
| `status` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `RunList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/workflows/runs/{run_id}`

**A workflow run with every step attempt**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `run_id` | path | yes |  |

Responses: `200` `RunDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/workflows/runs/{run_id}/cancel`

**Cancel a run**

The run stops before its next stage; collection already started finishes.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `run_id` | path | yes |  |

Responses: `200` `RunDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/workflows/runs/{run_id}/retry`

**Retry a failed run**

Tries the failed stage again as a new attempt, keeping what earlier attempts started; finished stages are not run again.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `run_id` | path | yes |  |

Responses: `200` `RunDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/workflows/{workflow_id}`

**A saved workflow with its versions**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `workflow_id` | path | yes |  |

Responses: `200` `WorkflowDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PATCH /api/v1/workflows/{workflow_id}`

**Change a workflow**

A changed definition is saved as a new version; runs keep theirs.

Requires permission: `workflows:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `workflow_id` | path | yes |  |

Request body: `WorkflowPatch`

Responses: `200` `WorkflowDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/workflows/{workflow_id}/runs`

**Run a workflow in a case**

Starts the workflow's current version for the given indicators. The worker carries it out on the caller's behalf; steps that need approval are left out.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `workflow_id` | path | yes |  |

Request body: `RunIn`

Responses: `201` `RunDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

## ai

### `GET /api/v1/ai/status`

**Model providers, limits and tools**

Which model providers can be used, whether local-only mode is on, and the tools the agents may call with the permission each needs.

Requires permission: `cases:read`

Responses: `200` `AiStatusOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `PUT /api/v1/ai/credentials/{name}`

**Store a model credential**

Stores the key in the protected secret store (Windows DPAPI on Windows). The value is never returned, logged or audited. Storing the cloud key does not turn off local-only mode and does not give any case consent.

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `name` | path | yes |  |

Request body: `AiCredentialIn`

Responses: `200` `AiCredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `DELETE /api/v1/ai/credentials/{name}`

**Remove a model credential**

Requires permission: `system:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `name` | path | yes |  |

Responses: `200` `AiCredentialOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/ai/cases/{case_id}/consent`

**A case's consent to the cloud model**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case_id` | path | yes |  |

Responses: `200` `AiConsentsOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `PUT /api/v1/ai/cases/{case_id}/consent`

**Consent to sending a case's data to the cloud model**

Only the case's owner can consent. Sessions of the case may then send the case's evidence, as the agents' tools return it, to the cloud model, as described in the data note. Local-only mode must also be off and a key stored.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case_id` | path | yes |  |

Request body: `AiConsentIn`

Responses: `201` `AiConsentOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/ai/cases/{case_id}/consent`

**Withdraw a case's consent to the cloud model**

Queued and waiting cloud sessions of the case are cancelled; running ones stop before their next model call.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case_id` | path | yes |  |
| `provider` | query | no |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/ai/sessions`

**Start an AI investigation session**

Queues a session for the worker. The lead agent reads the case and proposes a plan, which waits for approval before anything runs.

Requires permission: `ai:use`

Request body: `AiSessionIn`

Responses: `201` `AiSessionOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/ai/sessions`

**AI sessions**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `investigation_id` | query | no |  |
| `limit` | query | no |  |

Responses: `200` `AiSessionListOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/ai/sessions/{session_id}`

**An AI session: plan, steps, tool calls and report**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |

Responses: `200` `AiSessionDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/ai/sessions/{session_id}/transcript`

**What the agents and the model said**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |

Responses: `200` `AiTranscriptOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/ai/sessions/{session_id}/plan`

**Approve or reject the plan**

Requires permission: `ai:use`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |

Request body: `AiPlanDecisionIn`

Responses: `200` `AiSessionDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/ai/sessions/{session_id}/tool-calls/{call_id}`

**Approve or deny a proposed tool call**

The approver needs the tool's own permission too: approving a collection needs collection:run.

Requires permission: `ai:use`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |
| `call_id` | path | yes |  |

Request body: `AiToolDecisionIn`

Responses: `200` `AiToolCallOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/ai/sessions/{session_id}/cancel`

**Cancel a session**

Requires permission: `ai:use`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |

Responses: `200` `AiSessionOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/ai/sessions/{session_id}/findings/{index}/promote`

**Make a supported finding a candidate finding of the case**

Attaches the evidence the finding cites to the case and creates a candidate finding for an analyst to review. Unsupported claims and findings of simulated sessions cannot be promoted.

Requires permission: `ai:use`

| Parameter | In | Required | Description |
|---|---|---|---|
| `session_id` | path | yes |  |
| `index` | path | yes |  |

Responses: `201` `AiPromotedOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

## collection

### `POST /api/v1/collection/plan`

**Preview a collection plan**

What would run for the input, and why each provider would or would not be used. Nothing is collected. An ambiguous input needs `type`.

Requires permission: `collection:read`

Request body: `PlanRequest`

Responses: `200` `PlanOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/collection/requests`

**Submit a collection request**

Computes the plan again and queues every step that can run. Active operations and paid calls above the threshold wait for approval.

Requires permission: `collection:run`

Request body: `PlanRequest`

Responses: `201` `RequestOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `GET /api/v1/collection/requests`

**List collection requests**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `RequestList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `GET /api/v1/collection/requests/{request_id}`

**Get a collection request, its plan and its jobs**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `request_id` | path | yes |  |

Responses: `200` `RequestDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/collection/requests/{request_id}/cancel`

**Cancel every unfinished job of a request**

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `request_id` | path | yes |  |

Responses: `200` `RequestOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `503` `ErrorResponse`

### `GET /api/v1/collection/jobs`

**List jobs (the job history)**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `status` | query | no |  |
| `provider` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `JobList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `503` `ErrorResponse`

### `GET /api/v1/collection/jobs/{job_id}`

**Get a job with its history and results**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `job_id` | path | yes |  |

Responses: `200` `JobDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/collection/jobs/{job_id}/approve`

**Approve a job that waits for approval**

Active operations are checked against their scope again before approval.

Requires permission: `collection:approve`

| Parameter | In | Required | Description |
|---|---|---|---|
| `job_id` | path | yes |  |

Responses: `200` `JobOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/collection/jobs/{job_id}/cancel`

**Cancel a job**

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `job_id` | path | yes |  |

Responses: `200` `JobOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `503` `ErrorResponse`

### `POST /api/v1/collection/jobs/{job_id}/retry`

**Retry a failed or cancelled job**

An active operation goes back to waiting for approval.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `job_id` | path | yes |  |

Responses: `200` `JobOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `503` `ErrorResponse`

## evidence

### `GET /api/v1/evidence`

**List evidence**

Newest first. Simulated evidence is included and flagged unless excluded.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `entity_id` | query | no |  |
| `job_id` | query | no |  |
| `include_simulated` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `EvidenceList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/evidence/{evidence_id}`

**Get evidence with its entity, source, integrity and reviews**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `evidence_id` | path | yes |  |

Responses: `200` `EvidenceDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/evidence/{evidence_id}/reviews`

**Record a verification review of evidence**

Evidence is never changed: the review is added to its history and its verification status is the latest review. Simulated evidence cannot be reviewed.

Requires permission: `evidence:review`

| Parameter | In | Required | Description |
|---|---|---|---|
| `evidence_id` | path | yes |  |

Request body: `ReviewIn`

Responses: `201` `ReviewOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/evidence/{evidence_id}/raw`

**The raw response behind evidence**

Credential-like fields are masked. `unmasked=true` needs the `evidence:read_raw` permission and is recorded in the audit trail. A response that is not JSON cannot be masked, so it is shown only unmasked (409 `raw_not_maskable` otherwise).

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `evidence_id` | path | yes |  |
| `unmasked` | query | no |  |

Responses: `200` `RawOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/entities`

**List entities**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `type` | query | no |  |
| `search` | query | no |  |
| `limit` | query | no |  |
| `cursor` | query | no |  |

Responses: `200` `EntityList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/entities/{entity_id}`

**Get an entity**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `entity_id` | path | yes |  |

Responses: `200` `EntityOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/sources`

**The source registry**

Every source evidence can be attributed to, with its lineage.

Requires permission: `evidence:read`

Responses: `200` `SourceList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `PUT /api/v1/sources/{source_id}/reliability`

**Assess a source's reliability**

Records how reliable the source is, with the reason, kept with its history. Relationship confidence reports it; nothing is scored from it.

Requires permission: `sources:assess`

| Parameter | In | Required | Description |
|---|---|---|---|
| `source_id` | path | yes |  |

Request body: `ReliabilityIn`

Responses: `200` `SourceOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## files

### `GET /api/v1/files/status`

**What file analysis can do here**

Requires permission: `evidence:read`

Responses: `200` `FileStatusOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/files`

**Analyse an image or document**

The request body is the file itself. It is read in a separate process with time and memory limits; nothing in it is run, rendered or fetched. The file is stored encrypted as evidence with its metadata, text, the identifiers its text mentions, its links, any coordinates written into it, and earlier images that look similar. Executables, archives and unrecognised binary files are refused (422).

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `file_name` | query | no |  |
| `ocr` | query | no | Read text in images with Tesseract, if installed. |
| `investigation_id` | query | no |  |

Responses: `201` `FileOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `413`

### `GET /api/v1/files`

**List analysed images and documents**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `kind` | query | no |  |
| `investigation_id` | query | no |  |
| `limit` | query | no |  |

Responses: `200` `FileList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/files/{sha256}`

**What was read from a file**

The most recent analysis of the file that the caller may see.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `sha256` | path | yes |  |

Responses: `200` `FileOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## geospatial

### `GET /api/v1/geo/settings`

**Map tiles and place search here**

Requires permission: `evidence:read`

Responses: `200` `GeoSettingsOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/geo/points`

**Locations in the evidence**

Coordinates written into submitted images, IP geolocation estimates and place names looked up for coordinates, each with how approximate it is and a link to its evidence. Only evidence the caller may see is included.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `investigation_id` | query | no |  |
| `layer` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |
| `limit` | query | no |  |

Responses: `200` `MapPointsOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/geo/search`

**Find a place**

Sends the text to OpenStreetMap Nominatim and returns matching places, to move the map. Results are not evidence and are not stored, apart from a day's cache. Send a search only when the analyst submits one (the public instance forbids searching as the user types).

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `q` | query | yes |  |

Responses: `200` `PlaceSearchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `409` `ErrorResponse`

## graph

### `GET /api/v1/graph/relation-types`

**Relationship types and statuses**

What each relationship type means, read in both directions.

Requires permission: `cases:read`

Responses: `200` `RelationTypeList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/graph/investigations/{case}`

**The investigation's graph**

The case's entities (its indicators and attached evidence) and the relationships between them and their neighbours, `depth` relationships out. Each edge says whether it is derived, a candidate, observed, supported by independent sources, or reviewed.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `depth` | query | no | Relationships out. |
| `scope` | query | no | case: only evidence attached to the case; visible: all evidence you may see. |
| `entity_types` | query | no |  |
| `relation_types` | query | no |  |
| `statuses` | query | no |  |
| `include_rejected` | query | no |  |
| `include_derived` | query | no |  |
| `include_simulated` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |
| `min_sources` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200` `GraphOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/graph/investigations/{case}/export`

**Export the investigation's graph**

JSON, GraphML, or the nodes or edges as CSV. Exports are audited.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `format` | query | no |  |
| `depth` | query | no | Relationships out. |
| `scope` | query | no | case: only evidence attached to the case; visible: all evidence you may see. |
| `entity_types` | query | no |  |
| `relation_types` | query | no |  |
| `statuses` | query | no |  |
| `include_rejected` | query | no |  |
| `include_derived` | query | no |  |
| `include_simulated` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |
| `min_sources` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/graph/investigations/{case}/relationships/{relationship_id}`

**A relationship in the investigation**

The edge, the evidence behind it, the cases' assertions of it, its review history and its confidence, dimension by dimension.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `relationship_id` | path | yes |  |

Responses: `200` `RelationshipDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/relationships`

**Assert a relationship**

An analyst's hypothesis, recorded in this case: it is a candidate until reviewed as verified against evidence.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `AssertIn`

Responses: `201` `AssertOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/relationships/{relationship_id}/reviews`

**Review a relationship**

Record verified, conflicting, rejected or needs_review (or cleared, to return to what the evidence says). Verified needs cited evidence that was itself reviewed as verified. Needs evidence:review and an editor role.

Requires permission: `evidence:review`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `relationship_id` | path | yes |  |

Request body: `RelationshipReviewIn`

Responses: `201` array of `RelationshipReviewOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/relationships/{relationship_id}/confidence`

**Assess one confidence dimension of a relationship**

Kept with its history next to the computed value; never blended into a score.

Requires permission: `evidence:review`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `relationship_id` | path | yes |  |

Request body: `AssessIn`

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/graph/investigations/{case}/candidates`

**Possible duplicate entities in the investigation**

Pairs of the case's entities that may be the same thing, awaiting review. The identifier rules run first when you may resolve entities.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `MergeCandidateList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/candidates`

**Propose that two entities are the same**

Requires permission: `entities:resolve`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `ProposeIn`

Responses: `201` `MergeCandidateOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/candidates/{candidate_id}/decision`

**Merge or reject a candidate pair**

A merge needs a rationale and evidence about the entities (unless an identifier rule found the pair); names, usernames, images and locations need evidence reviewed as verified. Merges apply in every case and can be undone.

Requires permission: `entities:resolve`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `candidate_id` | path | yes |  |

Request body: `DecideIn`

Responses: `200` `MergeCandidateOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/entities/{entity_id}/unmerge`

**Separate a merged entity again**

Requires permission: `entities:resolve`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `entity_id` | path | yes |  |

Request body: `UnmergeIn`

Responses: `200` `UnmergeOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/graph/investigations/{case}/snapshots`

**Saved graph snapshots**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Responses: `200` `SnapshotList`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/graph/investigations/{case}/snapshots`

**Save the graph as a snapshot**

Keeps the graph as it is now, with the filters used and the layout.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |

Request body: `SnapshotIn`

Responses: `201` `SnapshotOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/graph/snapshots/{snapshot_id}`

**A saved graph snapshot**

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `snapshot_id` | path | yes |  |

Responses: `200` `SnapshotDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/graph/entities/{entity_id}`

**An entity's neighbourhood**

Relationships around one entity, from all the evidence you may see.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `entity_id` | path | yes |  |
| `depth` | query | no | Relationships out. |
| `scope` | query | no | case: only evidence attached to the case; visible: all evidence you may see. |
| `entity_types` | query | no |  |
| `relation_types` | query | no |  |
| `statuses` | query | no |  |
| `include_rejected` | query | no |  |
| `include_derived` | query | no |  |
| `include_simulated` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |
| `min_sources` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200` `GraphOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/graph/paths`

**Shortest paths between two entities**

Up to five shortest paths, relationships read in either direction, at most `depth` (up to 6) relationships long. With `investigation`, only that case's evidence counts.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `from` | query | yes |  |
| `to` | query | yes |  |
| `investigation` | query | no |  |
| `max_depth` | query | no |  |
| `depth` | query | no | Relationships out. |
| `scope` | query | no | case: only evidence attached to the case; visible: all evidence you may see. |
| `entity_types` | query | no |  |
| `relation_types` | query | no |  |
| `statuses` | query | no |  |
| `include_rejected` | query | no |  |
| `include_derived` | query | no |  |
| `include_simulated` | query | no |  |
| `since` | query | no |  |
| `until` | query | no |  |
| `min_sources` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200` `PathOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## scopes

### `GET /api/v1/scopes`

**List scopes**

Requires permission: `scopes:read`

Responses: `200` `ScopeList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/scopes`

**Record a scope of written authorisation**

Creating a scope states that written authorisation exists for every target it lists (`authorization_confirmed` must be true). It is recorded in the audit trail.

Requires permission: `scopes:manage`

Request body: `ScopeIn`

Responses: `201` `ScopeDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `GET /api/v1/scopes/{scope_id}`

**Get a scope and its rules**

Requires permission: `scopes:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |

Responses: `200` `ScopeDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/scopes/{scope_id}/rules`

**Add a target or an exclusion**

Requires permission: `scopes:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |

Request body: `ScopeRuleIn`

Responses: `201` `ScopeDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/scopes/{scope_id}/rules/{rule_id}`

**Remove a rule**

Requires permission: `scopes:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |
| `rule_id` | path | yes |  |

Responses: `200` `ScopeDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/scopes/{scope_id}/revoke`

**Revoke a scope**

Scopes are never deleted, so the authority behind past operations stays on record.

Requires permission: `scopes:manage`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |

Request body: `RevokeIn`

Responses: `200` `ScopeDetailOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`

### `POST /api/v1/scopes/{scope_id}/check`

**Check whether a target is in scope**

Answers what the scope manager would decide now. Nothing is run.

Requires permission: `scopes:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |

Request body: `ScopeCheckIn`

Responses: `200` `ScopeDecisionOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## search

### `POST /api/v1/search/classify`

**Classify an input**

Detects which of the 24 input types the input is, validates and normalises it. An ambiguous input returns every reading with `status` = `ambiguous`; nothing is guessed. Nothing is collected and no provider is contacted.

Requires permission: `collection:read`

Request body: `ClassifyRequest`

Responses: `200` `ClassificationOut`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/search/types`

**List the supported input types**

Requires permission: `collection:read`

Responses: `200` `InputTypeList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/search/history`

**Your search history**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no |  |

Responses: `200` `HistoryList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `DELETE /api/v1/search/history`

**Clear your search history**

Requires permission: `collection:read`

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/search/saved`

**Your saved searches**

Requires permission: `collection:read`

Responses: `200` `SavedSearchList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `POST /api/v1/search/saved`

**Save a search**

Requires permission: `collection:read`

Request body: `SavedSearchIn`

Responses: `201` `SavedSearchOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `409` `ErrorResponse`

### `DELETE /api/v1/search/saved/{saved_id}`

**Delete a saved search**

Requires permission: `collection:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `saved_id` | path | yes |  |

Responses: `204`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

## software

### `POST /api/v1/software/sboms`

**Import an SBOM**

The request body is the SBOM file itself: CycloneDX (1.2 to 1.6) or SPDX (2.2, 2.3) in JSON. It is stored encrypted as evidence with its components and dependencies, and, unless `check` is false, its components with package URLs and versions are queued for an OSV check. Nothing in the file is executed or fetched.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `file_name` | query | no |  |
| `check` | query | no |  |
| `investigation_id` | query | no |  |

Request body: `object`

Responses: `201` `SbomImportOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `413`

### `GET /api/v1/software/sboms`

**List imported SBOMs**

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `limit` | query | no |  |

Responses: `200` `SbomList`, `401` `ErrorResponse`, `403` `ErrorResponse`

## topology

### `GET /api/v1/topology/networks`

**Internal networks with discovery data**

The internal networks (one per discovery scope) that discovery jobs or imports have recorded something in, and what you may see of each.

Requires permission: `evidence:read`

Responses: `200` `NetworkList`, `401` `ErrorResponse`, `403` `ErrorResponse`

### `GET /api/v1/topology/networks/{scope_id}/inventory`

**A network's inventory**

The devices, hosts and segments recorded in the network. Each value is the latest a source reported (open ports are those of the latest scan of the host); nothing is combined into a claim no source made.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |

Responses: `200` `InventoryOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/topology/networks/{scope_id}`

**A network's topology**

The network's devices, hosts and segments, the links sources reported between them (addresses, attachments, ARP, LLDP and CDP neighbours) and, with `include_public`, the public infrastructure they connect to. Only relationships backed by evidence at the status observed, supported or verified are drawn.

Requires permission: `evidence:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |
| `include_public` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200` `TopologyOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `GET /api/v1/topology/investigations/{case}`

**An investigation's infrastructure**

The case's addresses, networks, domains, hosts and devices, and the relationships evidence attached to the case reports between them, grouped by zone: the public Internet, each internal network, and private addresses that name no network.

Requires permission: `cases:read`

| Parameter | In | Required | Description |
|---|---|---|---|
| `case` | path | yes |  |
| `include_public` | query | no |  |
| `max_nodes` | query | no |  |

Responses: `200` `TopologyOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`

### `POST /api/v1/topology/networks/{scope_id}/imports`

**Import network data**

The request body is the file itself: lldpd JSON (`lldpcli -f json show neighbors details`, optionally after `show chassis`), Nmap XML, or Cisco `show cdp neighbors detail` / `show lldp neighbors detail` text. It is stored encrypted as evidence in the scope's network. Nothing is contacted. When the file does not identify the device it came from, give `device_name` (and `device_type` if known). Hosts in an Nmap file that the scope does not cover are left out.

Requires permission: `collection:run`

| Parameter | In | Required | Description |
|---|---|---|---|
| `scope_id` | path | yes |  |
| `format` | query | no | Detected from the content when omitted. |
| `file_name` | query | no |  |
| `device_name` | query | no |  |
| `device_type` | query | no |  |
| `investigation_id` | query | no |  |

Responses: `201` `ImportOut`, `401` `ErrorResponse`, `403` `ErrorResponse`, `404` `ErrorResponse`, `409` `ErrorResponse`, `413`
