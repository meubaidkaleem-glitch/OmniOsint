# Interface navigation specification

The navigation structure is fixed by the brief (section 13.2), with two
sections added in Phase 12 (Analytics and Workflows, ADR-062). It is defined
once in `frontend/src/lib/navigation.ts`; availability comes from the backend
feature registry, so the sidebar can never claim more than the backend offers.

## Layout

```
+------------------------------------------------------------------------+
| [logo] OmniOSINT   [ Search or jump to...  Ctrl K ]   [health] [user]  |
+----------------+-------------------------------------------------------+
| Dashboard      |  Page header: title, description, primary actions      |
| Universal ...  |-------------------------------------------------------|
| Investigations |                                                       |
|                |  Page content                                         |
| INTELLIGENCE   |                                                       |
|  Identity      |                                                       |
|  ...           |                                                       |
| ANALYSIS       |                                                       |
| OPERATIONS     |                                                       |
| PLATFORM       |                                                       |
+----------------+-------------------------------------------------------+
```

* Sidebar: 248 px, collapsible to an icon rail; groups collapse individually;
  state is remembered per browser.
* Top bar: command palette trigger, live system-health indicator, user menu
  (account, theme, sign out).
* Dark theme by default, light theme as an alternative. No web fonts or other
  third-party resources are loaded.

## Sections

| # | Section | Group | Route | Feature key | Phase |
|---|---|---|---|---|---|
| 1 | Dashboard | — | `/` | `dashboard` | 1 |
| 2 | Universal Search | — | `/search` | `universal_search` | 2 |
| 3 | Investigations | — | `/investigations` | `investigations` | 3 |
| 4 | Identity Intelligence | Intelligence | `/identity` | `identity` | 4 |
| 5 | Infrastructure Intelligence | Intelligence | `/infrastructure` | `infrastructure` | 4 |
| 6 | Internet Asset Intelligence | Intelligence | `/internet-assets` | `internet_assets` | 5 |
| 7 | Network Topology | Intelligence | `/network-topology` | `network_topology` | 8 |
| 8 | Threat Intelligence | Intelligence | `/threat` | `threat` | 6 |
| 9 | Social and Media Intelligence | Intelligence | `/social-media` | `social_media` | 9 |
| 10 | Image and Document Intelligence | Intelligence | `/image-document` | `image_document` | 9 |
| 11 | Geospatial Intelligence | Intelligence | `/geospatial` | `geospatial` | 9 |
| 12 | Software and Supply Chain | Intelligence | `/software-supply-chain` | `software_supply_chain` | 6 |
| 13 | Vulnerability Intelligence | Intelligence | `/vulnerability` | `vulnerability` | 6 |
| 14 | Relationship Graph | Analysis | `/graph` | `relationship_graph` | 7 |
| 15 | Analytics | Analysis | `/analytics` | `analytics` | 12 |
| 16 | Historical Intelligence | Analysis | `/historical` | `historical` | 11 |
| 17 | AI Investigation Center | Analysis | `/ai` | `ai_investigation` | 10 |
| 18 | Monitoring and Alerts | Operations | `/monitoring` | `monitoring` | 11 |
| 19 | Workflows | Operations | `/workflows` | `workflows` | 12 |
| 20 | Reports and Evidence | Operations | `/reports` | `reports_evidence` | 13 |
| 21 | Integrations | Platform | `/integrations` | `integrations` | 5 (catalogue: 1; adapters and health checks: 2; the first real adapters: 4; keys and quotas: 5) |
| 22 | Administration and Settings | Platform | `/admin` | `administration` | 1 |

### Universal Search sub-pages (Phase 2)

| Page | Route | Permission |
|---|---|---|
| Search: classification, plan, run; recent and saved searches | `/search` (`?q=` pre-fills the input, `?case=` preselects an investigation) | `collection:read` (running needs `collection:run`) |
| Collection history | `/search/history` | `collection:read` |
| Request: jobs, history, approval, cancel, retry, sources not run | `/search/requests/:id` | `collection:read` (actions need `collection:run` or `collection:approve`) |
| Evidence: observation, provenance, integrity, raw response, verification, the investigations it is in | `/search/evidence/:id` | `evidence:read` (unmasked raw needs `evidence:read_raw`; reviewing needs `evidence:review`; attaching to an investigation needs an editor's role there) |

### Intelligence section sub-pages (Phases 4 to 9)

Identity, Infrastructure, Internet Asset, Threat, Vulnerability, Software
and Supply Chain, Social and Media, Image and Document, and Geospatial share
one layout: a lookup, the module cards with their sources
and status, an offline-mode notice when it applies, and the entities recently
seen in readable evidence. Software and Supply Chain adds an **SBOMs** panel:
a file input, the OSV check option with what it sends, and the SBOMs
imported (importing needs `collection:run`). Image and Document adds a file
panel (submit, OCR option and Tesseract status) and the files you can see;
Geospatial adds the map workspace (layers, investigation and time filters,
point details, place search).

| Page | Route | Permission |
|---|---|---|
| Section: lookup (classify, choose a reading, collect from the module's sources with a statement of what is sent where and which lookups wait for approval), modules and their sources with cost and "Not verified live" labels, recently seen | `/identity`, `/infrastructure`, `/internet-assets`, `/threat`, `/vulnerability`, `/software-supply-chain`, `/social-media`, `/image-document`, `/geospatial` | `evidence:read` (collecting and importing need `collection:run`) |
| Profile: caveats, sections of facts each linked to its evidence, derived statements labelled, tables, sources and when each last collected, collect again, progress of a running collection (`?request=`) | `/identity/:entityId` (email, phone, username), `/infrastructure/:entityId` (domain, IP, autonomous system), `/internet-assets/:entityId` (the internet exposure of an address or a domain), `/threat/:entityId` (verdicts on an address, domain, URL or file hash), `/vulnerability/:entityId`, `/software-supply-chain/:entityId` (a package or an imported SBOM), `/social-media/:entityId` (an organisation, a work or a researcher), `/image-document/:entityId` (a submitted file), `/geospatial/:entityId` (a location) | `evidence:read`, and the evidence must be readable (case rules) |

An address or a domain has a profile in two sections: Infrastructure (its main
profile) and Internet Asset Intelligence (its exposure, `?module=exposure` on
the profile endpoint). A profile opened under the wrong section links to the
right one. An
investigation's Entities tab and the evidence page link to the profile of what
they are about.

### Investigations sub-pages (Phase 3)

| Page | Route | Permission |
|---|---|---|
| List: search, status, tag and date filters, deleted cases | `/investigations` | `cases:read` (creating needs `cases:create`; deleted cases need `cases:delete`) |
| Compare two investigations | `/investigations/compare?a=&b=` | `cases:read`, and read access to both |
| Workspace (ten tabs, below) | `/investigations/:id/...` | a role in the case, or `cases:read_all` |
| Evidence inside an investigation | `/investigations/:id/evidence/:evidenceId` | as the workspace |

### Administration and Settings sub-pages

| Page | Route | Permission |
|---|---|---|
| My account (profile, password, sessions, theme, alert notifications) | `/admin/account` | any signed-in user |
| Users | `/admin/users` | `users:read` (changes need `users:manage`) |
| Roles | `/admin/roles` | `roles:read` |
| Scopes | `/admin/scopes` | `scopes:read` (changes need `scopes:manage`) |
| Audit log | `/admin/audit` | `audit:read` |
| System status | `/admin/system` | `system:read` |

Pages a user has no permission for are not shown in the sidebar and return a
"no access" page if opened directly; the API enforces the same rule.

### Outside the shell

| Page | Route | Shown when |
|---|---|---|
| First-run setup | `/setup` | no user exists yet |
| Sign in | `/login` | not signed in |
| Change password | `/change-password` | an administrator reset the password |

### Relationship Graph (Phase 7)

| Page | Route | Permission |
|---|---|---|
| Choose an investigation | `/graph` | `evidence:read` (the list needs `cases:read`) |
| An investigation's graph | `/graph?case=ID` (the same view as the case's Graph tab) | `cases:read` and access to the case |
| An entity's neighbourhood | `/graph?entity=ID` (also **Relationship graph** on every profile) | `evidence:read` |

The view has a filter bar (evidence scope, depth, status, entity type, derived,
simulated and rejected edges), the graph or its table view, a legend in which
every status has its own line style, and a side panel for the selected entity
or relationship, paths, entity resolution and snapshots. Cytoscape.js loads
only when a graph page is opened.

### Network Topology (Phase 8)

| Page | Route | Permission |
|---|---|---|
| Choose a network or an investigation | `/network-topology` | `evidence:read` (the scope list needs `scopes:read`, the investigation list `cases:read`) |
| A network's map, inventory and imports | `/network-topology?network=SCOPE_ID&tab=map\|inventory\|import` | `evidence:read`; importing needs `collection:run` |
| An investigation's infrastructure | `/network-topology?case=ID` | `cases:read` and access to the case |

The map draws each zone (the public Internet, the internal network, addresses
not placed in a network) as a box around its nodes, with a table of the same
links below it; only relationships a source reported are drawn. The inventory
lists devices, hosts with the ports of their latest scan, segments and scans.
The import tab takes lldpd JSON, Nmap XML or Cisco CDP/LLDP text.

### AI Investigation Center (Phase 10)

| Page | Route | Permission |
|---|---|---|
| Models and their data notes, local-only mode, start a session, a case's cloud consent, sessions | `/ai` | Reading needs `cases:read`; starting needs `ai:use` and edit rights on the case; consent is given by the case owner |
| A session: plan (approve all or chosen steps, or reject), tool calls waiting for a decision, steps, report with each finding's verification and its evidence, promotion to a case finding, usage and cost, tool-call log, transcript | `/ai/:sessionId` | Access to the case; deciding needs `ai:use` and edit rights (approving a tool call also the tool's own permission) |

The start form offers only models that can be used now. A simulated session
carries a banner on every view and has no promotion button. A session page
refreshes itself while the worker is busy and stops when it settles.

### Historical Intelligence and Monitoring (Phase 11)

| Page | Route | Permission |
|---|---|---|
| Alerts (filter by status and severity), watches, set up a watch, notification channels; administrators also store notification secrets and send a test | `/monitoring` | Reading needs `cases:read`; setting up a watch needs `collection:run` and edit rights on the case; secrets and tests need `system:manage` |
| A watch: settings, alerts, runs with links to their collections; run now, pause or resume, delete | `/monitoring/watches/:watchId` | Changing needs `collection:run` and edit rights on the case |
| An alert: what differs, the two observations with links to their evidence, the decision (acknowledge, suppress until a date, reopen) with a note, notifications sent | `/monitoring/alerts/:alertId` | Deciding needs edit rights on the case |
| How to open an entity's history | `/historical` | `evidence:read` |
| An entity's timeline by source, with a comparison of any two ticked observations | `/historical/:entityId` | `evidence:read`; only evidence the reader may see |

The Monitoring link in the navigation shows the number of open alerts, red when
one is high. Entity profiles link to History. Watch pages refresh themselves
while the scheduler works.

### Workflows and Analytics (Phase 12)

| Page | Route | Permission |
|---|---|---|
| Saved workflows (archived ones on request) and recent runs | `/workflows` | `cases:read`; runs only in cases the reader may see |
| The builder: the pipeline as a diagram (each stage says what it reads), add, remove and reorder stages, a form per stage type, save as a new version with a note; versions (open an older one in the builder); start a run in an investigation; the workflow's runs; archive or restore | `/workflows/new`, `/workflows/:workflowId` | Saving needs `workflows:manage`; running needs `collection:run` and edit rights on the case |
| A run: the pipeline with each stage's latest status and attempt, every attempt with its message, input, output, recorded progress and error, links to the evidence collected; cancel, retry the failed stage | `/workflows/runs/:runId` | Read access to the case; cancel and retry need edit rights |
| Analytics: period figures, lookups per day (chart or table), providers, evidence and status breakdowns, a case graph's measures, entities in more than one investigation | `/analytics` | `evidence:read`; counts cover only what the reader may see |

A run can start only from a saved version: with unsaved changes the start form
says so. The run page refreshes itself while the worker is busy.

### Reports and the audit log (Phase 13)

| Page | Route | Permission |
|---|---|---|
| Generate a report (investigation, type, format, TLP marking, masking, evidence details, rejected findings, notes) and the reports you may see, with their markings, counts and hashes; download, delete | `/reports` | `cases:read` and read access to the case; deleting needs edit rights on the case or having generated the report |
| The same for one investigation | `/investigations/:id/reports` | As above |
| Audit log with filters by category, outcome, target, actor and action, and a CSV export of the matching entries | `/admin/audit` | `audit:read` |

Turning masking off shows a warning before the report is generated, and the
report's row says "Not masked". Reports citing simulated evidence are marked in
the list and on every page of the report.

## States every page handles

| State | Behaviour |
|---|---|
| Loading | Skeleton placeholders, never spinners that block the whole page |
| Empty | States plainly that there are no records, with the action that creates one |
| Error | Message from the API error envelope, the request id, and a retry action |
| No permission | Explains which permission is missing |
| Backend unreachable | Banner across the shell; retries automatically |

## Planned sections

Since Phase 13 every section has its own page, and the planned-section page
was removed. The sidebar still marks a section the feature registry reports as
planned, with the phase that delivers it.

## Keyboard

| Shortcut | Action |
|---|---|
| `Ctrl+K` (`Cmd+K` on macOS) | Open the command palette |
| `Esc` | Close dialogs and the palette |
| `↑` `↓` `Enter` | Move and select inside the palette |

The palette lists every section the user can open, plus actions (toggle theme,
sign out). For a user who may search, it also offers "Search for ..." with the
typed text, which opens Universal Search with that input.

## Investigation workspace (Phase 3)

Tabs, in this order, the same for every case. The header shows the reference,
title, status and the user's role, with the actions that role allows (change
status, archive, reopen, duplicate, export, delete). A completed or archived
case shows a read-only notice and no editing controls.

| Tab | Route suffix | Content |
|---|---|---|
| Overview | (none) | Details, counts, simulated-evidence notice, indicators (with Collect), findings, members, scopes |
| Entities | `entities` | Entities from the indicators and the attached evidence |
| Results | `results` | Every observation; table or cards, search, filters, sorting, pagination, column choice, CSV |
| Graph | `graph` | The case's relationship graph (Cytoscape.js) with filters, legend, table view, relationship and entity panels, assertions, entity resolution, paths, snapshots and exports |
| Timeline | `timeline` | Observations, collection runs, findings and status changes in time order |
| Evidence | `evidence` | Attached evidence and why it is there; each opens with provenance, integrity, raw response, verification, citing findings and notes |
| Notes | `notes` | Notes about the case and about its indicators, evidence, findings and entities |
| Tasks | `tasks` | Collection runs for the case with every job, its status and its failure reason |
| Reports | `reports` | Generate, list, download and delete the case's reports (Phase 13) |
| Activity | `activity` | The case's audit trail, newest first |

## Result views

Phase 3 delivers the table, card, timeline and evidence views with search,
filters, sorting, pagination, column selection, CSV export and comparison of
two investigations. The graph view is the investigation's Graph tab (Phase 7);
the map view arrives in Phase 9.
