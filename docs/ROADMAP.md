# OmniOSINT roadmap and acceptance criteria

The platform is built in fifteen phases (0 to 14). A phase starts only when the
previous one meets its acceptance criteria. The current state of each phase is
recorded here; the detail of what exists is in [CHANGELOG](../CHANGELOG.md).

| Phase | Title | Status |
|---|---|---|
| 0 | Requirements and architecture | Complete |
| 1 | Project foundation | Complete |
| 2 | Core intelligence foundation | Complete |
| 3 | Investigation management | Complete |
| 4 | First intelligence modules | Complete |
| 5 | Internet asset providers | Complete |
| 6 | Threat, vulnerability and software intelligence | Complete |
| 7 | Universal graph engine | Complete |
| 8 | Network topology and cloud infrastructure | Complete |
| 9 | Social, organisation, image, document, geospatial, news, research | Complete |
| 10 | AI investigation engine | Complete |
| 11 | Historical intelligence, monitoring, brand protection | Complete |
| 12 | Advanced analytics and workflow builder | Complete |
| 13 | Reporting and enterprise capabilities | Complete |
| 14 | Hardening and release | Complete |

## Definition of done

A feature is complete only when all of these hold:

1. Its purpose is documented.
2. Its architecture is defined.
3. Its implementation exists.
4. Its interface is functional.
5. Its API is functional where applicable.
6. Its database integration works.
7. Its validation works.
8. Its error handling works.
9. Its permissions are enforced.
10. Its evidence and provenance are preserved.
11. Its tests pass.
12. Its documentation is updated.
13. Its limitations are documented.

A screen without a working backend, a provider placeholder, or a command that
runs a tool without normalising its output and keeping evidence is not complete.

## Where the brief leaves a module unassigned

The brief's phase list does not place every module. These are allocated as
follows, and can be moved without architectural cost:

| Module | Phase | Why |
|---|---|---|
| 9 Organisation intelligence | 9 | Mostly public-records and news sources, same collection style as the Phase 9 group |
| 15 Software and supply chain | 6 | Shares OSV, advisories and vulnerability mapping with Phase 6 |
| 16 Brand abuse and impersonation | 11 | Is monitoring at heart: lookalike domains and certificate watches |
| 17 News and events | 9 | Named in the Phase 9 scope |
| 18 Academic and research | 9 | Public bibliographic APIs, low risk, no dependencies beyond Phase 2 |
| 19 Cloud infrastructure | 8 | Builds on the public infrastructure graph of Phase 8 |
| 20 Historical intelligence | 11 | Named in the Phase 11 scope |

---

## Phase 0 — Requirements and architecture

**Deliverables.** Architecture document, feature inventory, dependency map, data
model, provider inventory, security design, navigation specification, roadmap,
risk register, acceptance criteria.

**Acceptance.** Every deliverable exists in `docs/`; decisions that would be
expensive to reverse are recorded with alternatives (ARCHITECTURE section 15).

**Status: complete.**

## Phase 1 — Project foundation

**Deliverables.** Repository structure, Python backend, React frontend, database
connectivity, configuration system, logging, error handling, authentication
foundation, health checks, Windows installation scripts, basic desktop shell.

**Acceptance.**

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Application installs | Install script run from a clean checkout |
| 2 | Application starts | `start` brings up API and worker; readiness reports ok |
| 3 | Application stops cleanly | `stop` ends both processes; none left running |
| 4 | Backend health endpoint works | `GET /api/v1/system/health/ready` |
| 5 | Frontend loads | Browser test against the running application |
| 6 | Database connectivity is verified | Readiness check and `omniosint doctor` |
| 7 | Tests pass | Backend, frontend and end-to-end suites |

**Status.** Every criterion is met on Linux and on Windows.

* Linux: a fresh clone installs with `scripts/linux/install.sh`, starts,
  reports ready, serves the interface, passes the browser journeys and stops
  with no processes left.
* Windows (CI, Windows Server 2025): `install.bat` installs non-interactively
  and creates the database; `start.bat`, `health-check.bat`, readiness over
  HTTP, `stop.bat` with no processes left, the desktop control library against
  that installation, `backup.bat` and `restore.bat`, the test suite on Windows
  (including DPAPI) and `uninstall.bat` all pass. The desktop installer is
  built by the `desktop` job.

Details in the Phase 1 report in [CHANGELOG](../CHANGELOG.md).

## Phase 2 — Core intelligence foundation

**Build.** Universal input classifier, indicator validation, provider base class
and registry, normalisation, evidence manager, source registry, rate limiter,
cache, collection job system, scope manager.

**Acceptance.**

| # | Criterion | How it is verified |
|---|---|---|
| 1 | A sample indicator of every supported type is classified; ambiguous input returns every candidate instead of a guess | `tests/unit/test_classifier.py`: one sample per type (a test fails if a type has none), ambiguity cases; browser journey (ambiguous hash) |
| 2 | A mock provider returns structured data through the real pipeline | The simulated provider through queue, worker, provider manager, normaliser and evidence store: `tests/integration/test_collection_pipeline.py`, the API and CLI tests, and the browser journey against a running worker |
| 3 | Results are normalised and stored; evidence stays linked to its source | Evidence rows name their source, job, raw response hash and transformation history; integrity check recomputes both hashes (same tests) |
| 4 | Failed provider operations (timeout, quota, malformed data) are handled and visible in job history | Every simulated failure mode (timeout, outage, rate limit, quota, refused credentials, malformed, partial, flaky) in the pipeline tests; retries only for retryable errors; browser journey shows a quota failure with its reason |
| 5 | No active operation runs without passing the scope manager | Database constraint (an active job must name a scope); scope checked when planned, when approved and again before running; tests for revoked, expired, excluded and uncovered targets; browser journey (blocked without scope, approval inside one) |

**Status.** Every criterion is met. The provider framework is complete, but
no real provider is integrated: the first arrive in Phases 4 to 6. Until then
the only adapter is the simulated provider, which is off by default and whose
output is labelled simulated everywhere. Details in the Phase 2 report in
[CHANGELOG](../CHANGELOG.md).

## Phase 3 — Investigation management

**Build.** Cases, workspaces, notes, findings, activity log, case status, scope
management, case export.

**Acceptance.**

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Cases are created and reopened | `tests/integration/test_investigations_api.py::test_cases_are_created_searched_and_reopened`: reference `CASE-YYYY-NNNN`, creator becomes owner, allowed and refused status changes, a completed case is read-only, completed and archived cases reopen, and the activity log records each step in order; the command-line test; the browser journey (archive, read-only, reopen) |
| 2 | Evidence is attached | `test_evidence_is_attached_cited_noted_and_reviewed`: evidence the caller can see is attached once, cited by a finding (a supported finding must cite some), noted and reviewed (append-only reviews; simulated evidence cannot be reviewed); evidence a finding cites cannot be detached; collection attaches its own evidence automatically; the browser journey (cite, note) |
| 3 | Investigations are searched | The first test: by title, reference, objective, tag and indicator value; filters by status, tag and date. `frontend/src/pages/cases/cases.test.tsx`; the browser journey (search by an indicator, status filter) |
| 4 | Collection history is preserved | `test_collection_history_and_evidence_stay_with_the_case`: requests and jobs carry the case, collected evidence cannot be detached, cached results are reused only inside the same case, archived cases refuse new collection and keep their history. `test_deleted_cases_are_purged_but_their_history_stays`: purging a deleted case keeps its requests, evidence and audit trail |
| 5 | Case permissions are enforced | `test_case_permissions_are_enforced`: outsiders get "not found" for the case and see none of its requests, jobs, evidence or entities through the global endpoints; viewer, editor and owner rights; auditors read every case; the last owner cannot leave; deleting needs `cases:delete` and can be undone until the purge. The browser journey: a viewer member reads but cannot change, and does not see other cases |

**Status.** Every criterion is met. Two of the ten workspace tabs, Graph and
Reports, were marked planned (Phases 7 and 13); the Graph tab arrived in
Phase 7, with confidence assessment of relationships. Details
in the Phase 3 report in [CHANGELOG](../CHANGELOG.md).

## Phase 4 — First intelligence modules

**Build, in order.** Domain, IP, email, phone, username.

**Acceptance.** Each module works on its own; all use the shared foundation; no
module keeps its own evidence system. Phone and username results carry the
caveats the brief requires (no subscriber identity from carrier metadata;
matching usernames are candidates, not proof).

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Each module functions independently | Each module is collected on its own, with only its own sources, through the real pipeline on recorded answers, and its profile read: `tests/integration/test_intelligence_api.py` (domain from DNS and RDAP; IP; username from GitLab alone; email from DNS alone; autonomous system from RDAP and RIPEstat; phone from libphonenumber alone, also through the `profile` command). With offline mode on, the phone module keeps working while the network modules say no source can run (`test_modules_report_their_sources`, the browser journey). Every adapter is also tested alone on recordings (`tests/unit/test_phase4_providers.py`) and was run against its live service |
| 2 | All modules use the shared intelligence foundation | Every adapter implements the Phase 2 contract, is registered and catalogued (`tests/unit/test_registries.py`), and runs through planner, queue, worker and provider manager (rate limits, cache, circuit breaker, guarded HTTP client). The integration tests go from the API through the plan, the queue and the worker to the evidence store, and assert that no job failed or needed a second attempt |
| 3 | No module maintains its own incompatible evidence system | Modules store nothing (ADR-026): profiles are computed from evidence rows, every fact cites evidence ids, and the tests open each cited record through the evidence API; coverage comes from the evidence's transformation history; simulated evidence is left out and counted (`test_simulated_evidence_never_enters_a_profile`); case rules hide profiles exactly as they hide evidence (`test_profiles_respect_case_visibility`) |
| 4 | Phone and username caveats | Phone caveats are in every observation (`test_phone_numbers_offline`) and profile (`test_email_asn_and_phone_profiles`, and the browser journey: "Nothing here identifies the subscriber"); username matches are candidates in every observation and profile (`test_ip_and_username_profiles`) |

**Status.** Every criterion is met. Five modules were asked for; the IP module
also covers autonomous systems, so there are six. What each module does not do
yet waits for keyed sources: breach and reputation data for email, internet-wide
scan data for IP addresses, passive DNS and historical registration data for
domains (Phase 5), and more username platforms (Phase 9). Details in the Phase 4
report in [CHANGELOG](../CHANGELOG.md).

## Phase 5 — Internet asset providers

**Build.** Shodan, Censys, FOFA, ZoomEye, Netlas, ONYPHE; key configuration,
health, quota, normalisation, provider comparison, asset relationships,
historical observations where the provider offers them.

**Acceptance.** Providers are configured independently; missing credentials give
a useful status; mock tests pass; live tests run only with eligible credentials.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Providers are configured independently | Each adapter declares its own credentials, stored by name in the protected secret store; an administrator sets or removes one provider's key from the API or the Integrations page without touching another (`tests/integration/test_exposure_api.py::test_keys_are_set_by_administrators_and_never_shown`: removing Shodan's key leaves the other five available). Keys are never returned, logged or audited; the audit trail records who set which key |
| 2 | Missing credentials give a useful status | A provider without its key reads "Not configured — API credentials required." in the adapter list, the module page and the plan, with the credential's name and where the account holder finds it; a health check reports the provider's own reason when a key is refused. Same test; `frontend/src/pages/integrations.test.tsx`; the browser journey (a key stored and removed) |
| 3 | Mock tests pass | Shodan InternetDB on answers recorded from the live service; the six keyed providers on answers constructed from their documentation (`tests/documented.py`, documentation addresses only): `tests/unit/test_phase5_providers.py` (found, nothing found, refused keys, exhausted credits, rate limits, provider error formats, history, no key ever kept) and the whole pipeline with approvals and the exposure profile (`tests/integration/test_exposure_api.py`) |
| 4 | Live tests run only with eligible credentials | `tests/live/test_live_providers.py`: skipped unless `OMNIOSINT_LIVE_TESTS=1`, and each keyed provider also skips, naming the missing variable, unless its key is in the environment. InternetDB's live test passes without a key; the six keyed providers were not run live (no account), so they are marked "Not verified live" |

**Status.** Every criterion is met. The six keyed adapters await live
verification with real accounts. Provider comparison counts independent
sources (InternetDB repeats Shodan). Asset relationships (address to names,
certificates, autonomous system and reported vulnerability identifiers) are
recorded as candidates. History comes from Shodan banners and Censys events.
Fourteen catalogue entries that planning had placed in Phase 5 (passive DNS,
website technology, geolocation, carrier, breach and reputation services) are
outside this phase's scope and moved to the phases of the modules they serve
(6, 8, 9, 11). Details in the Phase 5 report in [CHANGELOG](../CHANGELOG.md).

## Phase 6 — Threat, vulnerability and software intelligence

**Build.** VirusTotal, AbuseIPDB, GreyNoise, OTX, URLhaus, ThreatFox,
MalwareBazaar, NVD, CISA KEV, EPSS, CWE, OSV; SBOM ingestion and dependency
mapping.

**Acceptance.** IOC enrichment works; vulnerability information is source-linked;
findings distinguish "product observed" from "vulnerability verified".

| # | Criterion | How it is verified |
|---|---|---|
| 1 | IOC enrichment works | Addresses, domains, URLs and file hashes are enriched by the services that cover each type, through the real pipeline: OTX on answers recorded from the live service (`tests/integration/test_phase6_api.py::test_a_threat_profile_keeps_each_providers_verdict`, the Threat Intelligence profile with OTX's own verdict and no combined score), and every adapter alone in `tests/unit/test_phase6_providers.py`: OTX (an allowlisted domain is benign, not flagged by its pulse count), and VirusTotal, AbuseIPDB, GreyNoise, URLhaus, ThreatFox and MalwareBazaar on answers built from their documentation (found, nothing found, refused keys, quota, rejected input, no key ever kept). OTX was run live; the six keyed adapters are labelled "Not verified live" |
| 2 | Vulnerability information is source-linked | A CVE is collected from NVD, CISA KEV, EPSS, CWE and OSV through the pipeline on recorded answers, and every statement of its profile cites the evidence it comes from or says how it was derived (`test_a_vulnerability_profile_is_source_linked`); the profile links NVD's page and keeps each source's references. Each adapter alone on recorded answers: NVD (scores, CPE ranges, references, unknown CVE), KEV (listing, and absence stated as "not listed", not "unexploited"), EPSS (a probability, not a severity), CWE (MITRE's weakness names; NVD's placeholders reported, not looked up), OSV (affected packages followed through GHSA aliases; package versions; SBOM batch) |
| 3 | Findings distinguish "product observed" from "vulnerability verified" | A finding has a kind and a vulnerability identifier. "Product observed" needs real evidence of the observation; "vulnerability verified" needs cited evidence an analyst has reviewed as verified, so a version match cannot be recorded as verified; the last basis cannot be uncited, and a later review that withdraws it is shown on the finding (`test_findings_keep_product_observed_apart_from_vulnerability_verified`; the browser and component tests show the two labels apart). Profiles keep the same line: products and package versions in an affected range are labelled "Product observed — not verified" |
| — | SBOM ingestion and dependency mapping | CycloneDX and SPDX JSON parsed with nested components, licences and relationships, refused with a reason when invalid or too large (`tests/unit/test_sbom.py`); imported through the API as encrypted evidence and checked against OSV (`test_an_sbom_is_imported_as_evidence_and_checked_against_osv`), refused without permission or over the upload limit, and from the command line (`omniosint sbom import`); the browser journey imports one offline and shows its components and direct dependencies |

**Status.** Every criterion is met. OTX, NVD, CISA KEV, EPSS, CWE and OSV
were run against their live services and are tested on recordings; the six
keyed threat services were built from their documentation and await live
verification with real keys. Verdicts are kept per service and never combined
into a score. Ten catalogue entries that planning had placed in Phase 6
moved to the phases of the modules they serve: Spamhaus, urlscan.io, Have I
Been Pwned and EmailRep (11), GitHub Advisories, package registries, Gitleaks
and TruffleHog (12), MISP and OpenCTI (13). Details in the Phase 6 report in [CHANGELOG](../CHANGELOG.md).

## Phase 7 — Universal graph engine

**Build.** Entity registry, relationship engine, graph builder and queries,
deduplication, entity resolution, filters, evidence-linked edges, exports.

**Acceptance.** Email, phone, IP, domain and organisation entities coexist in one
graph; every relationship has provenance; candidate and confirmed relationships
look different.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Email, phone, IP, domain and organisation entities coexist in one graph | `tests/integration/test_graph_api.py::test_email_phone_ip_domain_and_organisations_share_one_graph`: one investigation collects a domain (DNS and RDAP on recorded answers), an address (RDAP), an email address and a phone number (libphonenumber) through the real pipeline, and its graph holds all five types, joined by reported edges (resolves to, name server, registrar, network holder, number range holder) and derived ones (an address at its domain). `tests/unit/test_graph_engine.py::test_mixed_entity_types_share_one_graph_with_provenance`; the browser journey draws a case's phone number and its range holder with Cytoscape.js |
| 2 | Every relationship has provenance | Every reported edge lists its evidence ids, sources, independent sources and first and last seen; analyst edges their assertion and note; derived edges say they follow from the identifiers (`test_relationships_are_recorded_with_their_evidence`, `test_exports_keep_status_and_provenance`: JSON, GraphML and both CSVs keep it; the migration backfills edges from stored evidence, `tests/integration/test_graph_migration.py`). The relationship panel opens each piece of evidence and its review; decisions, assertions, merges and exports are audited |
| 3 | Candidate and confirmed relationships look different | Status is derived from the evidence the reader may see (ADR-038): inferences and assertions are candidates, two independent sources make an edge supported, and only an analyst's decision citing evidence reviewed as verified makes it verified and `confirmed` (`test_a_relationship_is_verified_only_on_verified_evidence`, `test_an_assertion_is_a_candidate_visible_only_in_its_case`). Every status has its own line style as well as colour (candidate dashed amber, verified solid green and thickest, derived dotted, needs review double), in the canvas, the legend, the table view, PNG and SVG (`frontend/src/pages/graph/graph.test.tsx`); the browser journey shows the range holder as "Candidate", "Inference" and "Not confirmed" |
| — | Entity resolution and deduplication | Identifier rules and analyst proposals; a merge needs `entities:resolve`, a rationale and evidence (verified evidence for people and organisations), never a name alone; merges are pointers, drawn as the survivor with aliases, and undone without loss (`test_entity_resolution_merges_only_on_review`) |
| — | Queries, filters, confidence, snapshots, exports | Depth, scope (the case's evidence or everything visible), status, type and time filters; shortest paths (`test_neighbourhood_paths_filters_and_scope`, unit tests for the bidirectional search); confidence in six dimensions with reasons and no blended score, and source reliability set by an administrator with a reason (`test_source_reliability_is_assessed_with_a_reason`); snapshots with layout (`test_snapshots_keep_the_graph_and_layout`); `omniosint graph show/export/path` (`test_the_graph_from_the_command_line`) |
| — | Neo4j gate (ADR-005) | Measured with `scripts/dev/graph_benchmark.py` at 10,000 and 50,000 entities: under 0.6 s for every query, so no graph database (ADR-037) |

**Status.** Every criterion is met. Relationships come from what the providers
of Phases 4 to 6 report and the analysts assert; later modules add theirs.
Layouts are automatic and kept only in snapshots; graphs are drawn up to 1,000
entities. Details in the Phase 7 report in [CHANGELOG](../CHANGELOG.md).

## Phase 8 — Network topology and cloud infrastructure

**Build.** Public infrastructure graph; authorised internal discovery adapters
(Nmap, SNMP, LLDP/CDP ingestion); inventory; topology view; cloud attribution.

**Acceptance.** Public assets are never confused with private devices; active
discovery is scope-gated; edges represent supported observations only.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Public assets are never confused with private devices | Non-public addresses, their prefixes and every device are keyed with the scope they were observed in; public addresses never are (ADR-040; `tests/unit/test_phase8_cloud.py::test_private_addresses_are_keyed_by_their_network_public_ones_are_not`, `test_devices_exist_only_inside_a_network`, `test_zones_separate_the_internet_from_each_internal_network`). `tests/integration/test_topology_api.py::test_private_addresses_stay_in_their_network_and_never_merge_with_public_ones`: the same private address in two scopes is two entities, a public host found by a scan keeps its bare key and sits in the Internet zone, and a merge of a public address with a private one is refused (422). Private addresses are never sent to a cloud range lookup (`test_private_addresses_are_never_sent_to_a_range_lookup`) |
| 2 | Active discovery is scope-gated | Nmap and SNMP are active: they need an authorised scope that covers the target, on the ports it permits, and an approval before anything runs (`test_discovery_runs_only_in_scope_on_permitted_ports_after_approval`: a default port list is blocked as `port_not_permitted`, a narrowed list waits for approval, a target outside the scope is `target_not_in_scope`, nothing runs before approval, and the command line carries exactly the approved ports). Imports need a discovery scope (a passive scope is refused, 409), a role with `collection:run`, and the scope attached to the investigation; Nmap hosts outside the scope are dropped (`test_a_passive_scope_and_a_viewer_cannot_import`). Offline mode disables both adapters; OmniOSINT never installs Nmap |
| 3 | Edges represent supported observations only | The topology draws relations a source reported, not inferred, with status observed, supported or verified (ADR-042). `test_an_assertion_without_evidence_is_not_drawn`: an analyst's assertion appears in the relationship graph but not in the topology; `test_imports_build_the_inventory_and_topology` checks every drawn edge is evidence-based. Device links come from SNMP walks (a recorded walk of the lab router, replayed by a UDP stand-in agent) and from LLDP/CDP tables (lldpd JSON from the lab; Cisco text built from Cisco's documented layout and marked not checked against a live device) |
| — | Inventory, topology view, cloud attribution | Devices, hosts with the latest scan's ports, segments and scans per network; a zoned Cytoscape map with a table of the same links, and an investigation's infrastructure (`frontend/src/pages/topology/topology.test.tsx`; the browser journey imports an lldpd and an Nmap file and sees both). Six cloud operators' published ranges, attributing the operator and never a customer (ADR-043; `tests/unit/test_phase8_cloud.py`) |

**Status.** Every criterion is met. Discovery was exercised against a lab of
network namespaces running real Nmap, snmpd and lldpd (DEVELOPER_GUIDE,
"Discovery test lab"); SNMPv3, ARP, traceroute, packet capture, Zeek and
Azure's ranges are in Phase 12. Details in the Phase 8 report in [CHANGELOG](../CHANGELOG.md).

## Phase 9 — Social, organisation, image, document, geospatial, news, research

**Acceptance.** Every module uses common entities and evidence; no unsupported
identification claim is generated; uploads are parsed safely within limits.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Every module uses common entities and evidence | Files, locations, organisations, works and researchers are entities in the shared graph with evidence and provenance; the modules are chosen by evidence kind (`tests/unit/test_phase9_sources.py::test_modules_are_chosen_by_evidence`, `tests/integration/test_files_api.py::test_profiles_choose_the_module_by_evidence`, `tests/integration/test_intelligence_api.py::test_organisation_and_research_profiles`). Map points are read from evidence and follow case permissions (`tests/integration/test_geo_api.py::test_points_come_from_evidence_with_caveats_and_follow_cases`) |
| 2 | No unsupported identification claim is generated | Metadata names stay attributes (ADR-045; `test_related_entities_name_what_the_file_states_not_who_wrote_it`); similar images are an inferred candidate (`test_perceptual_hashes_find_a_resized_copy_but_not_an_unrelated_image`); map points carry their kind and caveat (`test_points_carry_their_precision_and_caveat`); name searches and news mentions are inferred candidates (`test_a_name_search_lists_candidates_never_the_same_entity`, `test_news_mentions_are_candidates_with_dates_and_outlets`); authors are linked only by ORCID iD (`test_crossref_names_authors_and_links_only_those_with_orcid`); OpenAlex's author grouping is labelled and compared with the ORCID record (`test_openalex_author_records_are_labelled_as_its_own_grouping`). Identifiers need valid check digits (`test_identifiers_are_read_only_with_valid_check_digits`) |
| 3 | Uploads are parsed safely within limits | A separate, limited worker process (ADR-044; `test_the_worker_reads_a_file_in_its_own_process`, `test_a_worker_that_runs_too_long_is_stopped`, `test_a_worker_that_crashes_gives_no_result`, `test_the_worker_lowers_its_own_limits`); decompression bombs and oversized images refused (`test_decompression_bombs_and_oversized_images_are_refused`); executables and unsupported formats refused and not stored (`test_unsafe_or_unsupported_content_is_refused`, `test_unsafe_files_are_refused_and_not_stored`); type from content, not name (`test_detection_uses_content_not_the_name`); macros and scripts reported, never run (`test_an_email_yields_headers_text_links_and_attachment_hashes_without_running_scripts`) |
| — | Sources | GLEIF, Crossref, OpenAlex, ORCID, DEV and Nominatim tested on answers recorded from the live services; Companies House (key needed) and GDELT (refused this environment's requests) built from their documentation and marked not verified live. Contact details removed before storage (ADR-048; `test_sole_proprietors_addresses_are_not_stored`, `test_orcid_record_is_what_the_researcher_published_without_contact_details`) |

**Status.** Every criterion is met. RSS feeds move to Phase 11 (monitoring) and
SEC EDGAR to Phase 12; Sherlock and Maigret are excluded (ADR-049). Details in
the Phase 9 report in [CHANGELOG](../CHANGELOG.md).

## Phase 10 — AI investigation engine

**Build.** Lead orchestrator, specialist agents, local and cloud model
integration, tool registry, planning, structured results, verification,
summaries.

**Acceptance.** The AI prepares and executes permitted plans; every result links
to evidence; unsupported claims are flagged; tool permissions are enforced;
local-only mode sends nothing to a cloud model.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | The AI prepares and executes permitted plans | The lead agent reads the case and submits a plan; nothing runs until an analyst approves all or some steps (ADR-050). `tests/integration/test_ai_api.py::test_a_simulated_session_plans_waits_collects_and_reports`: the session stops at the plan, runs only after approval, pauses at the collection call, collects only after that call is approved, and completes with step summaries and a report. `test_denied_tools_and_rejected_plans`: a rejected plan runs nothing, unchosen steps are not run, a denied collection starts no job. The browser journey runs the same flow through the real worker |
| 2 | Every result links to evidence | Each finding carries the evidence identifiers it cites, and only those the session read count (ADR-052; `test_findings_are_checked_against_evidence_and_promoted`). Promotion attaches the cited evidence to the case and creates a candidate finding citing it |
| 3 | Unsupported claims are flagged | A finding citing nothing, evidence the user cannot see, evidence no tool returned in the session, or a malformed identifier is stored and shown as a flagged claim with the reason, never as a finding, and cannot be promoted (same tests; `frontend/src/pages/ai/ai.test.tsx`). Findings resting only on simulated evidence are marked, and simulated sessions cannot be promoted (ADR-054) |
| 4 | Tool permissions are enforced | Every call is checked as the user who started the session, against permission and case role, before it runs and again when an approved call runs (`test_session_permissions`: no `ai:use`, a read-only member and a non-member are refused; a reader sees a session but cannot approve). A tool not given to an agent is refused and the model is told (`test_findings_are_checked_against_evidence_and_promoted`); approving a call needs the tool's own permission. Schemas are strict and arguments validated (`tests/unit/test_phase10_ai.py::test_tool_schemas_suit_strict_tool_use`, `test_tool_arguments_are_validated`) |
| 5 | Local-only mode sends nothing to a cloud model | Local-only mode is on by default and the cloud adapter is never built under it (ADR-053; `test_local_only_mode_never_builds_the_cloud_adapter`, `tests/integration/test_ai_api.py::test_local_only_mode_refuses_the_cloud_model`). The adapter checks before every request and sends nothing when refused (`test_nothing_is_sent_when_the_cloud_model_is_not_allowed`, against a recording transport). A "local" model on a public address is refused without contact (`test_a_local_model_on_a_public_address_is_refused_without_contact`). With local-only mode off, a key and the case owner's consent are still needed, and withdrawing consent cancels the case's cloud sessions (`tests/integration/test_ai_cloud_api.py`) |
| — | Models | The Claude adapter's requests (adaptive thinking, effort, strict tools, refusal fallback, no sampling parameters) and answers (tool use, refusal, schema-enforcement failure, fallback replay) are tested against a mock transport; the local adapter against a stub server on loopback. No test calls a model, and none was called during development |

**Status.** Every criterion is met. Neither adapter has been run against a real
model in this project's tests (no key or local model server was available);
both say so in the limitations. Details in the Phase 10 report in
[CHANGELOG](../CHANGELOG.md).

## Phase 11 — Historical intelligence, monitoring, brand protection

**Build.** Entity timelines and comparison of observations, watches that collect
again on a schedule, change alerts with severity and explanation,
acknowledgement and suppression, webhook and e-mail notifications, lookalike
domains, RSS and Atom feeds.

**Acceptance.** An earlier observation can be compared with a newer one; changes
show source and timestamp; scheduled jobs respect quotas and rate limits.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | An earlier observation can be compared with a newer one | `GET /history/compare` puts the earlier observation first whatever the order asked, and refuses observations of different entities (`tests/integration/test_monitoring_api.py::test_a_change_raises_an_alert_with_both_observations`, `test_lookalike_and_feed_watches`); volatile values (TTLs, resolver, timings) are context, never changes, and record order is not a change (`tests/unit/test_phase11_history.py`). The History page compares any two ticked observations (`frontend/src/pages/monitoring/monitoring.test.tsx`), and each alert shows its two observations |
| 2 | Changes show source and timestamp | Every timeline point, comparison side and alert carries the provider, source and collection time of each observation, and links to the evidence record; alert texts say the change happened at some time between the two collections (ADR-056; same tests) |
| 3 | Scheduled jobs respect quotas and rate limits | Each run is an ordinary passive collection through the provider manager, so quotas, rate limits and circuit breakers apply unchanged (ADR-055). Runs are capped per hour across all watches (deferred when over); a watch cannot run more often than `monitoring.min_interval_minutes`; paid-only or approval-needing plans are refused or left out; a paused case skips runs and a case the owner can no longer change pauses the watch (`test_watches_follow_the_case_and_the_owner`). The browser journey runs a watch through the worker's scheduler: baseline, then an unchanged run with no alert |
| — | Brand protection and feeds | Lookalike names and the DNS check (`tests/unit/test_phase11_brand.py`, `test_lookalike_and_feed_watches`); checked live against dns.google for google.com (39 of 40 generated names registered) and for a made-up domain (none). RSS 2.0 read from a live feed (rfc-editor.org); Atom and RSS 1.0 from constructed feeds; entity-expansion and external-entity feeds refused |
| — | Notifications | Minimal payloads by default, signed webhooks, refused redirects, STARTTLS e-mail and nothing in offline mode (ADR-057; `test_a_change_raises_an_alert_with_both_observations`, `test_notification_set_up_is_for_administrators`, `tests/unit/test_phase11_brand.py`). No real webhook receiver or mail server was used |

**Status.** Every criterion is met. Historical DNS and WHOIS from paid sources
(SecurityTrails, WhoisXML API), urlscan.io, Spamhaus, Have I Been Pwned and
EmailRep stay planned: they need keys or commercial terms, and history here
comes from OmniOSINT's own collections. Desktop notifications came in Phase 14
as opt-in system notifications. Details in the Phase 11 report in
[CHANGELOG](../CHANGELOG.md).

## Phase 12 — Advanced analytics and workflow builder

**Build.** Saved, versioned workflows of five fixed stage types (collect,
extract related entities, filter, set up watches, write a note), a builder with
a diagram, runs carried out by the worker with every stage attempt recorded,
automatic and manual retries; analytics over collection, evidence, alerts and
runs, graph structure and centrality, and entities shared between
investigations.

**Acceptance.** Saved workflows run and can be inspected; each stage records its
execution and output; failed stages retry safely.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Saved workflows run and can be inspected | A definition is validated when saved (keys, stage types, parameters, each stage reading an earlier one, extraction reading a collect stage) and every change adds a version; a run keeps its version (ADR-059; `tests/integration/test_workflows_api.py::test_a_saved_workflow_runs_and_records_each_stage`, `tests/unit/test_phase12_analytics.py::test_definitions_are_checked_and_completed`). The six-stage example runs end to end against a stub DNS server: lookups, name servers extracted with the evidence they came from, their addresses collected and filtered, a note written. Runs need `collection:run` and edit rights on the case and are visible only to those who can read it. The run page, the command line (`omniosint workflow show`, `tests/integration/test_cli.py::test_workflow_and_analytics_commands`) and the browser journey show the run |
| 2 | Each stage records its execution and output | Every attempt is a row with its input, output, recorded progress, error, timings and message (ADR-060; same test: each stage's output and the next stage's input agree). The run page lists every attempt with its details and draws the pipeline with each stage's latest status (`frontend/src/pages/workflows/workflows.test.tsx`) |
| 3 | Failed stages retry safely | Failures that may pass (unexpected errors, lookups that all failed) are tried again after a growing wait with the attempt counted; a new attempt starts from what the previous one recorded, so lookups already submitted, watches already created and a note already written are not repeated (`test_a_failed_stage_retries_without_repeating_work`: the earlier collect stage is not run again and no new DNS question is asked; `test_a_collect_stage_whose_lookups_all_fail_is_retried_and_then_fails`: retried, failed after the last attempt, retried by hand, cancelled). Runs are leased, so two workers never advance the same run (`test_two_runners_never_advance_the_same_run`) |
| — | Analytics | Counts over what the reader may see, by day and provider (lookups, failures, median duration, evidence), by entity type, observation kind, case status, alert severity and run status; entities in more than one visible investigation; a case graph's components, density, degree and betweenness centrality (`test_analytics_count_what_the_reader_may_see`; Brandes' algorithm checked on a path, a star and a square in `tests/unit/test_phase12_analytics.py`; `frontend/src/pages/analytics/analytics.test.tsx`). Simulated evidence is counted apart, and a workflow fed by the simulated provider says so in its stage message and its note (`tests/integration/test_workflows_simulated.py`) |

**Status.** Every criterion is met. Items earlier phases moved here are not
built and are left for after the first release: SNMPv3, ARP, traceroute,
packet capture and Zeek ingestion (Phase 8), Microsoft Azure's ranges (Phase 8;
Microsoft publishes them only as a weekly file behind a download page), SEC
EDGAR (Phase 9; its API asks every client for a contact e-mail address, which
needs an owner decision), and the digital intelligence twin. Details in the
Phase 12 report in [CHANGELOG](../CHANGELOG.md).

## Phase 13 — Reporting and enterprise capabilities

**Build.** PDF, HTML, CSV, JSON and STIX exports; graph exports; multi-user
refinements; audit trail views; encrypted backup and restore; retention.

**Acceptance.** Reports include evidence references; permissions are enforced;
backups restore; audit events are available.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Reports include evidence references | Five report types (case summary, findings, evidence register, entities, collection log) in HTML, PDF, JSON, CSV and STIX 2.1 (no STIX for the collection log) are built from one document in which every evidence record has a reference (E1, E2, …) with its identifier and content hash, and every finding lists the references it cites (ADR-063; `tests/integration/test_reports_api.py::test_every_type_and_format_cites_evidence_and_matches_its_hash`: 24 reports from a collected case, each file's SHA-256 matching the stored one, references resolving in JSON, anchors in HTML, the register in the PDF read back with pypdf, the CSV's columns, the STIX bundle's observed-data and notes; `tests/unit/test_reporting.py`). Supported findings are kept apart from candidates, simulated evidence is counted and labelled, credentials are masked unless masking is turned off (`test_redaction_is_on_by_default`) |
| 2 | Permissions are enforced | A report shows only what its reader may see and needs `cases:read` and read access to the case; someone outside the case gets "not found" for the case, its reports and their files; deleting needs the right to change the case or having generated it (`test_access_follows_the_case_and_everything_is_audited`). Reports are stored encrypted in their own object store and every generation, download and deletion is audited with the file's SHA-256 |
| 3 | Backups restore | Backups now include the reports (format 3) and can be sealed with a passphrase: scrypt and AES-256-GCM in 1 MiB chunks bound to an authenticated header, so a wrong passphrase, an altered byte, a reordered or missing chunk and a file cut short all fail before anything is written (ADR-066; `tests/unit/test_backup_encryption.py`). An encrypted backup is made, verified, listed and restored with its reports and raw responses re-encrypted under the installation's keys, the safety backup sealed with the same passphrase (`tests/integration/test_backup.py::test_encrypted_backup_round_trip_with_reports`); format 1 and 2 archives still restore. The Windows CI job runs backup and restore |
| 4 | Audit events are available | The audit log filters by category, action, outcome, actor (literal text), target and investigation, and exports the matching events as CSV with formula cells neutralised; the export is itself audited with its SHA-256 (`tests/integration/test_admin_api.py::test_audit_trail_filters_by_actor_and_target_and_exports_csv`, `frontend/src/pages/reports/reports.test.tsx`). Audit and report retention are configurable and off by default; a purge is itself audited and audit rows still cannot be updated (`test_retention_purges_old_reports_and_audit_events`) |
| — | Graph exports, multi-user | Graph exports (JSON, GraphML, CSV) exist since Phase 7; case membership and roles since Phase 3. The browser journey generates a report in an investigation, checks the downloaded file against its SHA-256 and finds the generation and download in the audit log and its CSV export |

**Status.** Every criterion is met. Report layouts are fixed in code (no
template editor); the PDF uses the standard PDF fonts. Details in the Phase 13
report in [CHANGELOG](../CHANGELOG.md).

## Phase 14 — Hardening and release

**Perform.** Regression, security review, performance, dependency audit, Windows
compatibility, migration, restore and installation testing, documentation review.

**Produce.** Stable release, versioned installer, user, administrator and
developer guides, API documentation, provider guide, security documentation,
release notes.

| # | Criterion | How it is verified |
|---|---|---|
| 1 | Regression | The whole backend suite (unit, PostgreSQL and Redis integration, security, process lifecycle) on Linux and on Windows Server 2025, the web interface tests, and the browser journeys against a freshly started instance with its worker, all in CI on the release commit |
| 2 | Security review | The threat model in SECURITY.md re-checked against the code: loopback binding, host and origin checks, CSRF, session handling, permissions and case roles, the outbound HTTP guard, isolated file parsing, encrypted storage, the append-only stores, report and backup handling, and the desktop shell (the web interface gets no IPC; the tray changes nothing there). Archive restore reads members only by fixed names, so a crafted archive cannot write outside its folder; outside links in the interface go through one URL check. Findings fixed: five Rust advisories in the desktop shell (below) and a test that could fail by chance (`test_round_trip`) |
| 3 | Performance | `scripts/dev/api_benchmark.py` on 20,000 entities, 40,000 evidence records (2,000 in one investigation) and 100,000 audit events: every page read measured under 70 ms (median), the 50,000-row audit export 1.5 s, an investigation's JSON export 0.33 s, and every report type and format generated in under 0.5 s. Graph queries were measured in Phase 7 (ADR-037). Figures in DEVELOPER_GUIDE.md |
| 4 | Dependency audit | `pip-audit` on the runtime and development locks (one exempted advisory in Pillow, no fixed release, never reached); `npm audit` for the web interface and the desktop shell; `cargo audit` on both Rust lock files, now in CI, after updating serde_json, url, cookie, serde and pin-project-lite (RUSTSEC-2026-0592, -0594, -0649, -0650, -0659). Remaining Rust warnings are unmaintained or unsound crates reached only through Tauri's Linux GTK stack. A licence review of everything shipped: no GPL or AGPL, no unknown licence, MPL-2.0 file by file only (DEPENDENCIES.md; enforced by `test_nothing_shipped_is_strong_copyleft_or_unlicensed`) |
| 5 | Windows compatibility | The CI Windows job on Windows Server 2025: install, start, health, stop, backup, restore, diagnostics, the test suite and uninstall; the desktop shell and its installer are built on Windows. Not verified on a Windows 10 or 11 desktop (stated in the release notes) |
| 6 | Migration testing | Every migration applied, reverted and applied again one step at a time (`test_every_migration_steps_down_and_up_again`), the models compared with the migrated schema, base to head and back, and the guarded downgrades refusing while data would be lost |
| 7 | Restore testing | Backups of formats 1, 2 and 3, encrypted and not, restore (`tests/integration/test_backup.py`); the Windows job backs up and restores an installation |
| 8 | Installation testing | The Windows job installs from a clean checkout, starts, checks health, stops and uninstalls; the browser job sets up and starts a fresh instance on Linux |
| 9 | Documentation review | README, guides, security, privacy and risk documents re-read for the release: stale status text and promises for Phase 14 corrected, provider counts checked against the catalogue by a test (`test_readme_counts_match_the_catalogue`), release notes written |
| — | Produce | Version 1.0.0 in the Python package, web interface and desktop shell; the CI desktop job builds the versioned installer `OmniOSINT_1.0.0_x64-setup.exe` with the WebView2 bootstrapper; the desktop shell sits in the notification area, and the interface can raise opt-in system notifications for new alerts; RELEASE_NOTES.md |

**Status.** Every criterion is met. Not done, and stated: a Windows 10 or 11
desktop test, code signing of the installer, and a portable PostgreSQL bundled
with the installer (after the first release). Details in the Phase 14 report
in [CHANGELOG](../CHANGELOG.md).
