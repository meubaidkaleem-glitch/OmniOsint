# Changelog

All notable changes to OmniOSINT. Each phase ends with the report the
development brief asks for (section 29).

## [1.0.0] - Unreleased - Phase 14: hardening and release

### Added

* **Desktop shell in the notification area** (ADR-068): a tray icon with the
  service's state, Open and Quit; closing the window hides it there. The
  installer embeds the WebView2 bootstrapper, and CI publishes the SHA-256 of
  the executable and the installer beside them.
* **Alert notifications** (ADR-069): opt-in, per browser, under My account; a
  system notification with counts only when the number of open alerts rises.
* **Dependency policy** (ADR-070): `cargo audit` on both Rust lock files and
  `npm audit` for the desktop shell in CI; a licence review of everything
  shipped in DEPENDENCIES.md, with a test that fails on GPL, AGPL or unknown
  licences.
* Tests: every migration applied, reverted and applied again one step at a
  time; format 2 backups restore; the README's provider counts match the
  catalogue; the `report` command line.
* `scripts/dev/api_benchmark.py` and the 1.0.0 performance figures in
  DEVELOPER_GUIDE.md; RELEASE_NOTES.md; ADR-068 to ADR-070.

### Changed

* Rust dependencies updated for RUSTSEC-2026-0592, -0594, -0649, -0650 and
  -0659 (serde_json 1.0.157, url 2.5.9, cookie 0.18.4) and off yanked serde and
  pin-project-lite releases.
* Documentation reviewed for the release: the README status, the roadmap
  table, provider counts (51 integrated, 93 catalogued; earlier text said 49
  and 92), and every promise left for Phase 14, now done or listed for after
  the first release (a portable PostgreSQL in the installer, code signing).
* Version 1.0.0 across the Python package, web interface and desktop shell.

### Phase 14 report

```
PHASE:            14 - Hardening and release
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 14).
                  OmniOSINT 1.0.0; all fourteen phases are complete.
FILES CREATED:    5 files:
                    desktop/src-tauri/src/tray.rs
                    frontend/src/components/layout/ AlertNotifier.tsx,
                                                    notifications.test.tsx
                    scripts/dev/api_benchmark.py
                    docs/RELEASE_NOTES.md
FILES MODIFIED:   39 files, this changelog among them: CI workflow (desktop npm and Rust audits, installer
                  checksums), desktop shell (tray wiring, close to tray, WebView2
                  bootstrapper, Rust dependency updates) and its README; feature
                  registry (Phase 14, browser notifications); account page, shell
                  and preferences store; interface test set-up (3 s wait for CI);
                  documentation generator (licence review);
                  migration, backup, system and generated-file tests; version 1.0.0
                  across the Python package, web interface and desktop shell
                  (manifests, lock files, fixtures, OpenAPI); README, CHANGELOG,
                  SECURITY (release review), PRIVACY, ARCHITECTURE (ADR-068 to
                  ADR-070), DEPENDENCIES, DEVELOPER_GUIDE (performance), ROADMAP
                  (Phase 14 criteria, phase table), RISK_REGISTER (S-11, T-13, T-14,
                  L-05), FEATURE_INVENTORY, INSTALLATION, UI_NAVIGATION,
                  API_REFERENCE and the user guide.
FEATURES IMPLEMENTED:
                  Regression on the release commit across Linux and Windows. A
                  security review of the threat model against the code. Dependency
                  audits of Python, npm and Rust, with five Rust advisories fixed
                  (serde_json, url, cookie) and yanked crates replaced; the desktop
                  shell's npm and Rust audits now run in CI. A licence review of
                  everything shipped, enforced by a test. Performance measured on
                  40,000 evidence records and 100,000 audit events. Every migration
                  stepped down and up again; format 2 backups restore. The desktop
                  shell in the notification area (state, Open, Quit, close to tray),
                  an installer with the WebView2 bootstrapper and a published
                  SHA-256. Opt-in system notifications of new alerts with counts
                  only. Documentation reviewed: README status, roadmap table,
                  provider counts checked against the catalogue by a test, every
                  promise left for Phase 14 done or listed for after the first
                  release. Version 1.0.0 and release notes.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Release:  stairway migrations; format 1, 2 and 3 restores; README
                            counts against the catalogue; licence policy;
                            scripts/dev/api_benchmark.py
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 27 journeys, offline, against a freshly started
                            instance with its worker
                  Desktop:  cargo audit on both lock files; cargo fmt, clippy with
                            warnings denied and cargo test on Linux and Windows; the CI
                            desktop job builds the 1.0.0 installer and its checksum
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   881 passed, 21 skipped (live, Windows-only); 85% coverage;
                            lint, format, types clean; 0 vulnerabilities (1 exempted)
                  Frontend  107 passed; lint and types clean; 0 vulnerabilities
                  Browser   27 passed
                  Windows   877 passed, 25 skipped; doctor 14 ok; install, start, stop,
                            backup, restore and uninstall passed
                  Desktop   cargo audit: 0 vulnerabilities (6 warnings, Linux GTK stack
                            only); installer OmniOSINT_1.0.0_x64-setup.exe built (3.0 MiB, SHA-256
                            7e474200...8b3b90 in the run's artifact)
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51934679813)
KNOWN LIMITATIONS:
                  * Windows is verified on Windows Server 2025 in CI, not on a Windows
                    10 or 11 desktop. The desktop window, tray and notifications have
                    not been exercised by an automated test; browser notifications
                    are tested with the browser API stubbed, not in a real browser or
                    in the shell's WebView2 window.
                  * The installer is not code-signed (SmartScreen warns), needs the
                    program folder installed by install.bat, and does not bundle
                    PostgreSQL; a portable PostgreSQL is left for after the first
                    release.
                  * The security review was done within the project, not by an
                    independent tester. Keyed adapters built from documentation are
                    still labelled not verified live.
                  * Pillow CVE-2026-137940 stays exempted until Pillow publishes a fix.
                  * Items listed for after the first release are in
                    FEATURE_INVENTORY and ROADMAP. The project has no licence yet
                    (owner decision).
SECURITY CONSIDERATIONS:
                  Every published advisory in a shipped dependency now fails CI,
                  including the desktop shell's npm and Rust dependencies; nothing
                  shipped is under GPL, AGPL or an unknown licence. Alert
                  notifications are opt-in and carry counts only, because the
                  operating system's notification centre is visible to anyone at the
                  screen. The tray adds no IPC to the web interface. The installer's
                  SHA-256 is published by CI; it is not signed. Details in SECURITY.md
                  (release review), PRIVACY.md and RISK_REGISTER (S-11, T-13, T-14,
                  L-05).
NEXT PHASE:       None: the development plan is complete. After the first release:
                  the items listed in FEATURE_INVENTORY and ROADMAP, a test on a
                  Windows 10 or 11 desktop, code signing, and the owner's choice of
                  licence.
```

## [0.13.0] - Unreleased - Phase 13: reporting and enterprise capabilities

### Added

* **Reports** (`reporting/`, ADR-063): five types (case summary, findings,
  evidence register, entities, collection log) in HTML, PDF, JSON, CSV and
  STIX 2.1, built from one document in which every evidence record has a
  reference (E1, E2, …) with its identifier and content hash and every finding
  lists the references it cites. Supported findings are kept apart from
  candidates and rejected ones left out unless asked; simulated evidence is
  counted and labelled; credentials are masked by default; a TLP marking is
  printed on every page; raw responses are never included.
* An in-house PDF writer (ADR-064) with the standard fonts, wrapping, tables
  with repeated headers, page numbers and the marking on every page; STIX
  bundles with deterministic observable identifiers, observed-data, notes for
  findings and no indicators (ADR-065), checked against the stix2 library.
* Reports stored encrypted (`storage/reports`), with migration 0010 and the
  `reports` table; access follows the case; generation, download and deletion
  audited with the SHA-256, which downloads also carry. API (`/reports`),
  command line (`omniosint report types | generate | list | download |
  delete`), the Reports and Evidence section and the investigation's Reports
  tab.
* **Encrypted backups** (ADR-066): `backup create --encrypt` seals the archive
  with a passphrase (scrypt, AES-256-GCM in numbered 1 MiB chunks bound to an
  authenticated header); `verify` and `restore` decrypt into a private
  temporary folder. Backups now include reports (format 3); earlier formats
  still restore. `update.bat` seals its pre-update backup when
  `OMNIOSINT_BACKUP_PASSPHRASE` is set.
* **Audit trail**: filters by actor, target and investigation, and a CSV
  export (`/admin/audit-events/export`, formula cells neutralised, itself
  audited) on the audit log page.
* **Retention** (ADR-067): `reports.retention_days` and
  `audit.retention_days`, unset by default; purges are audited.
* Browser journey of a report generated, downloaded, checked against its hash
  and found in the audit log; ADR-063 to ADR-067; docs/images/reports.png and
  audit.png.

### Changed

* Every navigation section now has its own page; the planned-section page and
  the planned `report` command placeholder were removed. The feature registry
  reports Phase 13 with Reports and Evidence partly available.
* Items earlier phases moved to Phase 13 and not built are listed for after the
  first release: custom roles, MISP and OpenCTI, uploading a scope's
  authorisation document, MITRE ATT&CK mapping and erasure of evidence by
  subject.
* Version 0.13.0 across the Python package, web interface and desktop shell.

### Phase 13 report

```
PHASE:            13 - Reporting and enterprise capabilities
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 13).
FILES CREATED:    22 files:
                    src/omniosint/  reporting/ __init__.py, types.py, document.py,
                                               html_writer.py, pdf_writer.py,
                                               csv_writer.py, stix.py, service.py,
                                    backup/encryption.py,
                                    api/routers/v1/reports.py,
                                    cli/report_commands.py,
                                    database/models/reporting.py,
                                    database/migrations/versions/0010_reports.py
                    frontend/src/   api/reports.ts,
                                    pages/reports/ ReportsPage.tsx, CaseReportsTab.tsx,
                                    reports.test.tsx
                    tests/          unit/ test_reporting.py, test_backup_encryption.py,
                                    integration/test_reports_api.py
                    docs/images/    reports.png, audit.png
                  1 file deleted: frontend/src/pages/PlannedPage.tsx (no section is
                  planned any more).
FILES MODIFIED:   59 files: configuration (reports.* and audit.* settings), paths
                  (storage/reports), runtime (report store), object store (prune
                  by age), worker housekeeping (report and audit retention), backup
                  service (format 3 with reports, passphrase sealing) and its
                  commands, administration API (audit filters and CSV export),
                  feature registry (Phase 13; Reports and Evidence partly
                  available), command-line common helpers and main command (the
                  planned placeholders removed), models package, backup.bat,
                  restore.bat and update.ps1 (seals the pre-update backup when
                  OMNIOSINT_BACKUP_PASSPHRASE is set); frontend contract, types,
                  router, audit page, case tabs, queries and fixtures; the browser
                  journeys; the backup, administration, command-line, registry and
                  system tests; version 0.13.0 across the Python package, web
                  interface and desktop shell; README, CHANGELOG, ARCHITECTURE
                  (ADR-063 to ADR-067), DATABASE_SCHEMA, SECURITY, PRIVACY,
                  RISK_REGISTER (S-09 mitigated, S-27, S-28, L-03), ROADMAP,
                  FEATURE_INVENTORY, UI_NAVIGATION, INSTALLATION, API_REFERENCE and
                  the user and administrator guides.
FEATURES IMPLEMENTED:
                  Reports: five types (case summary, findings, evidence register,
                  entities, collection log) in HTML, PDF, JSON, CSV and STIX 2.1 (no
                  STIX for the collection log), built from one document in which
                  every evidence record has a reference with its identifier and
                  content hash and every finding lists the references it cites.
                  Supported findings are kept apart from candidates, rejected ones
                  left out unless asked; simulated evidence is counted and labelled
                  on the first page and against each record; credentials masked by
                  default; a TLP marking on every page; raw responses never
                  included. Self-contained HTML that forbids scripts and remote
                  content; an in-house PDF writer; CSV with formula cells
                  neutralised; STIX bundles of observed-data and notes with no
                  indicators. Reports are stored encrypted, access follows the case,
                  and every generation, download and deletion is audited with the
                  SHA-256. API (/reports), command line (omniosint report), the
                  Reports and Evidence section and the investigation's Reports tab.
                  Encrypted backups: backup create --encrypt seals the archive with a
                  passphrase (scrypt, AES-256-GCM in numbered chunks bound to an
                  authenticated header); verify and restore decrypt into a private
                  temporary folder; backups include reports. Audit trail: filters by
                  actor, target and investigation and an audited CSV export.
                  Retention for reports and audit events, off by default, each purge
                  audited.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Reports:  24 reports (every type and format) from a collected case,
                            each file's hash checked against the stored one, references
                            resolved in JSON, HTML anchors, the PDF read back with
                            pypdf, STIX validated with the stix2 library; access by an
                            outsider; masking on by default; retention
                  Backups:  wrong passphrase, altered byte, reordered, missing and
                            truncated chunks; an encrypted backup made, verified,
                            listed and restored with its reports
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 27 journeys (26 from Phases 1 to 12, 1 new: a report
                            generated in an investigation, downloaded and checked
                            against its SHA-256, then found in the audit log and its CSV
                            export), offline, against a freshly started instance with
                            its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.13.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   877 passed, 21 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test, 1 Tesseract test where Tesseract is not
                            installed), 85% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            apart from CVE-2026-137940 in Pillow (exempted since Phase 9)
                  Frontend  103 passed; lint and types clean; 0 vulnerabilities
                  Browser   27 passed
                  Windows   873 passed, 25 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks, Tesseract); doctor 14 ok / 0
                            warnings / 0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51928875350)
KNOWN LIMITATIONS:
                  * Report types are fixed in code; there is no template editor, no
                    scheduled or e-mailed report and no report signing. The PDF uses
                    the standard PDF fonts, so characters outside Western European
                    scripts appear as "?" (the PDF says so; HTML and JSON keep them).
                  * Masking is by field name and a few patterns; a credential in free
                    text in an unexpected form is not recognised.
                  * Backup encryption is opt-in, and a lost passphrase cannot be
                    recovered. Audit retention protects against the application, not
                    against the database owner, who can disable the trigger.
                  * Items moved to Phase 13 by earlier phases and not built are listed
                    for after the first release (custom roles, MISP and OpenCTI,
                    uploading a scope's authorisation document, MITRE ATT&CK mapping,
                    erasure of evidence by subject).
                  * Windows is verified on Windows Server 2025 in CI, not on a
                    Windows 10 or 11 desktop. The project has no licence yet (owner
                    decision).
SECURITY CONSIDERATIONS:
                  A report holds only what its generator may see; outsiders get "not
                  found" for the case, its reports and their files. Reports are
                  stored encrypted, mask credentials by default, never carry raw
                  responses, and cannot run code when opened. Every generation,
                  download, deletion, audit export and purge is audited with a hash.
                  Encrypted backups detect a wrong passphrase and any tampering
                  before anything is restored, and the passphrase is never stored.
                  Retention is off by default; audit rows still cannot be updated.
                  Details in SECURITY.md, PRIVACY.md and RISK_REGISTER (S-09, S-27,
                  S-28).
NEXT PHASE:       14 - Hardening and release: regression and security review,
                  performance, dependency audit, Windows compatibility, migration,
                  restore and installation testing, desktop notifications and tray,
                  documentation review, release notes and a versioned installer.
```

## [0.12.0] - Unreleased - Phase 12: advanced analytics and workflow builder

### Added

* **Workflows** (`workflows/`, ADR-059): saved pipelines of five fixed stage
  types (collect, extract related entities, filter, set up watches, write a
  note), validated when saved, each change a new immutable version. A run
  belongs to an investigation and acts as the user who started it, who needs
  `collection:run` and edit rights on the case; the new `workflows:manage`
  permission (analysts, administrators) saves workflows.
* **Workflow runner** (ADR-060): the worker leases runs and advances them
  stage by stage, recording every attempt with its input, progress, output and
  error. Failures that may pass are tried again after a growing wait
  (`workflows.max_attempts`, `workflows.retry_base_seconds`), continuing from
  the recorded progress so nothing is collected, watched or written twice;
  retry by hand and cancellation. A collect stage counts simulated evidence and
  a note says when evidence is simulated.
* **Analytics** (`analytics/`, ADR-061): lookups, failures, durations and
  evidence per day and provider; evidence by entity type and observation kind;
  investigations, alerts and runs by status; entities in more than one
  investigation; a case graph's components, density, degree and betweenness
  centrality (Brandes). All counts cover only what the reader may see.
* API (`/workflows`, `/analytics`), command line (`omniosint workflow list |
  save | run | runs | show | retry | cancel | run-pending`, `omniosint
  analytics overview`), and two sections (ADR-062): Workflows (list, builder
  with a pipeline diagram, versions, run page with every attempt) and
  Analytics (figures, a daily chart with a table view, provider table,
  breakdowns, case graph measures, shared entities).
* Migration 0009 with `workflows`, `workflow_versions`, `workflow_runs` and
  `workflow_run_steps`; browser journey of a workflow built, saved and run by
  the worker and counted by analytics; ADR-059 to ADR-062;
  docs/images/workflows.png, workflow-run.png and analytics.png.

### Changed

* Navigation has 22 sections: Analytics (Analysis) and Workflows
  (Operations). The feature registry reports Phase 12, with both partly
  available.
* React Flow and Recharts, planned for this phase, were not adopted: the
  diagram and charts are drawn with SVG; chart colours are tokens checked for
  colour-vision deficiency in both themes (ADR-062).
* Items earlier phases moved to Phase 12 and not built are now listed for after
  the first release: SNMPv3, ARP, traceroute, packet capture, Zeek, Azure
  ranges, SEC EDGAR, package registry metadata, secret detection and the
  digital intelligence twin.
* Version 0.12.0 across the Python package, web interface and desktop shell.

### Phase 12 report

```
PHASE:            12 - Advanced analytics and workflow builder
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 12).
FILES CREATED:    28 files:
                    src/omniosint/  workflows/ __init__.py, definition.py, engine.py,
                                               service.py,
                                    analytics/ __init__.py, service.py,
                                    api/routers/v1/ workflows.py, analytics.py,
                                    cli/workflow_commands.py,
                                    database/models/workflows.py,
                                    database/migrations/versions/0009_workflows.py
                    frontend/src/   api/ workflows.ts, analytics.ts, lib/workflows.ts,
                                    pages/workflows/ WorkflowsPage.tsx, WorkflowPage.tsx,
                                    RunPage.tsx, Diagram.tsx, workflows.test.tsx,
                                    pages/analytics/ AnalyticsPage.tsx, charts.tsx,
                                    analytics.test.tsx
                    tests/          unit/test_phase12_analytics.py,
                                    integration/ test_workflows_api.py,
                                    test_workflows_simulated.py
                    docs/images/    workflows.png, workflow-run.png, analytics.png
FILES MODIFIED:   46 files: configuration (workflows.* settings and their block in
                  settings.yaml), permissions (workflows:manage for analysts and
                  administrators), feature registry (Phase 12; workflow builder and
                  analytics partial), API app, main command, worker (runs workflow
                  stages beside the collector and the scheduler), models package;
                  frontend contract, types, router, navigation (22 sections), styles
                  and fixtures; the browser journeys and run-e2e.sh; the system,
                  registry, administration and command-line tests; version 0.12.0
                  across the Python package, web interface and desktop shell; README,
                  CHANGELOG, ARCHITECTURE (ADR-059 to ADR-062), DATABASE_SCHEMA,
                  SECURITY, PRIVACY, RISK_REGISTER (S-25, S-26), ROADMAP,
                  FEATURE_INVENTORY, UI_NAVIGATION, API_REFERENCE and the user and
                  administrator guides.
FEATURES IMPLEMENTED:
                  Workflows: saved pipelines of five fixed stage types (collect,
                  extract related entities, filter, set up watches, write a note),
                  validated when saved; every change is a new immutable version and a
                  run keeps the version it started with. A run belongs to an
                  investigation and acts as the user who started it, whose permissions
                  and rights on the case are checked again by every stage. The worker
                  leases runs and advances them stage by stage, recording each
                  attempt's input, progress, output and error; failures that may pass
                  are retried after a growing wait, continuing from the recorded
                  progress so nothing is collected, watched or written twice; retry by
                  hand and cancellation. Simulated evidence is counted and named in the
                  run and its note. Analytics: lookups, failures, durations and
                  evidence per day and provider; evidence by entity type and kind;
                  investigations, alerts and runs by status; entities shared between
                  investigations; a case graph's components, density, degree and
                  betweenness centrality, all limited to what the reader may see. API
                  (/workflows, /analytics), command line (omniosint workflow,
                  omniosint analytics) and the Workflows (list, builder with a
                  pipeline diagram, versions, run page) and Analytics sections.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Workflows: runs end to end through the worker with the simulated
                            provider; two runners leasing the same runs at once; a
                            stage failing and resuming from its recorded progress;
                            permission loss between stages; cancellation
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 26 journeys (25 from Phases 1 to 11, 1 new: a
                            workflow built, saved and run by the worker, then counted by
                            analytics), offline, against a freshly started instance with
                            its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.12.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   853 passed, 21 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test, 1 Tesseract test where Tesseract is not
                            installed), 84% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            apart from CVE-2026-137940 in Pillow (exempted since Phase 9)
                  Frontend  100 passed; lint and types clean; 0 vulnerabilities
                  Browser   26 passed
                  Windows   849 passed, 25 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks, Tesseract); doctor 14 ok / 0
                            warnings / 0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51921364050)
KNOWN LIMITATIONS:
                  * Workflows offer five fixed stage types, run in order, with no
                    branching, loops, schedules or user-written code. A collect stage
                    runs passive capabilities only; steps that need approval are left
                    out, as in monitoring.
                  * Analytics are computed on request from the database, not stored;
                    betweenness centrality is exact and computed only for graphs of up
                    to 1,500 entities. There are no forecasts or anomaly scores.
                  * React Flow and Recharts were not adopted (ADR-062): the diagram is
                    a read-only drawing of the stage list, not a free canvas.
                  * Items moved to Phase 12 by earlier phases and not built are listed
                    for after the first release (SNMPv3, ARP, traceroute, packet
                    capture, Zeek, Azure ranges, SEC EDGAR, package registry metadata,
                    secret detection, the digital intelligence twin).
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  A workflow run never has more rights than the person who started it:
                  permissions and case rights are checked again at every stage, and a
                  run stops if they are lost. Saving workflows needs the new
                  workflows:manage permission. Stages are fixed types with validated
                  parameters, not code. Retries resume from recorded progress, so a
                  retry repeats no collection, watch or note. Analytics count only what
                  the reader may see. Details in SECURITY.md, PRIVACY.md and
                  RISK_REGISTER (S-25, S-26).
NEXT PHASE:       13 - Reporting, audit and backup: reports in HTML, PDF, JSON, CSV and
                  STIX 2.1 with evidence references, audit trail views and export,
                  encrypted backups and retention.
```

## [0.11.0] - Unreleased - Phase 11: historical intelligence and monitoring

### Added

* **History** (`history/`, ADR-056): an entity's timeline of every observation
  the reader may see, by source and kind, with first and last seen and whether
  each observation changed; a comparison of any two observations of the same
  entity (added, removed and changed values, related entities, volatile values
  such as TTLs kept apart, record order ignored), earlier always first.
* **Monitoring** (`monitoring/`, ADR-055): watches on an investigation for an
  indicator, lookalike domains or a feed. A scheduler in the worker starts due
  runs as passive collections on behalf of the watch's owner, within
  `monitoring.min_interval_minutes` and `monitoring.max_runs_per_hour`, leaving
  out anything that needs approval; it pauses a watch whose owner lost access
  or whose case is closed, and skips runs while a case is paused.
* **Alerts**: the first run is a baseline; later runs compare each source with
  its own previous observation and raise an alert with fixed-rule severity,
  an explanation, both observations and their times. Acknowledge, suppress
  until a date or reopen, with a note, in the case's activity log.
* **Notifications** (ADR-057): signed webhooks (HMAC-SHA256) and e-mail over
  STARTTLS, minimal by default; channel test; secrets
  `monitoring.webhook_secret` and `monitoring.smtp_password`.
* **Lookalike domains** (`brand/`, ADR-058): eleven ways of generating names
  that look like a domain, checked in DNS (registered, addresses, mail), as a
  provider run only when chosen and as a watch kind.
* **RSS and Atom feeds**: a feed provider (RSS 2.0, RSS 1.0, Atom; `defusedxml`
  with DTDs forbidden) and feed watches with optional keywords.
* API (`/history`, `/monitoring`), command line (`omniosint monitoring watches
  | alerts | run-due`, `omniosint history`), dashboard figures for active
  watches and recent alerts, and the Monitoring and History pages with the
  open-alert badge in the navigation.
* Migration 0008 with `watches`, `watch_runs` and `alerts`; browser journey of
  a watch's baseline and unchanged run; ADR-055 to ADR-058;
  docs/images/monitoring.png and monitoring-watch.png.

### Changed

* Catalogue: RSS feeds and the lookalike check are available (53 of 93).
* Historical Intelligence and Monitoring are partly available; the feature
  registry reports Phase 11. The dashboard has no "not yet available" figures
  left.
* A capability can be marked to run only when its provider is chosen
  (`when_named`), so costly checks stay out of default plans.
* Version 0.11.0 across the Python package, web interface and desktop shell.

### Phase 11 report

```
PHASE:            11 - Historical intelligence, monitoring and brand protection
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 11).
FILES CREATED:    31 files:
                    src/omniosint/  history/ __init__.py, diff.py, service.py,
                                    monitoring/ __init__.py, notify.py, scheduler.py,
                                                service.py, severity.py,
                                    brand/ __init__.py, lookalikes.py,
                                    providers/ feeds.py, lookalikes.py,
                                    api/routers/v1/ history.py, monitoring.py,
                                    cli/monitoring_commands.py,
                                    database/models/monitoring.py,
                                    database/migrations/versions/0008_monitoring.py
                    frontend/src/   api/monitoring.ts, lib/monitoring.ts,
                                    pages/history/HistoryPage.tsx,
                                    pages/monitoring/ MonitoringPage.tsx, WatchPage.tsx,
                                    AlertPage.tsx, Changes.tsx, monitoring.test.tsx
                    tests/          dns_stub.py, unit/ test_phase11_history.py,
                                    test_phase11_brand.py,
                                    integration/test_monitoring_api.py
                    docs/images/    monitoring.png, monitoring-watch.png
FILES MODIFIED:   54 files: configuration (monitoring.* settings and their block in
                  settings.yaml), the provider contract (a capability can run only when
                  its provider is chosen) and the planner, the relation registry
                  (lookalike_domain), the adapter registry and providers.yaml (RSS feeds
                  and the lookalike check available), feature registry (Phase 11;
                  Historical Intelligence and Monitoring partial), dashboard (active
                  watches, alerts in the last 7 days), API app, main command, worker
                  (runs the scheduler beside the collector), models package; frontend
                  contract, types, router, sidebar (open-alert badge), dashboard, entity
                  profile (History link) and fixtures; the browser journeys and
                  run-e2e.sh (a 2-second scheduler tick); test helpers and the system,
                  registry, provider and command-line tests; version 0.11.0 across the
                  Python package, web interface and desktop shell; README, CHANGELOG,
                  ARCHITECTURE (section 9a, ADR-055 to ADR-058), DATABASE_SCHEMA,
                  SECURITY, PRIVACY, RISK_REGISTER (T-07, S-22 to S-24), ROADMAP,
                  FEATURE_INVENTORY, PROVIDERS, UI_NAVIGATION, API_REFERENCE and the user
                  and administrator guides.
FEATURES IMPLEMENTED:
                  History: an entity's timeline of every observation the reader may see,
                  by source and kind, marking where each changed; a comparison of any two
                  observations of the same entity (added, removed and changed values,
                  related entities, record order ignored, volatile values such as TTLs
                  kept apart), the earlier always first, with both sources and times.
                  Monitoring: watches on a case for an indicator, lookalike domains or an
                  RSS or Atom feed. A scheduler in the worker starts due runs as passive
                  collections on the owner's behalf, within a minimum interval, an
                  hourly cap and every provider's quotas and rate limits, leaving out
                  steps that need approval; it pauses a watch whose owner lost access
                  or whose case closed. The first run is a baseline; later runs compare
                  each source with its own previous observation and raise alerts with
                  fixed-rule severity, an explanation and both observations;
                  acknowledgement, suppression until a date and reopening, in the case's
                  activity log. Signed webhooks and e-mail, minimal by default. Brand
                  protection: lookalike domains from eleven techniques checked in DNS
                  (registered, addresses, mail), as a provider and a watch kind; an RSS,
                  RSS 1.0 and Atom feed provider parsed with DTDs forbidden. API
                  (/history, /monitoring), command line (omniosint monitoring, omniosint
                  history) and the Monitoring and History pages.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Monitoring: the scheduler end to end against a stub DNS-over-HTTPS
                            server whose records change between runs, a stub webhook
                            (signature checked) and a test clock; e-mail against a stub
                            SMTP server
                  Live:     by hand through the proxy: the RFC Editor's RSS feed (15 items),
                            lookalikes of google.com through dns.google (39 of 40 checked
                            registered) and of an invented name (none registered)
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 25 journeys (24 from Phases 1 to 10, 1 new: a
                            watch's baseline run and an unchanged second run raise no
                            alert), offline, against a freshly started instance with its
                            worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.11.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   843 passed, 21 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test, 1 Tesseract test where Tesseract is not
                            installed), 84% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            apart from CVE-2026-137940 in Pillow (exempted since Phase 9)
                  Frontend  93 passed; lint and types clean; 0 vulnerabilities
                  Browser   25 passed
                  Windows   839 passed, 25 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks, Tesseract); doctor 14 ok / 0
                            warnings / 0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51849082857)
KNOWN LIMITATIONS:
                  * History starts with OmniOSINT's first collection of an entity: paid
                    historical DNS and WHOIS (SecurityTrails, WhoisXML API) are not
                    integrated. A change happened between two collections; the moment
                    is not known.
                  * Severity comes from fixed rules by kind of data, not from analysis
                    of the change. A watch notices a change only at its next run.
                  * A lookalike registration says a name exists in DNS, not who owns it
                    or why; it may belong to the brand. Social-media impersonation and
                    logo search are not built. Atom and RSS 1.0 parsing is tested on
                    constructed feeds; only RSS 2.0 was read live.
                  * Desktop notifications wait for the desktop app's tray (Phase 14).
                    The digital intelligence twin is not built (moved to Phase 12).
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Every watch run is an ordinary passive collection as its owner, with
                  permissions and case rights checked at each run and steps needing
                  approval left out; lost access pauses the watch. Runs are capped per
                  hour across all watches and never more often than the configured
                  minimum. Notifications carry no case data by default, webhooks are
                  signed and sent through the guarded client to one configured address
                  with redirects refused, e-mail needs STARTTLS off loopback, nothing is
                  sent in offline mode, and both secrets live in the protected store.
                  Feeds are parsed with defusedxml (no DTDs, no entities) and linked
                  pages are never fetched. Alerts and comparisons say they show neither
                  who made a change nor when. Details in SECURITY.md, PRIVACY.md and
                  RISK_REGISTER (T-07, S-22 to S-24).
NEXT PHASE:       12 - Advanced analytics and workflow builder: saved workflows run and
                  can be inspected; each stage records its execution and output; failed
                  stages retry safely.
```

## [0.10.0] - Unreleased - Phase 10: AI investigation engine

### Added

* **AI investigation engine** (`ai/`, ADR-050): a lead agent reads a case and
  submits a plan; an analyst approves it whole or step by step, or rejects
  it; an evidence analyst and a collection specialist run the approved steps
  with OmniOSINT's own tools; the lead writes a report. Sessions run in the
  worker, leased like collection jobs, and resume from their stored
  conversation after a wait for approval or a restart.
* **Model providers** behind one interface (ADR-051): Claude through the
  official Anthropic SDK (adaptive thinking, effort, strict tools, Anthropic's
  server-side refusal fallback; no sampling parameters, forced tool choice or
  prefill), any OpenAI-compatible local server (Ollama, llama.cpp, LM Studio),
  and a scripted simulated model for tests, labelled everywhere (ADR-054).
* **Tool registry**: nine tools (case overview, profiles, evidence list and
  detail, relationships, input classification, collection preview, passive
  collection inside the case, collection status), each checked as the user
  with its permission and case role, validated against a strict schema, and
  recorded; collection waits for an analyst's decision. Tool results are
  masked for secrets and truncated.
* **Verification** (ADR-052): each finding must cite evidence the user may
  see that a tool returned in the session; the rest are stored and shown as
  flagged claims with the reason. Supported findings can be promoted to
  candidate case findings with their evidence attached.
* **Local-only mode and consent** (ADR-053): on by default; cloud use also
  needs a stored key and the case owner's consent with the provider's data
  note, checked before every request; withdrawing consent cancels and stops
  the case's cloud sessions. A local model is contacted only on
  `ai.local.allowed_networks`, never a public network.
* Usage per call, step and session (input, output, cache tokens) and cost
  estimates from `ai.pricing`.
* `ai:use` permission (analysts); migration 0007 with `ai_sessions`,
  `agent_runs`, `ai_messages`, `ai_tool_calls` and `ai_case_consents`, purged
  with their investigation.
* API (`/ai`: status, model keys, case consent, sessions, transcript, plan and
  tool-call decisions, cancel, promote), command line (`omniosint ai status |
  start | list | show | plan | decide | cancel | run`) and the AI
  Investigation Center pages (models and keys, consent, start, sessions; a
  session's plan, waiting calls, steps, report, usage, tool log, transcript).
* Browser journey of a simulated session through plan approval, a collection
  decision and the checked report; ADR-050 to ADR-054;
  docs/images/ai-investigation.png.

### Changed

* Catalogue: the Claude and local model entries are available (51 of 92).
* AI Investigation is partly available; the feature registry reports Phase 10.
* New dependency: `anthropic` (with `jiter`, `docstring-parser`, `httpx2`,
  `sniffio`, `truststore` and their dependencies), hash-pinned.
* Version 0.10.0 across the Python package, web interface and desktop shell.

### Phase 10 report

```
PHASE:            10 - AI investigation engine
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 10).
FILES CREATED:    29 files:
                    src/omniosint/  ai/ __init__.py, agents.py, engine.py, model.py,
                                        pricing.py, redaction.py, runner.py,
                                        service.py, tools.py, verification.py,
                                    ai/providers/ __init__.py, base.py, claude.py,
                                                  local.py, registry.py, simulated.py,
                                    api/routers/v1/ai.py, cli/ai_commands.py,
                                    database/models/ai.py,
                                    database/migrations/versions/
                                      0007_ai_investigation_engine.py
                    frontend/src/   api/ai.ts, lib/ai.ts, pages/ai/ AiPage.tsx,
                                    AiSessionPage.tsx, ai.test.tsx
                    tests/          unit/test_phase10_ai.py, integration/ test_ai_api.py,
                                    test_ai_cloud_api.py
                    docs/images/ai-investigation.png
FILES MODIFIED:   50 files: configuration (ai.* settings), the guarded HTTP client
                  (a destination policy for local model servers), permissions (ai:use for
                  analysts), feature registry (Phase 10, AI Investigation partial), API
                  app, main command, worker (runs the AI runner beside the collector),
                  models package; frontend contract, types, router and fixtures; the
                  browser journeys and run-e2e.sh (simulated model on for them);
                  providers.yaml (Claude and local model entries available),
                  settings.yaml, pyproject and both locks (anthropic and its
                  dependencies, hash-pinned); tests helpers and the registry, system,
                  admin and command-line tests; version 0.10.0 across the Python package,
                  web interface and desktop shell; README, CHANGELOG, ARCHITECTURE
                  (section 9 as built, ADR-050 to ADR-054), DATABASE_SCHEMA, SECURITY,
                  PRIVACY, RISK_REGISTER (S-07, S-08, S-20, S-21), ROADMAP,
                  FEATURE_INVENTORY, DEPENDENCIES, PROVIDERS, UI_NAVIGATION,
                  API_REFERENCE and the user and administrator guides.
FEATURES IMPLEMENTED:
                  A lead agent reads a case and submits a plan; nothing runs until an
                  analyst approves it whole or step by step. An evidence analyst and a
                  collection specialist run the approved steps with nine
                  permission-checked tools (reading the case, its profiles, evidence and
                  relationships; classifying input; previewing and starting passive
                  collection inside the case, which waits for an analyst's decision);
                  the lead writes a report. Findings are verified in code against the
                  evidence the session read; unsupported claims are flagged; supported
                  ones can be promoted to candidate case findings. Model providers
                  behind one interface: Claude through the Anthropic SDK (adaptive
                  thinking, effort, strict tools, server-side refusal fallback), any
                  OpenAI-compatible local server, and a labelled simulated model.
                  Local-only mode by default; cloud use also needs a stored key and the
                  case owner's consent. Sessions run in the worker, leased and resumable;
                  usage and cost per call, step and session. API (/ai), command line
                  (omniosint ai) and the AI Investigation Center pages, including model
                  keys for administrators.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Models:   the Claude adapter against a mock transport (request shape,
                            tool use, refusal, schema-enforcement failure, fallback
                            replay, errors, nothing sent when blocked); the local adapter
                            against a stub OpenAI-compatible server on loopback; the
                            engine end to end with the simulated model and a scripted
                            provider. No live model was called
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 24 journeys (23 from Phases 1 to 9, 1 new: a
                            simulated session through plan approval, a collection
                            decision and the checked report), offline, against a freshly
                            started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.10.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   819 passed, 21 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test, 1 Tesseract test where Tesseract is not
                            installed), 84% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            apart from CVE-2026-137940 in Pillow (exempted since Phase 9)
                  Frontend  86 passed; lint and types clean; 0 vulnerabilities
                  Browser   24 passed
                  Windows   815 passed, 25 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks, Tesseract); doctor 14 ok / 0
                            warnings / 0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51839252424)
KNOWN LIMITATIONS:
                  * Neither model adapter has been run against a real model in this
                    project (no key or local model server was available); both are
                    tested against stand-ins and say so in the catalogue. How well a
                    local model plans and calls tools depends on the model.
                  * Two specialist agents, not the brief's nine: the evidence analyst
                    reads every module's evidence. Only passive collection is available
                    to agents; active operations stay with analysts.
                  * Verification checks citations, not meaning: a supported finding
                    cites real evidence the session read, but whether the evidence says
                    what the finding claims is the analyst's judgement, kept by
                    promotion. Injected text in collected content can still mislead a
                    summary.
                  * No spending budget across sessions; limits bound each session and
                    cost is estimated only from configured prices.
                  * Importing the Anthropic SDK takes over a second, so it is loaded only
                    when a Claude request is made (found when it doubled CI time).
                  * Questions typed in Universal Search are recognised but not sent to
                    the AI engine; they are asked as a session's objective.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Local-only mode is on by default and the cloud adapter is never built
                  under it; cloud use needs a key in the protected secret store and the
                  case owner's consent with the provider's data note, both checked again
                  before every request, and withdrawing consent stops the case's
                  sessions. A local model is contacted only on allowed private networks.
                  The model has no shell, files or network of its own: every tool call
                  is checked as the user, validated, recorded and run by the same
                  services as the API, and collection waits for an analyst. Tool results
                  are framed as data, masked for secrets and truncated. Model output is
                  never evidence; simulated sessions are flagged by a database
                  constraint and cannot be promoted; AI sessions are purged with their
                  case. Details in SECURITY.md, PRIVACY.md and RISK_REGISTER (S-07, S-08,
                  S-20, S-21).
NEXT PHASE:       11 - Historical intelligence, monitoring and brand protection: an
                  earlier observation can be compared with a newer one, changes show
                  source and timestamp, and scheduled jobs respect quotas and rate
                  limits.
```

## [0.9.0] - Unreleased - Phase 9: social, organisation, image, document, geospatial, news and research intelligence

### Added

* **Image and document intelligence** (`files/`, ADR-044, ADR-045): images
  (JPEG, PNG, GIF, WebP, TIFF, BMP), PDF, DOCX/XLSX/PPTX, text, HTML, SVG and
  e-mail (.eml) parsed in a separate isolated interpreter with a timeout and,
  on Linux and macOS, memory and CPU limits; type from content; executables,
  legacy Office, RTF, HEIF/AVIF and archives refused. Metadata, SHA-256,
  perceptual hashes and visually similar earlier images (inferred), text
  excerpts, flags (macros, JavaScript, encryption), identifiers the text
  mentions, links, an e-mail's relays and attachment hashes, and GPS positions
  as locations the file states. OCR with the user's own Tesseract. Metadata
  names never become entities. API (`/files`), command line (`file analyse`,
  `file status`) and the Image and Document page.
* **Geospatial intelligence** (`geo/`, ADR-046): map points read from
  location evidence in three layers (stated in files, IP estimates, places),
  each with its precision, time and caveat, filtered by case, layer and time;
  OpenStreetMap Nominatim for place names (reverse lookups of investigated
  coordinates, and searches on request, cached for a day and audited); map
  tiles only from an HTTPS server an administrator sets, off by default and
  added to the security policy. Leaflet map workspace with clustering.
* **Registry identifiers** (ADR-047): LEI, DOI and ORCID iD indicator types,
  recognised only with valid check digits, also when a document mentions them;
  migration 0006 (its downgrade refuses while they are in use).
* **Organisations**: GLEIF (LEI records with reported direct and ultimate
  parents; name search listing candidates) and Companies House (UK company
  search with a key; built from the documentation). Officers are never looked
  up; sole proprietors' addresses are not stored (ADR-048).
* **Research**: Crossref (works by DOI), OpenAlex (works, and author records
  by ORCID iD labelled as its own grouping, compared with the ORCID record)
  and ORCID (public records, without e-mail and postal addresses).
* **News**: GDELT mentions of an organisation's name over three months, as
  inferred `mentioned_in` relations; built from the documentation.
* **DEV** public profiles through the Forem API, with the other username
  platforms.
* Organisation, news and research modules and profiles in the Social and
  Media Intelligence section; new relation types (`direct_parent`,
  `ultimate_parent`, `succeeded_by`, `name_matches`, `mentioned_in`,
  `authored_by`, `lists_work`, `visually_similar_to`, `embedded_location`).
* ADR-044 to ADR-049; docs/images/image-profile.png and geospatial-map.png.

### Changed

* Catalogue: 49 integrations available of 92. Sherlock and Maigret excluded
  (they fetch profile pages; ADR-049); RSS moved to Phase 11 and SEC EDGAR to
  Phase 12 (it requires a declared contact address).
* A document entity's profile is chosen by its evidence (SBOM, submitted file
  or DOI), not fixed to the software module.
* `server.max_upload_bytes` now limits every upload, including images and
  documents.
* Social and Media, Image and Document, and Geospatial Intelligence are
  partly available; the feature registry reports Phase 9.
* Version 0.9.0 across the Python package, web interface and desktop shell.

### Phase 9 report

```
PHASE:            9 - Social, organisation, image, document, geospatial, news and
                  research intelligence
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 9).
FILES CREATED:    54 files:
                    src/omniosint/  files/ __init__.py, ocr.py, parsers.py, sandbox.py,
                                           service.py, worker.py,
                                    geo/ __init__.py, service.py,
                                    indicators/identifiers.py, evidence/imports.py,
                                    intelligence/ files.py, geo.py, organisations.py,
                                    providers/ news.py, nominatim.py, organisations.py,
                                               research.py,
                                    api/routers/v1/ files.py, geo.py,
                                    cli/file_commands.py,
                                    database/migrations/versions/0006_registry_identifiers.py
                    frontend/src/   api/files.ts, api/geo.ts, lib/geo.ts,
                                    components/map/EvidenceMap.tsx,
                                    pages/files/ FilePanel.tsx, files.test.tsx,
                                    pages/geo/ MapWorkspace.tsx, geo.test.tsx
                    tests/          unit/test_phase9_files.py, test_phase9_geo.py,
                                    test_phase9_sources.py, integration/test_files_api.py,
                                    test_geo_api.py, test_identifier_migration.py,
                                    file_samples.py, fixtures/files/ (README, a JPEG with
                                    GPS tags), fixtures/providers/ (14: GLEIF, Crossref,
                                    OpenAlex, ORCID, DEV and Nominatim answers recorded
                                    from the live services)
                    docs/images/image-profile.png, geospatial-map.png
FILES MODIFIED:   72 files: indicator classifier and types (LEI, DOI, ORCID iD, also
                  in mentions), username profiles (DEV), provider registry, relation
                  registry (nine relation types), intelligence modules and profile
                  builders, evidence service, collection planner, configuration (files.*
                  and geo.*), feature registry, API app and middleware (uploads, tile
                  origin in the security policy), schemas, main command, worker;
                  frontend client, generated contract, router, navigation, intelligence
                  sections, pages, fixtures, tests and browser journeys; providers.yaml,
                  settings.yaml, the fixture recorder, pyproject and both locks
                  (Pillow, pypdf), the CI audit step; version 0.9.0 across the Python
                  package, web interface and desktop shell; README, CHANGELOG,
                  ARCHITECTURE (ADR-044 to ADR-049), DATABASE_SCHEMA, SECURITY,
                  PRIVACY, RISK_REGISTER (S-05, S-11, S-18, S-19), ROADMAP,
                  FEATURE_INVENTORY, DEPENDENCIES, PROVIDERS, API_REFERENCE and the
                  guides.
FEATURES IMPLEMENTED:
                  Image and document intelligence: uploads parsed in a separate isolated
                  interpreter with a timeout (and memory and CPU limits on Linux and
                  macOS); type from content; images, PDF, Office Open XML, text, HTML,
                  SVG and e-mail; metadata, SHA-256 and perceptual hashes, visually
                  similar earlier images (inferred), text excerpts, risk flags,
                  identifiers and links the text mentions, e-mail relays and
                  attachments, GPS positions; OCR with the user's own Tesseract; names a
                  file claims never become entities. Geospatial: map points from
                  location evidence in three layers with precision, time and caveat;
                  Nominatim place names and search; tiles only from a server an
                  administrator sets. LEI, DOI and ORCID iD with check digits. GLEIF,
                  Companies House, Crossref, OpenAlex, ORCID, GDELT and DEV adapters;
                  organisation, news and research profiles in the Social and Media
                  section. API, command line (file analyse, file status) and the Image
                  and Document, Geospatial and Social and Media pages.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Live:     GLEIF, Crossref, OpenAlex, ORCID, DEV and Nominatim answers
                            recorded from the services on 2026-12-24 and 2026-12-25;
                            Companies House answers 401 without a key; GDELT answered
                            only 429 and 503 to this environment
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 23 journeys (21 from Phases 1 to 8, 2 new), offline,
                            against a freshly started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.9.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   784 passed, 21 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test, 1 Tesseract test where Tesseract is not
                            installed), 84% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            apart from CVE-2026-137940 in Pillow (exempted, see below)
                  Frontend  77 passed; lint and types clean; 0 vulnerabilities
                  Browser   23 passed
                  Windows   780 passed, 25 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks); doctor 14 ok / 0 warnings /
                            0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51824017171)
KNOWN LIMITATIONS:
                  * Companies House and GDELT are built from their documentation and not
                    verified against the live services (no key; GDELT refused this
                    environment); both say so in the catalogue.
                  * RSS feeds are in Phase 11 and SEC EDGAR in Phase 12 (it requires a
                    declared contact address).
                  * HEIF/AVIF, legacy Office formats, RTF and archives are refused, not
                    read. On Windows the file worker has a timeout but no memory limit.
                  * CVE-2026-137940 (Pillow 13.0.0, a crash in ImageMath) has no fixed
                    release; OmniOSINT never calls ImageMath and parses images in the
                    isolated worker, and the CI audit exempts it until a fix is published
                    (RISK_REGISTER S-11).
                  * OpenAlex groups works by author with its own matching, which can
                    disagree with ORCID; the profile shows both, never merged.
                  * Map tiles are off until an administrator sets a tile server.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Uploads are size-limited, typed by content, stored encrypted and parsed
                  in a separate interpreter that has no network access path and is killed
                  on timeout; executables, macros' code, scripts and archives are never
                  run or unpacked; the PDF and Office parsers read structure only.
                  Embedded names and authors never become entities, so a file cannot
                  plant an identity. Registry identifiers are accepted only with valid
                  check digits. Contact details (ORCID e-mail and addresses, sole
                  proprietors' addresses) are dropped before storage; officers are never
                  looked up; usernames are checked only through official APIs. Place
                  lookups are cached and audited; tiles reach only an administrator's
                  HTTPS server, which is added to the security policy. Details in
                  SECURITY.md, PRIVACY.md and RISK_REGISTER (S-05, S-11, S-18, S-19).
NEXT PHASE:       10 - AI investigation engine: the AI prepares and executes permitted
                  plans, every result links to evidence, unsupported claims are flagged,
                  tool permissions are enforced, and local-only mode sends nothing to a
                  cloud model.
```

## [0.8.0] - Unreleased - Phase 8: network topology and cloud infrastructure

### Added

* **Network contexts** (`net/context.py`, ADR-040): an address that is not
  globally routable, a prefix of such addresses, and every device is keyed
  with the scope it was observed in (`10.0.0.1@scope:<id>`); public addresses
  never are. Zones (the public Internet, each internal network, unplaced)
  follow from the key. Entity resolution matches device identifiers only
  inside one network and refuses any merge between a public asset and an
  internal one.
* **Nmap adapter** (ADR-041): host discovery (`-sn`) and TCP connect scans
  (`-sT`, optional `-sV`) with the Nmap the user installed, found on the PATH
  or at `discovery.nmap_path` and never installed; a fixed argument list with
  no shell; limits on rate, host timeout, addresses and ports; XML read with
  defusedxml. Status "not installed" when Nmap is missing.
* **SNMP adapter**: an in-house SNMPv2c GETBULK client (`net/snmp.py`) walking
  fixed system, interface, address, route and LLDP-MIB tables; the community
  comes from the secret store and is never kept with results; sysContact is
  never read. Devices, interfaces, addresses, segments and LLDP neighbours are
  recorded as evidence.
* **Port-scoped approval**: each job declares the ports it contacts and the
  scope manager checks them one by one; `provider_options` reach an adapter
  only for options its capability declares (`{"ports": [22, 80]}` for
  `nmap.ports`).
* **Imports** (`topology/imports.py`): lldpd JSON, Nmap XML and Cisco
  `show cdp|lldp neighbors detail` text, into a discovery scope's network, as
  encrypted evidence; Nmap hosts outside the scope are dropped with a warning;
  Cisco text is marked not checked against a live device.
* **Inventory and topology** (`topology/service.py`, ADR-042): devices, hosts
  with the latest scan's ports, segments and scans per network; a topology of
  reported, non-inferred edges with status observed, supported or verified,
  grouped into zones; an investigation's infrastructure.
* **Cloud range attribution** (ADR-043): keyless adapters for the ranges AWS,
  Google Cloud, Oracle Cloud, Cloudflare, Fastly and DigitalOcean publish,
  recorded as "in a range published by" the operator, never a customer; a
  "Cloud and CDN ranges" and a "Network discovery" section on address profiles.
* **API** (`/api/v1/topology/...`): networks, a network's inventory and
  topology, an investigation's topology, and binary imports
  (`application/octet-stream`). **Command line**: `omniosint topology import |
  networks | inventory`.
* **Interface**: the Network Topology page (`/network-topology`): a network or
  investigation chooser, a map with each zone drawn as a box (Cytoscape.js,
  loaded on demand) and a table of the same links, the inventory, and an
  import form. "Not installed" status on Integrations.
* **Discovery test lab** (`scripts/dev/discovery-lab.sh`): network namespaces
  with real snmpd and lldpd, where the Nmap, SNMP and LLDP fixtures were
  recorded.
* **Tests**: `tests/unit/test_phase8_cloud.py`, `test_phase8_discovery.py`
  (a UDP stand-in SNMP agent replaying the recorded walk, a stand-in Nmap that
  prints recorded XML, XML entity bombs), `tests/integration/test_topology_api.py`,
  interface tests and a browser journey.

### Changed

* Network Topology and Cloud and digital infrastructure are partial (Phase 8).
* The origin guard accepts `application/octet-stream` on the network import
  path only; the body size limit and origin guard match parameterised paths.
* Catalogue: Nmap and SNMP are available; the LLDP/CDP entry is replaced by
  the import feature; ARP scanning, netdiscover, traceroute, tshark and Zeek
  moved to Phase 12. New dependency: defusedxml.

### Phase 8 report

```
PHASE:            8 - Network topology and cloud infrastructure
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 8).
FILES CREATED:    34 files:
                    src/omniosint/  net/context.py, net/snmp.py,
                                    providers/ nmap.py, snmp.py, cloud.py,
                                    topology/ __init__.py, devices.py, imports.py,
                                              service.py, snmp_mib.py,
                                    api/routers/v1/topology.py,
                                    cli/topology_commands.py
                    frontend/src/   api/topology.ts, components/graph/TopologyCanvas.tsx,
                                    pages/topology/ TopologyPage.tsx, topology.test.tsx
                    tests/          unit/test_phase8_cloud.py, unit/test_phase8_discovery.py,
                                    integration/test_topology_api.py,
                                    fixtures/network/ (7: Nmap, SNMP and lldpd output
                                    recorded in the lab; Cisco text from Cisco's
                                    documented layout), fixtures/providers/cloud_* (6)
                    scripts/dev/discovery-lab.sh; docs/images/network-topology.png
FILES MODIFIED:   67 files: collection planner, executor and queue (ports per job,
                  capability-declared options), evidence entities and sources (network
                  context), relation registry and entity resolution (no merge across
                  zones), indicator types, address profile (cloud and discovery
                  sections), provider base, catalogue and registry, configuration
                  (discovery settings), feature registry, doctor, API app and middleware
                  (binary import path), schemas, main command; frontend client (binary
                  uploads), types, generated contract, router, navigation, graph shapes,
                  integration statuses, fixtures, tests and browser journeys; test
                  helpers (a cross-platform stand-in for Nmap); providers.yaml,
                  settings.yaml, the fixture recorder, pyproject and both locks
                  (defusedxml); version 0.8.0 across the Python package, web interface
                  and desktop shell; README, CHANGELOG, ARCHITECTURE (ADR-040 to
                  ADR-043), DATABASE_SCHEMA, SECURITY, PRIVACY, RISK_REGISTER (S-04,
                  S-16, S-17), ROADMAP, FEATURE_INVENTORY, DEPENDENCIES, PROVIDERS,
                  API_REFERENCE and the guides.
FEATURES IMPLEMENTED:
                  Network contexts: private addresses, their prefixes and every device
                  keyed by the scope they were seen in; public addresses never; zones
                  for the Internet, each internal network and unplaced addresses; no
                  merge across zones or networks. Nmap host discovery and TCP connect
                  scans with the user's own Nmap (never installed), fixed arguments,
                  limits and defusedxml. Read-only SNMPv2c walks of system, interface,
                  address, route and LLDP tables with an in-house GETBULK client; the
                  community is never stored and sysContact never read. Port-scoped
                  scope checks and approval. Imports of lldpd JSON, Nmap XML and Cisco
                  CDP/LLDP text. Per-network inventory; a topology of reported,
                  non-inferred, observed or better edges in zones; an investigation's
                  infrastructure. Cloud range attribution for six operators. API,
                  command line (topology import, networks, inventory) and the Network
                  Topology page.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Lab:      Nmap 7, net-snmp snmpd and lldpd in Linux network namespaces
                            (scripts/dev/discovery-lab.sh); the recorded output is replayed
                            by a UDP stand-in SNMP agent and a stand-in Nmap
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 21 journeys (20 from Phases 1 to 7, 1 new), offline,
                            against a freshly started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.8.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   713 passed, 20 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test), 85% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                  Live      no new opt-in live tests; the six cloud range fixtures were
                            recorded from the operators' official files on 2026-12-17
                  Frontend  70 passed; lint and types clean; 0 vulnerabilities
                  Browser   21 passed
                  Windows   710 passed, 23 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks); doctor 14 ok / 0 warnings /
                            0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/51787009663)
KNOWN LIMITATIONS:
                  * SNMPv2c only: SNMPv3, ARP scanning, traceroute, packet capture
                    (tshark) and Zeek are in Phase 12, as are Azure's published ranges.
                  * The Cisco CDP/LLDP text parsers follow Cisco's documented output and
                    were not checked against a live device; their evidence says so.
                  * A neighbour table records what a device saw when it was exported,
                    not that a link is up now; one scan's absence of a host is not proof
                    it does not exist.
                  * A cloud range match names the operator, never the customer; no match
                    means only that the address is not in that operator's list.
                  * The topology is drawn up to 1,000 entities; an inventory reads up to
                    5,000 records per network and says when more exist.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Discovery is active: it needs an authorised scope that covers the
                  address and every port contacted, and an approval, checked at plan,
                  approval and run time and audited; offline mode disables it. Nmap is
                  the user's installation, run with fixed arguments and no shell; its
                  XML is parsed with defusedxml; the SNMP client only reads, and the
                  community never leaves the secret store except in requests to the
                  device. Imports are size-limited, parsed without executing anything,
                  stored encrypted, accepted only into a discovery scope by collection:run
                  and only with the scope attached to the case, and Nmap hosts outside
                  the scope are dropped. The binary import path is the only one that
                  accepts application/octet-stream, a type cross-site forms cannot send
                  without a preflight. Private addresses and devices are keyed by their
                  network, so nothing internal is merged with a public asset or another
                  network, and private addresses are never sent to a cloud range lookup.
                  Only reported, non-inferred links are drawn. Details in SECURITY.md,
                  PRIVACY.md and RISK_REGISTER (S-16, S-17).
NEXT PHASE:       9 - Social, organisation, image, document, geospatial, news and research
                  intelligence: every module on the common entities and evidence, no
                  unsupported identification claims, uploads parsed safely within limits.
```

## [0.7.0] - Unreleased - Phase 7: universal graph engine

### Added

* **Relationship graph store** (migration `0005_relationship_graph`):
  `relationships` (one reported edge per source, target and type; one analyst
  assertion per case), `relationship_evidence`, append-only
  `relationship_reviews` and `confidence_assessments`, `entity_candidates`
  and `graph_snapshots`. The upgrade creates edges for every related entity
  already recorded in stored evidence. The evidence service links each new
  observation's related entities to an edge and its evidence, in a fixed lock
  order so concurrent jobs cannot deadlock.
* **Relationship engine** (`graph_engine/`): a registry of relation types with
  labels, inverses and whether each is a provider's inference; status derived
  per reader from visible evidence (derived, candidate, observed, supported,
  needs review) or an analyst decision (verified, conflicting, rejected),
  counting independent sources by upstream lineage; verified only against
  evidence reviewed as verified (ADR-038). Phone lookups (provider 1.1) now
  report the range holder as a candidate `number_range_holder` edge.
* **Graph builder and queries**: neighbourhoods of a case or an entity to
  depth 3 and 1,000 entities, merged entities drawn as their survivor, edges
  derived from the identifiers (an address at its domain, a subdomain of its
  domain, a URL at its host), filters by status, type, relation, time,
  independent sources and simulated data; up to five shortest paths of up to
  six steps by bidirectional search.
* **Entity resolution**: candidates from identifier rules and analyst
  proposals; merges by an analyst with `entities:resolve`, a rationale and
  evidence (verified evidence for people and organisations), never on a name
  alone; reversible unmerge; all audited (ADR-039).
* **Confidence**: six dimensions, four computed with reasons and all six
  assessable by analysts, never blended; source reliability set by
  administrators with `sources:assess` (`PUT /api/v1/sources/{id}/reliability`).
* **Exports and snapshots**: JSON, GraphML and CSV (entities, relationships)
  with every status, source and evidence id, audited; PNG and SVG drawn in the
  browser; snapshots of a case's graph with its layout.
* **API** (`/api/v1/graph/...`): relation types, a case's graph, export,
  relationship detail, assertions, decisions, confidence, merge candidates and
  decisions, unmerge, snapshots, an entity's neighbourhood, paths. **Command
  line**: `omniosint graph show | export | path`.
* **Interface**: the investigation's Graph tab and the Relationship Graph page
  (`/graph`), drawn with Cytoscape.js (loaded on demand): a legend in which
  every status has its own line style, a table view, panels with each
  relationship's evidence, decisions and confidence, assertions, entity
  resolution, paths, snapshots and exports; **Relationship graph** on every
  profile.
* **Dashboard**: findings citing verified evidence, relationships marked for
  review and merge candidates awaiting a decision, as real counts.
* **Neo4j gate** (ADR-005): `scripts/dev/graph_benchmark.py` measured 10,000
  and 50,000 synthetic entities; every query stayed under 0.6 s, so no graph
  database (ADR-037).
* **Tests**: `tests/unit/test_graph_engine.py` (status, builder, paths,
  exports on an in-memory store), `tests/integration/test_graph_api.py`,
  `test_graph_migration.py`, interface tests and a browser journey.

### Changed

* Relationship Graph is partial (Phase 7); nine of the ten investigation tabs
  work. The client repeats list query parameters.
* The case export dialog's **Export** and the graph's **Export graph** are
  separate buttons.

### Phase 7 report

```
PHASE:            7 - Universal graph engine
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 7).
FILES CREATED:    29 files:
                    src/omniosint/graph_engine/ __init__.py, relations.py, edges.py,
                                                status.py, store.py, builder.py,
                                                confidence.py, resolution.py,
                                                export.py, service.py
                    src/omniosint/              database/models/graph.py,
                                                database/migrations/versions/
                                                0005_relationship_graph.py,
                                                api/schemas/graph.py,
                                                api/routers/v1/graph.py,
                                                cli/graph_commands.py
                    frontend/src/               api/graph.ts, lib/graph.ts,
                                                components/graph/GraphCanvas.tsx,
                                                pages/graph/ GraphPage.tsx,
                                                GraphView.tsx, GraphPanels.tsx,
                                                graph.test.tsx, test/cases.ts
                    tests/                      unit/test_graph_engine.py,
                                                integration/test_graph_api.py,
                                                integration/test_graph_migration.py
                    scripts/dev/graph_benchmark.py; docs/images/relationship-graph.png
                    and relationship-provenance.png
FILES MODIFIED:   53 files: evidence service (edges recorded with each observation),
                  phone provider (range holder as a candidate edge), permissions,
                  feature registry, dashboard router, models package, main command,
                  API router; frontend client (repeated list parameters), types,
                  generated contract, router (graph loaded on demand), navigation,
                  case and profile pages, fixtures, tests and browser journeys;
                  version 0.7.0 across the Python package, web interface and desktop
                  shell; README, CHANGELOG, ARCHITECTURE (ADR-037 to ADR-039),
                  DATABASE_SCHEMA, SECURITY, PRIVACY, RISK_REGISTER, ROADMAP,
                  FEATURE_INVENTORY, DEPENDENCIES and the guides.
FEATURES IMPLEMENTED:
                  Relationship store with evidence-linked edges and an upgrade that
                  turns every related entity already in stored evidence into an edge.
                  Registry of relation types (labels, inverses, provider inferences).
                  Status derived per reader from visible evidence: derived,
                  candidate, observed, supported (independent sources by lineage),
                  needs review; analyst decisions: verified (only against verified
                  evidence), conflicting, rejected. Graph builder for a case or an
                  entity (depth 3, 1,000 entities), structural derived edges, filters,
                  up to five shortest paths by bidirectional search. Entity
                  resolution by analysts with rationale and evidence, never on a name
                  alone, reversible and audited. Six confidence dimensions, never
                  blended; source reliability set by administrators. Exports (JSON,
                  GraphML, CSV with formula neutralising; PNG and SVG in the browser),
                  snapshots. API, command line (graph show, export, path), the Graph
                  tab, the Relationship Graph page and three dashboard counts.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Benchmark: scripts/dev/graph_benchmark.py on PostgreSQL 16 with
                            10,000 and 50,000 synthetic entities (ADR-037)
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 20 journeys (19 from Phases 1 to 6, 1 new), offline,
                            against a freshly started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.7.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   671 passed, 20 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test), 85% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                  Benchmark 10,000 entities / 39,990 relationships: depth 1 69 ms, depth 2
                            460 ms, paths 77 ms (medians); 50,000 / 199,991: 88 ms,
                            530 ms, 174 ms. No graph database needed.
                  Live      no new live tests: the graph engine sends nothing to any
                            provider
                  Frontend  66 passed; lint and types clean; 0 vulnerabilities
                  Browser   20 passed
                  Windows   668 passed, 23 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks); doctor 14 ok / 0 warnings /
                            0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/50109488217)
KNOWN LIMITATIONS:
                  * A graph draws up to 1,000 entities and three steps at a time; paths
                    are limited to six steps and five results. Map views of results
                    arrive in Phase 9.
                  * Merge candidates come only from identifier rules that hold by
                    construction and from analyst proposals; there is no fuzzy
                    matching of people or organisations (by design: no merge on a
                    name alone).
                  * Snapshots keep the graph as it was drawn; they are not re-checked
                    when evidence is later rejected or purged; each shows when it was
                    taken.
                  * Graph exports in PNG and SVG are drawn in the browser and are not
                    audited server-side; JSON, GraphML and CSV exports are.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Every relationship cites its evidence, and a reader sees an edge
                  only through evidence or cases they may read; status is derived
                  from that visible evidence, so nothing hidden raises a status.
                  Candidate and inferred edges never look confirmed (separate line
                  style and label), simulated evidence is marked [SIM] and is off by
                  default, and verified needs an analyst and verified evidence.
                  Merges need entities:resolve, a rationale and evidence, never rest
                  on a name, username, avatar or location alone, are reversible and
                  audited; source reliability needs sources:assess. Exports are
                  audited and CSV cells that start formulas are neutralised. Nothing
                  in the graph is sent outside the machine. Details in SECURITY.md,
                  PRIVACY.md and docs/ARCHITECTURE.md (ADR-037 to ADR-039).
NEXT PHASE:       8 - Network topology and cloud infrastructure.
```

## [0.6.0] - Unreleased - Phase 6: threat, vulnerability and software intelligence

### Added

* **Twelve threat and vulnerability adapters** (`providers/`):
  * Vulnerability sources, keyless, run against the live services and tested
    on recorded answers: `nvd` (CVE record, CVSS scores and vectors, affected
    CPE ranges, references), `cisa_kev` (known exploited listing, dates,
    required action; absence reads "not listed"), `epss` (probability and
    percentile, "not a severity"), `cwe` (the weaknesses NVD assigns, named
    from MITRE's CWE API; NVD's placeholders reported, not looked up) and `osv`
    (a vulnerability's affected packages, following up to three aliases such
    as GHSA; a package version's vulnerabilities; an SBOM batch check).
  * Threat services, each writing one `threat.verdict` with its own status and
    summary (`providers/threat.py`): `otx` (keyless, verified live; an
    allowlist entry is benign, a popularity note is only context),
    `virustotal`, `abuseipdb`, `greynoise` (keyless Community API, its "not
    observed" answer checked live), `urlhaus`, `threatfox` and `malwarebazaar`
    (one abuse.ch Auth-Key for the three). The keyed ones were built from the
    documentation and are labelled "Not verified live".
  * `Capability.options`: the options a capability accepts; the planner passes
    a real adapter only those (OSV's SBOM batch takes `purls`).
* **Threat Intelligence, Vulnerability Intelligence and Software and Supply
  Chain** sections and modules (`intelligence/threat.py`,
  `vulnerability.py`, `software.py`): verdicts side by side with a derived
  count and no combined score; a CVE's record, scores, exploitation,
  probability, weaknesses, products and packages, references, products
  observed (labelled not verified) and findings, each statement citing its
  source; a package's OSV vulnerabilities; an SBOM's components, licences,
  direct dependencies, dependency map and newest OSV check.
* **SBOM import** (`software/sbom.py`): CycloneDX 1.2 to 1.6 and SPDX 2.2 and
  2.3 in JSON, stored encrypted as evidence (a `document` keyed by SHA-256,
  with `software.sbom` and `software.component` observations), audited, and
  optionally checked against OSV by an ordinary collection request.
  `POST /api/v1/software/sboms` (the file as the body; `collection:run`),
  `GET /api/v1/software/sboms`, `omniosint sbom import`, and the SBOMs panel,
  which says what is sent and why a check was not queued.
  `server.max_upload_bytes` (20 MB) limits file bodies on the upload path.
* **Finding kinds** (migration `0004`): `general`, `product_observed` and
  `vulnerability_verified`, with the vulnerability identifier. Product observed
  needs real evidence; vulnerability verified needs evidence reviewed as
  verified; the last basis cannot be uncited; a finding whose basis was
  withdrawn carries `kind_warning`. The finding dialog and list show the kind.
* **Tests**: recordings for NVD, KEV, EPSS, CWE, OSV, OTX and GreyNoise;
  documented answers for the six keyed threat services; SBOM parser tests;
  the pipeline, profiles, SBOM import (API and command line) and finding
  rules (`tests/integration/test_phase6_api.py`); opt-in live tests
  (`tests/live/test_live_phase6.py`); interface tests; two browser journeys.

### Changed

* Ten catalogue entries planned for Phase 6 moved to the phases of the
  modules they serve: Spamhaus, urlscan.io, Have I Been Pwned and EmailRep to
  11; GitHub Advisories, package registries, Gitleaks and TruffleHog to 12;
  MISP and OpenCTI to 13.
* A plan in which nothing can run says when offline mode is the reason.
* The profile command reads a 64-character hash as a document with
  `--type document`.
* Threat, Vulnerability and Software and Supply Chain are partial (Phase 6);
  Geospatial Intelligence is the planned-section example in the tests.

### Phase 6 report

```
PHASE:            6 - Threat, vulnerability and software intelligence
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 6).
                  The six keyed threat adapters await live verification with real keys.
FILES CREATED:    35 files:
                    src/omniosint/providers/    nvd.py, kev.py, epss.py, cwe.py, osv.py,
                                                otx.py, virustotal.py, reputation.py
                                                (AbuseIPDB, GreyNoise), abusech.py
                                                (URLhaus, ThreatFox, MalwareBazaar),
                                                threat.py
                    src/omniosint/intelligence/ threat.py, vulnerability.py, software.py
                    src/omniosint/software/     __init__.py, sbom.py
                    src/omniosint/              api/routers/v1/software.py,
                                                cli/software_commands.py,
                                                database/migrations/versions/
                                                0004_finding_kinds.py
                    tests/                      unit/test_phase6_providers.py,
                                                unit/test_sbom.py,
                                                integration/test_phase6_api.py,
                                                live/test_live_phase6.py,
                                                fixtures/providers/ (14 recordings: NVD,
                                                KEV, EPSS, CWE, OSV, OTX, GreyNoise)
FILES MODIFIED:   74 files: provider base (capability options), registry, planner
                  (offline-mode reason), collection service, evidence sources, modules,
                  profile builder, feature registry, configuration (upload limit),
                  middleware, case models, views and work (finding kinds), case and
                  investigation routers and schemas, profile and main commands, test
                  helpers and existing tests, record script; frontend client, types,
                  generated contract, router, navigation, case and intelligence
                  libraries, case overview, intelligence and profile pages, fixtures,
                  tests and browser journeys; providers and settings configuration;
                  version 0.6.0 across the Python package, web interface and desktop
                  shell; README, CHANGELOG, SECURITY, PRIVACY and the guides.
FEATURES IMPLEMENTED:
                  NVD, CISA KEV, EPSS, CWE and OSV (keyless); OTX and GreyNoise
                  Community (keyless); VirusTotal, AbuseIPDB, URLhaus, ThreatFox and
                  MalwareBazaar (keyed; one abuse.ch key for the last three). IOC
                  enrichment for addresses, domains, URLs and file hashes, one verdict
                  per source shown side by side with no combined score. Vulnerability
                  profiles: record, CVSS, known exploitation, exploit probability,
                  weaknesses, affected products and packages, references, every
                  statement linked to its source. Package lookups in OSV. SBOM
                  ingestion (CycloneDX 1.2 to 1.6, SPDX 2.2 and 2.3, JSON): components,
                  licences, direct dependencies, dependency map, optional OSV check.
                  Finding kinds that keep "product observed" apart from "vulnerability
                  verified", with evidence rules for each.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Live:     tests/live (opt-in): NVD, KEV, EPSS, CWE, OSV, OTX and
                            GreyNoise against the live services; the keyed services
                            skipped (no keys)
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 19 journeys (17 from Phases 1 to 5, 2 new), offline,
                            against a freshly started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.6.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   643 passed, 20 skipped (19 opt-in live tests, 1 Windows-only
                            DPAPI test), 85% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                  Live      NVD, KEV, EPSS, CWE, OSV, OTX and GreyNoise (keyless "not
                            observed" answer) passed; VirusTotal, AbuseIPDB, URLhaus,
                            ThreatFox and MalwareBazaar not run (no keys)
                  Frontend  58 passed; lint and types clean; 0 vulnerabilities
                  Browser   19 passed
                  Windows   640 passed, 23 skipped (opt-in live tests, Redis not
                            configured, POSIX-only checks); doctor 14 ok / 0 warnings /
                            0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/50017514229)
KNOWN LIMITATIONS:
                  * VirusTotal, AbuseIPDB, URLhaus, ThreatFox and MalwareBazaar were built
                    from their documentation and tested on answers constructed in the
                    documented shapes; they are labelled "Not verified live". GreyNoise
                    has only its keyless "not observed" answer checked live; its
                    answers for observed addresses and with a key are documented, not
                    recorded.
                  * The KEV and OTX recordings are trimmed to keep the repository small
                    (each says so).
                  * SBOMs are read in JSON only (no CycloneDX XML or SPDX tag-value).
                    Package registry metadata and secret scanning are Phase 12.
                  * Threat verdicts are not combined into a score; ranking needs the
                    analyst. A product being observed never makes a vulnerability
                    verified; that needs evidence reviewed as verified.
                  * Ten catalogue entries planned for Phase 6 moved: Spamhaus,
                    urlscan.io, Have I Been Pwned and EmailRep to 11; GitHub
                    Advisories, package registries, Gitleaks and TruffleHog to 12;
                    MISP and OpenCTI to 13.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Every threat source is used for lookups only: nothing is submitted,
                  uploaded, downloaded or executed, and no sample leaves the machine
                  (MalwareBazaar is queried by hash; samples are never fetched). Keys
                  go in headers, are set by administrators, kept in the protected
                  secret store and never returned, logged, audited or stored with
                  evidence. SBOMs are stored encrypted as evidence, parsed as JSON only
                  with size and component limits, and their import is audited; only
                  package identifiers and versions are sent to OSV (the check can be
                  turned off at import). Offline mode stops every request. Each
                  statement cites its source, and findings keep "product observed"
                  apart from "vulnerability verified". Details in SECURITY.md,
                  PRIVACY.md and docs/ARCHITECTURE.md (ADR-034 to ADR-036).
NEXT PHASE:       7 - Universal graph engine.
```

During the phase, the live runs found that OSV records reached by CVE carried no
packages (aliases such as GHSA are now followed), that OTX lists popular domains
in a validation block that is not an allowlist (only allowlist entries now read
as benign), that small EPSS probabilities were rounded to 100% (now shown to five
decimals) and that NVD names placeholder weaknesses such as NVD-CWE-noinfo (now
reported rather than looked up). Running the command line offline found a vague
message when nothing could run (it now names offline mode). Updating the tests
found that two of them used Threat Intelligence as their example of a planned
section. Each was fixed.

## [0.5.0] - Unreleased - Phase 5: internet asset providers

### Added

* **Seven internet asset adapters** (`providers/`), normalised into one shape
  (`providers/assets.py`: `asset.host`, `asset.service`, plus `asset.event`,
  `asset.subdomains`, `asset.search`):
  * `shodan_internetdb`: Shodan's keyless weekly summary (ports, host names,
    CPE identifiers, tags, vulnerability identifiers). Verified live, tested on
    recorded answers.
  * `shodan`: host banners, every kept banner (history), and a domain's
    subdomains and DNS records (1 query credit per page); plan and credits
    from `/api-info`.
  * `censys`: Censys Platform host records (services, software, certificate,
    network, names) and 30-day event history; credit balance; optional
    organisation ID.
  * `fofa`, `zoomeye`: services from `ip=` and `domain=` searches; ZoomEye
    points from its account endpoint.
  * `netlas`: IPv4 host summaries (ports with transport and protocol,
    software, names, network).
  * `onyphe`: 30-day summaries of an address or a domain.

  The six keyed adapters were built from each provider's documentation; they
  are marked `verified_live: false` and labelled "Not verified live". Keys
  taken in URLs (Shodan, FOFA) are removed from every URL kept with the
  evidence. A provider's error reason is kept in the job's error.
* **Internet exposure module** (`intelligence/exposure.py`) in the Internet
  Asset Intelligence section: for an address, the ports at a glance, a
  port-by-port comparison of providers counting only independent sources
  (catalogue `upstream`), services per provider, network and location per
  provider, names and certificates linked to the address, vulnerability
  identifiers as the providers' unverified reports, and history (older
  banners, recorded events, ports no longer listed); for a domain, the hosts
  and services found under it and Shodan's subdomains and DNS records.
* **Modules share entity types**: each module chooses its sources by
  catalogue category; `GET /intelligence/profiles/{id}` and
  `GET /intelligence/profiles` take `module`; `omniosint profile --module`.
* **Provider keys**: `PUT` and `DELETE /providers/{id}/credentials/{name}`
  (`system:manage`, audited without the value); credential status and help in
  the adapter list; the circuit breaker is reset when a key changes. The
  Integrations page lets administrators store and remove keys (password
  field) and shows the last health check with the quota.
* **Dashboard**: provider calls and credits used today, and each provider's
  quota from its last health check (`provider_quotas`).
* **Tests**: answers constructed from documentation (`tests/documented.py`),
  unit tests for every adapter, the pipeline with approvals and the exposure
  profile (`tests/integration/test_exposure_api.py`), opt-in live tests
  (`tests/live/`, `live` marker), interface tests for the section and the
  keys, and two browser journeys.

### Changed

* Fourteen catalogue entries planned for Phase 5 but outside its scope moved
  to the phases of the modules they serve: SecurityTrails and WhoisXML API to
  11; DNSDumpster, ViewDNS, DNSlytics, RapidDNS (excluded), BuiltWith and
  Wappalyzer to 8; urlscan.io, Have I Been Pwned and EmailRep to 6; IPinfo,
  MaxMind GeoLite and the carrier lookup to 9.
* Internet Asset Intelligence is partial (Phase 5); the Integrations, Identity
  and Infrastructure texts describe what exists now.
* Module sources in the API carry `verified_live` and their cost; lookups
  with a cost show it and say they wait for approval.

### Phase 5 report

```
PHASE:            5 - Internet asset providers
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 5).
                  The six keyed adapters await live verification with real accounts.
FILES CREATED:    17 files:
                    src/omniosint/providers/   assets.py, internetdb.py, shodan.py, censys.py,
                                               fofa.py, zoomeye.py, netlas.py, onyphe.py
                    src/omniosint/intelligence/ exposure.py
                    tests/                     documented.py, unit/test_phase5_providers.py,
                                               integration/test_exposure_api.py,
                                               live/test_live_providers.py (+ __init__),
                                               fixtures/providers/internetdb_*.json (2)
                    frontend/src/pages/        integrations.test.tsx
FILES MODIFIED:   67 files: adapter metadata (credential help), circuit breaker, registry,
                  catalogue (7 entries available, 14 moved to later phases), modules
                  (source categories, exposure module), profile builder (module choice),
                  provider, intelligence and dashboard routers and schemas, feature
                  registry, profile command, test helpers and existing tests, record
                  script; frontend client, types, generated contract, router, navigation,
                  intelligence, profile, integrations and dashboard pages, fixtures, tests
                  and browser journeys; dependency pins (Vite, cross-spawn, minimatch,
                  filelock); version 0.5.0 across the Python package, web interface and
                  desktop shell; README, CHANGELOG, SECURITY, PRIVACY and the guides.
FEATURES IMPLEMENTED:
                  Shodan, Censys, FOFA, ZoomEye, Netlas and ONYPHE, plus the keyless
                  Shodan InternetDB; key configuration (administrators, secret store,
                  audited without values); health checks with quota where documented;
                  normalisation into one asset shape; provider comparison port by port
                  counting independent sources; asset relationships (names, certificates,
                  autonomous system, reported vulnerability identifiers, as candidates);
                  historical observations (Shodan banners, Censys events); the Internet
                  Asset Intelligence section; provider usage and quota on the dashboard.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Live:     tests/live (opt-in): InternetDB against the live service; the
                            keyed providers skipped (no keys)
                  Frontend: eslint, tsc, vitest, production build, npm audit (web interface
                            and desktop shell)
                  Browser:  Playwright, 17 journeys (15 from Phases 1 to 4, 2 new), offline,
                            against a freshly started instance with its worker
                  Desktop:  cargo test on Linux and Windows in CI; the CI desktop job builds
                            the 0.5.0 installer
                  Windows:  the CI windows job on Windows Server 2025 (install, start, health,
                            stop, backup, restore, doctor, pytest, uninstall)
TEST RESULTS:     Backend   598 passed, 8 skipped (7 opt-in live tests, 1 Windows-only DPAPI
                            test), 85% coverage of lines and branches including
                            subprocesses; lint and types clean; no known vulnerabilities
                            after updating filelock (development tools)
                  Live      InternetDB passed; Shodan, Censys, FOFA, ZoomEye, Netlas and
                            ONYPHE not run (no accounts)
                  Frontend  54 passed; lint and types clean; 0 vulnerabilities after
                            updating Vite, cross-spawn and minimatch
                  Browser   17 passed
                  Windows   595 passed, 11 skipped (Redis not configured, POSIX-only checks,
                            opt-in live tests); doctor 14 ok / 0 warnings / 0 failures
                  CI        all five jobs passed on the code this report describes (this
                            commit changes only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/49997940910)
KNOWN LIMITATIONS:
                  * Shodan, Censys, FOFA, ZoomEye, Netlas and ONYPHE were built from their
                    documentation and tested on answers constructed in the documented
                    shapes; they have not been run against the live services and are
                    labelled "Not verified live". Their live tests need your keys.
                  * Documentation gaps: FOFA's pages need a browser (its official clients
                    were used instead); ZoomEye shows no search by ip or domain; Netlas
                    and ONYPHE do not name their quota fields (no quota is read); Censys
                    vulnerabilities and HTTP titles are not read.
                  * Lookups are by address and domain; free-form searches (a product
                    across the Internet) are not offered. Netlas covers IPv4 only.
                  * Vulnerability identifiers are the providers' unverified inferences;
                    ranking exposures by risk needs vulnerability intelligence (Phase 6).
                  * Fourteen catalogue entries that planning had put in Phase 5 are outside
                    its scope and moved: SecurityTrails and WhoisXML API to Phase 11;
                    DNSDumpster, ViewDNS, DNSlytics, RapidDNS (excluded), BuiltWith and
                    Wappalyzer to 8; urlscan.io, Have I Been Pwned and EmailRep to 6;
                    IPinfo, MaxMind GeoLite and the carrier lookup to 9.
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project has
                    no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Provider keys are set by administrators only, stored in the protected
                  secret store, never returned, logged or audited (the audit trail
                  records who changed which credential), and sent only to their
                  provider. Keys that Shodan and FOFA take in the URL are replaced in
                  every URL kept with the evidence; tests check that no key reaches
                  stored evidence or raw responses. Every lookup is passive: providers
                  answer from their own records and nothing is sent to the host.
                  Lookups that cost credits, or whose cost is not stated, wait for
                  approval, and usage is on the dashboard. Private and reserved
                  addresses are never sent. Provider inferences are labelled unverified.
                  Details in SECURITY.md, PRIVACY.md and docs/ARCHITECTURE.md (ADR-031 to
                  ADR-033).
NEXT PHASE:       6 - Threat, vulnerability and software intelligence: VirusTotal,
                  AbuseIPDB, GreyNoise, OTX, URLhaus, ThreatFox, MalwareBazaar, NVD,
                  CISA KEV, EPSS, CWE, OSV; SBOM ingestion and dependency mapping.
```

During the phase, the integration tests found that Shodan's history made a port
look open when its only banner was old (a port is now current only if Shodan
still lists it), and that the test cleanup kept the providers' stored health
from one test to the next. Reading the screenshots found raw cost codes on the
Integrations page. Updating the browser journeys found that the Phase 1 journey
used Internet Asset Intelligence as its example of a planned section. Each was
fixed.

## [0.4.0] - Unreleased - Phase 4: first intelligence modules

### Added

* **Six intelligence modules** (`intelligence/`): domain, IP address and
  autonomous system (Infrastructure Intelligence); email address, phone number
  and username (Identity Intelligence). A module declares what it accepts, its
  sources (the capabilities that accept its types) and its caveats, and builds
  a profile on request from the evidence the caller may read: sections of
  facts and tables, each fact citing its evidence, inferred statements labelled
  derived with their basis, simulated evidence left out and counted, and a
  coverage list of what each source collected and when. Modules store nothing.
* **14 provider adapters**, none needing a paid account, each run against its
  live service while written:
  * `dns`: records (A, AAAA, CNAME, MX, NS, TXT, SOA, CAA), reverse DNS, and
    email security (MX, SPF, DMARC with the organisational fallback, DKIM at
    known and configured selectors, MTA-STS, TLS reporting); system resolvers,
    chosen resolvers or DNS over HTTPS (`dns.*` settings).
  * `rdap`: domains (following the registrar referral), IP networks and
    autonomous systems through the IANA bootstrap; organisations, roles and
    abuse contacts kept, individuals left out.
  * `crtsh` and `certspotter`: certificate transparency (names, issuers,
    validity); Cert Spotter accepts an optional key.
  * `wayback`: first and latest capture from the Wayback Machine.
  * `ripestat`: routing and prefix, approximate location with its precision,
    autonomous system overview and announced prefixes.
  * `libphonenumber`: validity, formats, number type, range area and original
    range carrier, time zones, computed locally.
  * GitHub, GitLab, Codeberg, Hacker News, Keybase (with signed proofs),
    Bluesky and mastodon.social public profiles; GitHub and GitLab accept an
    optional token. Matches are recorded as candidates.
* **Adapter contract additions**: optional credentials, `uses_network`,
  `source_kind`, settings-aware construction, and `not_applicable`, which lets
  the planner skip a target a source cannot help with (private and reserved
  addresses and names, impossible usernames) before anything is sent.
* **Offline mode** (`collection.offline_mode`): every adapter that uses the
  network is disabled and says so in plans, module pages and Integrations.
* **Recorded provider answers**: `scripts/dev/record_fixtures.py` records real
  exchanges through the guarded client (individuals in registry answers
  replaced); `tests/replay.py` serves them back and fails on anything not
  recorded. 29 recordings.
* **HTTP API**: `GET /intelligence/modules`, `GET /intelligence/profiles`
  (`module`, `value`) and `GET /intelligence/profiles/{entity_id}`
  (`evidence:read`, with the case visibility rules).
* **Command line**: `omniosint profile INPUT [--type T] [--json]`.
* **Web interface**: the Identity Intelligence and Infrastructure Intelligence
  sections: lookup with a statement of what is sent where before collecting,
  module cards with their sources and status, recently seen entities, an
  offline-mode notice, and profile pages with caveats, evidence links, derived
  labels, coverage and "Collect again". The investigation Entities tab and
  evidence pages link to profiles.
* **Browser journeys** for Phase 4: a phone number collected offline and its
  profile with caveats and evidence; network sources off in offline mode.

### Changed

* Concurrent jobs lock shared raw responses and entities in one global order
  and retry deadlocks and serialisation failures (ADR-029); found by the Phase 4
  integration tests.
* Rate limiting honours `X-RateLimit-Reset`, and a 403 with an exhausted rate
  limit is treated as rate limiting; a provider's per-request read timeout can
  be longer than the client default (crt.sh).
* libphonenumber's range tables (about 100 MB in memory) load on the first phone
  lookup instead of in every process.
* An opted-out Mastodon account's profile details are not stored, not even in
  the raw answer.
* Identity and Infrastructure Intelligence are partial (Phase 4); the dashboard,
  Integrations page, API description and command line describe the integrated
  providers instead of saying none exists. Simulated entities are labelled in
  the module pages.
* `dnspython` is declared as a direct dependency.
* Tests run in offline mode by default.

### Phase 4 report

```
PHASE:            4 - First intelligence modules
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 4).
FILES CREATED:    54 files:
                    src/omniosint/intelligence/  __init__, modules, inference, profile
                    src/omniosint/providers/     common, dns, rdap, ct, wayback, ripestat,
                                                 phone, profiles
                    src/omniosint/api/           routers/v1/intelligence.py,
                                                 schemas/intelligence.py
                    src/omniosint/cli/           intel_commands.py
                    scripts/dev/                 record_fixtures.py
                    tests/                       replay.py, unit/test_phase4_providers.py,
                                                 integration/test_intelligence_api.py,
                                                 fixtures/providers/ (29 recordings)
                    frontend/src/                api/intelligence.ts, lib/intelligence.ts,
                                                 pages/intelligence/ (section and profile
                                                 pages, tests)
                    docs/images/                 domain-profile.png
FILES MODIFIED:   66 files: adapter contract, provider manager and registry, simulated
                  provider, guarded HTTP client, settings (offline mode, DNS), collection
                  planner, runtime and executor, evidence service, feature registry, API
                  application, CLI entry point and provider commands; dependencies
                  (dnspython declared); test configuration, helpers and existing tests;
                  frontend router, navigation, types, generated contract, dashboard,
                  integrations, evidence and case pages, fixtures, tests and browser
                  journeys; e2e runner; provider catalogue and default settings; version
                  0.4.0 across the Python package, web interface and desktop shell;
                  README, CHANGELOG, SECURITY, PRIVACY, the dashboard screenshot and every
                  guide in docs/.
FEATURES IMPLEMENTED:
                  Domain, IP (with autonomous systems), email, phone and username modules,
                  in that order, each with validation (classifier, plus per-source
                  applicability so non-public targets and impossible usernames are never
                  sent), public metadata collection from 14 providers that need no paid
                  account, source attribution (every profile fact cites its evidence;
                  inferred statements labelled derived) and structured results (profiles
                  with sections, tables, caveats and coverage) through the API, the
                  `profile` command and the web interface. Offline mode. Optional keys for
                  Cert Spotter, GitHub and GitLab. Recorded provider answers for tests.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit (runtime and development locks)
                  Frontend: eslint, tsc, vitest, production build, npm audit (web
                            interface and desktop shell)
                  Browser:  Playwright, 15 journeys (13 from Phases 1 to 3, 2 new) against
                            a freshly started instance with its worker, offline
                  Live:     every adapter against its live service while it was written,
                            and again with the final code: one target per module
                            (ripe.net, 193.0.11.51, AS3333, postmaster@ripe.net,
                            +31 20 535 4444, GitHub's own account), 16 jobs
                  Desktop:  cargo test of the control library on Linux and Windows in CI;
                            the CI desktop job builds the 0.4.0 installer
                  Windows:  the CI windows job on Windows Server 2025: install.bat,
                            start.bat, health-check.bat, readiness, stop.bat, backup.bat
                            and restore.bat, doctor, pytest on Windows (including DPAPI),
                            uninstall.bat
TEST RESULTS:     Backend   558 passed, 1 skipped (Windows-only DPAPI test) on Linux,
                            85% coverage of lines and branches including subprocesses;
                            lint and types clean; no known vulnerabilities
                  Frontend  51 passed; lint and types clean; 0 vulnerabilities
                  Browser   15 passed
                  Live      16 of 16 jobs succeeded; crt.sh needed a second attempt after
                            a timeout and Cert Spotter a third after two HTTP 504s, so
                            the retry path worked against the real services
                  Desktop   cargo test 6 passed on Linux and on Windows; installer
                            OmniOSINT_0.4.0_x64-setup.exe built
                  Windows   555 passed, 4 skipped (Redis not configured there, POSIX-only
                            checks) on Windows Server 2025; every lifecycle step of the CI
                            job passed; doctor 14 ok / 0 warnings / 0 failures with the
                            application running
                  CI        all five jobs passed on the code this report describes (the
                            report commit changes only the changelog); the Linux job ran
                            the same 558 tests
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/46270473929)
KNOWN LIMITATIONS:
                  * Each module covers what free public sources offer. Breach and
                    reputation data (email), internet-wide scan data (IP), passive DNS
                    and historical registration data (domain) need keyed providers
                    (Phase 5); more username platforms arrive in Phase 9.
                  * Carrier lookups for phone numbers are limited to libphonenumber's
                    original range allocation; nothing gives the current carrier.
                  * Username checks cover seven platforms with official public APIs, and
                    on Mastodon only the mastodon.social server.
                  * DKIM keys are found only at the selectors checked (common ones and
                    any configured); DNS cannot list a domain's selectors.
                  * crt.sh is often overloaded and Cert Spotter answers 504 for large
                    domains; such jobs fail or retry with the reason, they are not
                    read as "no certificates". The Wayback CDX interface was not
                    reachable from the build environment, so only the first and latest
                    capture are collected.
                  * DNS answers are not DNSSEC-validated by OmniOSINT.
                  * Raw registry answers are kept as received (encrypted) and can name
                    individuals where a registry publishes them; observations and
                    profiles leave individuals out.
                  * Recordings age: they are re-recorded when a service changes.
                  * Entering provider keys and seeing quotas in the interface arrive with
                    the keyed providers (Phase 5); until then `omniosint secrets set`.
                  * Profiles are computed on request; there is no history of how a
                    profile changed (Phase 11) and no confidence assessment (Phase 7).
                  * Backups are not encrypted (Phase 13). Windows is verified on Windows
                    Server 2025 in CI, not on a Windows 10 or 11 desktop. The project
                    has no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Investigation targets now leave the computer: each goes only to the
                  providers named in the plan the analyst runs, the module pages say what
                  is sent where before collecting, non-public addresses and names are
                  never sent, and offline mode turns off every provider that uses the
                  network. All requests use the guarded HTTP client (destination checks,
                  size and time limits). Optional keys live in the protected secret store,
                  are sent only to their provider and are never logged. Answers keep
                  their meaning: refusals, rate limits and overload fail with the reason
                  instead of reading as absence. Personal data is minimised: registry
                  individuals are left out of observations and profiles, an opted-out
                  Mastodon account is stored without its details, test recordings have
                  individuals replaced, and usernames are looked up only through official
                  profile APIs, as candidates. Profiles follow the case visibility rules.
                  Details in SECURITY.md, PRIVACY.md and docs/ARCHITECTURE.md (ADR-026 to
                  ADR-030).
NEXT PHASE:       5 - Internet asset providers: Shodan, Censys, FOFA, ZoomEye, Netlas,
                  ONYPHE, with key configuration, health, quota, normalisation, provider
                  comparison, asset relationships and historical observations.
```

During the phase, the integration tests found a deadlock between concurrent
jobs storing the same entities (fixed with a global lock order and a bounded
retry), facts citing the wrong evidence, a database constraint on source kinds,
and secret names that the store would refuse; each was fixed and tested.
Running the full suite under coverage showed that importing libphonenumber's
geocoder tables took minutes per command under a trace function and about
100 MB in every process; they now load on the first phone lookup. Reviewing the
documents against the code found that an opted-out Mastodon profile was still
stored in the raw answer (now withheld), that several texts in the interface,
API and command line still said no provider was integrated, and that simulated
entities were unlabelled in the new module pages; all were fixed. The browser
journeys found a locator that clicked the sidebar's "Reports and Evidence" link
instead of an evidence link.

## [0.3.0] - Unreleased - Phase 3: investigation management

### Added

* **Investigations** (`cases/`): every investigation is an independent case
  with a reference (`CASE-YYYY-NNNN`), title, description, objective, tags, an
  assigned analyst and a status (draft, planned, running, paused, awaiting
  review, completed, archived) with enforced transitions. Completed and
  archived cases are read-only until an owner reopens them. Cases are searched
  (title, reference, objective, description, tags, indicator values), filtered
  by status, tag and date, duplicated, compared, exported and deleted with a
  restore window (`cases.deleted_retention_days`, 30), after which the worker
  purges them while keeping their collection requests, evidence and audit trail.
* **Case access** (`cases/access.py`): members with owner, editor and viewer
  roles on top of the global permissions; `cases:read_all` for auditors and
  `cases:manage_all` for administrators; a case the caller cannot read answers
  "not found". Requests, jobs, evidence and entities that belong to a case are
  hidden from non-members on every global endpoint and in dashboard figures,
  and the result cache never serves one case's results to another.
* **Collection inside a case**: Universal Search, the API (`investigation_id`)
  and `omniosint investigate --case` collect for a case; requests and jobs carry
  it, its evidence is attached automatically (collected or reused), and its
  active work may use only the scopes attached to the case.
* **Indicators, findings, notes**: indicators per case (classified, unique per
  type and value); findings with severity and status that cite their evidence
  (a supported finding must cite some, and only evidence attached to the case);
  notes on the case, its indicators, evidence, findings and entities.
* **Evidence reviews** (`evidence/reviews.py`): append-only verification
  decisions (unverified, corroborated, verified, disputed) with a required
  rationale; the latest is the current status, wherever the evidence is used.
  Simulated evidence cannot be reviewed.
* **Views**: results (search, filters by observation, source, entity type and
  verification, sorting, pagination, CSV with formula cells neutralised),
  entities, timeline, collection tasks with every job, activity log from the
  audit trail, comparison of two cases, and a JSON export whose SHA-256 is sent
  in a header and recorded in the audit trail (raw responses only on request,
  and masked).
* **Database**: migration `0003_investigation_management` with nine tables
  (investigations, members, scopes, indicators, attached evidence, findings,
  finding evidence, notes, evidence reviews), the `investigation_case_number`
  sequence, append-only triggers on reviews, and case columns on collection
  requests, jobs and audit events.
* **HTTP API**: `/investigations` with cases, members, scopes, indicators,
  requests, evidence (with CSV), reviews, findings, notes, activity, timeline,
  entities, comparison and export; `POST /evidence/{id}/reviews`. New
  permissions: `cases:read|read_all|create|manage_all|delete`,
  `evidence:review`.
* **Command line**: `omniosint cases list|show|create|status|archive|reopen|
  duplicate|add-indicator|note|attach|member|remove-member|scope|activity|
  compare|export|delete|restore` (no longer a planned stub), and
  `investigate --case`.
* **Web interface**: the Investigations section (list with search and filters,
  creation, comparison) and the workspace with its ten tabs: Overview,
  Entities, Results (table and cards, column choice, CSV), Timeline, Evidence
  (provenance, integrity, raw response, verification, citing findings, notes),
  Notes, Tasks and Activity, with Graph and Reports marked planned. Universal
  Search can collect for a case; evidence pages show verification and the
  cases they are in, and attach evidence to a case. The dashboard shows
  investigation figures and shortcuts.
* **Browser journey** for Phase 3: an investigation created, collected for
  from Universal Search, its evidence cited by a finding and noted; searched,
  archived and reopened; and a viewer member who can read it but not change it
  and cannot see other investigations.

### Changed

* Raw responses are kept past `collection.raw_retention_days` while a live
  finding cites evidence derived from them (the retention the Phase 2
  documents promised for Phase 3).
* Analysts may create investigations and review evidence; auditors read every
  investigation; the viewer role reads the investigations it is a member of.
* The dashboard's investigation and recent-findings figures are real counts;
  verified findings and pending reviews remain listed as not yet available
  (Phase 7).
* eslint 10.15.0 and typescript-eslint 8.73.0, for a moderate advisory in
  minimatch (GHSA-g3hv-75wg-m249) that affected only the lint tools.

### Phase 3 report

```
PHASE:            3 - Investigation management
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 3).
FILES CREATED:    27 files:
                    src/omniosint/cases/        __init__, access, service, work, views
                    src/omniosint/evidence/     reviews.py
                    src/omniosint/database/     models/case.py, migration 0003
                    src/omniosint/api/          routers/v1/investigations.py,
                                                schemas/cases.py
                    src/omniosint/cli/          case_commands.py
                    tests/                      unit/test_cases.py,
                                                integration/test_investigations_api.py,
                                                integration/test_cases_cli.py
                    frontend/src/               api/cases.ts, lib/cases.ts, pages/cases/
                                                (list, layout, compare, six tab modules,
                                                tests)
                    docs/images/                investigation.png,
                                                investigation-results.png
FILES MODIFIED:   70 files: models (audit, collection, intel), permissions, settings,
                  audit service, collection planner, service and executor, evidence
                  and entity services, worker and housekeeping; API app, dependencies,
                  collection, evidence, dashboard and system routers and schemas;
                  feature registry; CLI entry point and collection commands; test
                  helpers and existing tests; frontend client, types, generated
                  contract, router, navigation, search, request, evidence and
                  dashboard pages, fixtures and tests; e2e journey; lint tool
                  versions; version 0.3.0 across the Python package, web interface
                  and desktop shell; README, CHANGELOG, SECURITY, PRIVACY and every
                  guide in docs/.
FEATURES IMPLEMENTED:
                  Cases; investigation workspaces; notes; findings; activity logs;
                  case status; scope management per case; case export. Around them:
                  case roles and isolation, collection inside a case, indicators,
                  evidence attachment, append-only evidence reviews, results, entity,
                  timeline and task views, search and filters, duplicate, compare,
                  archive, reopen, delete with a restore window and purge, raw
                  retention for cited evidence, API, CLI and web interface.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit
                  Frontend: eslint, tsc, vitest, production build, npm audit (whole
                            tree)
                  Browser:  Playwright, 13 journeys (10 from Phases 1 and 2, 3 new)
                            against a freshly started instance with its worker
                  Desktop:  cargo test of the control library on Linux, and on Windows
                            against the CI installation; the CI desktop job builds the
                            0.3.0 installer
                  Windows:  the CI windows job on Windows Server 2025: install.bat,
                            start.bat, health-check.bat, readiness, stop.bat, backup.bat
                            and restore.bat, doctor, pytest on Windows (including DPAPI),
                            uninstall.bat
TEST RESULTS:     Backend   515 passed, 1 skipped (Windows-only DPAPI test) on Linux,
                            86% line coverage including subprocesses; lint and types
                            clean; no known vulnerabilities in the pinned dependencies
                  Frontend  46 passed; lint and types clean; 0 vulnerabilities
                            (production and development dependencies)
                  Browser   13 passed
                  Desktop   6 passed on Linux and on Windows; clippy clean; installer built
                  Windows   512 passed, 4 skipped (Redis not configured there, POSIX-only
                            checks) on Windows Server 2025; every lifecycle step of the CI
                            job passed; doctor 14 ok / 0 warnings / 0 failures with the
                            application running
                  CI        all five jobs passed on the final code (this report changes
                            only the changelog)
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/46177904663)
KNOWN LIMITATIONS:
                  * No real provider is integrated: collection inside a case works end to
                    end only with the simulated provider. The first integrations arrive
                    in Phases 4 to 6.
                  * Two of the ten workspace tabs are planned: Graph (Phase 7) and
                    Reports (Phase 13); the result views lack the graph (Phase 7) and
                    map (Phase 9) views. A case's graph snapshot and reports, listed in
                    the brief's case information, arrive with those phases.
                  * Finding confidence is not assessed yet (Phase 7); finding statuses
                    are candidate, needs review, supported and rejected.
                  * Export is JSON only; PDF, HTML and STIX reports arrive in Phase 13.
                  * Deleting a case purges its own records, not the evidence or the raw
                    responses behind it (they follow their own retention) nor the audit
                    trail. Erasure by subject across evidence arrives in Phase 13.
                  * Administrators and auditors can read every investigation, by design,
                    for oversight; their reads are not audited one by one.
                  * Scopes carry no uploaded authorisation document yet (uploads arrive
                    in Phase 9).
                  * The scope manager still checks a target as given; resolved addresses
                    of a domain target must pass the scope once active capabilities that
                    contact anything exist (Phases 5 and 8).
                  * Backups are not encrypted (Phase 13).
                  * Windows is verified on Windows Server 2025 in CI, not on a Windows 10
                    or 11 desktop.
                  * The project has no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Investigations are need-to-know: case roles on top of the global
                  permissions, unreadable cases reported as not found, and case-owned
                  requests, jobs, evidence and entities hidden from non-members on every
                  global endpoint, dashboard figure and cache lookup, so a "cached" step
                  cannot reveal another case's lookups. Collection history cannot be
                  rewritten: collected evidence cannot be detached, reviews are
                  append-only by database trigger with reviewer and rationale, and
                  completed and archived cases are read-only. Exports leave raw responses
                  out unless asked and then mask them, are audited with the SHA-256 of the
                  bytes sent, and CSV cells are neutralised against formula injection.
                  Duplicating a case cannot carry over a scope that could not be
                  attached. Details in SECURITY.md and docs/ARCHITECTURE.md (ADR-021 to
                  ADR-025).
NEXT PHASE:       4 - First intelligence modules, in order: domain, IP, email, phone,
                  username; each on the shared foundation, with the caveats the brief
                  requires.
```

During the phase, running the browser journey and reading its screenshots found
plural errors ("1 indicators", "1 of the 1 pieces of evidence"), a role selector
cut to "Owne", IP addresses split across lines in the results table, truncated
filters and an unexplained empty verification panel on simulated evidence; all
were fixed. It also showed that one of the new checks could pass on the text
box's own content before a note was saved, and that several checks could pass on
the previous page while the next one was still rendering; the journey now waits
for the page it means. Reviewing the documents against the code found that the
promised raw-response retention for cited evidence had not been built, and that
a case duplicate could carry over a revoked scope; both were fixed.

## [0.2.0] - Unreleased - Phase 2: core intelligence foundation

### Added

* **Universal input classifier** (`indicators/`): 24 input types with
  validation and normalisation, using the Public Suffix List for domains and
  libphonenumber for phone numbers. Ambiguous input returns every reading with
  its strength and reason, never a guess. Defanged indicators are restored;
  credentials in URLs are removed from any input; invisible and direction
  characters are removed with a note; control characters are refused. Files
  are recognised from their first bytes, not their extension.
* **Provider framework** (`providers/`): the adapter contract (capabilities
  with accepted types, passive or active operation, cost, cache lifetime,
  limits), a registry that reports each source as available, not configured,
  disabled, planned or excluded, and a manager that applies a circuit
  breaker, a token-bucket rate limit (shared through Redis when configured),
  credentials from the secret store, timeouts, joining of identical calls and
  schema validation of every observation. Typed errors carry the provider's
  real reason and whether a retry can help.
* **Simulated provider**, off by default, to exercise the pipeline before real
  providers exist: it contacts nothing, generates data only in documentation
  ranges, is marked simulated by its registration, and can be told to fail
  (timeout, outage, rate limit, quota, refused credentials, malformed,
  partial, flaky, slow).
* **Outbound HTTP client** (`net/`): http and https only, no credentials in
  URLs, size and time limits, no proxy settings from the environment; every
  resolved address is checked against the special-use ranges (including IPv4
  carried inside IPv6) and the connection goes to the checked address, so DNS
  rebinding cannot redirect it; redirects are checked again.
* **Evidence store** (`evidence/`): append-only evidence rows (database
  triggers) linked to their entity, source, job, raw response and
  transformation history, with content and raw-response hashes and an
  integrity check; an entity registry (one row per type and canonical key,
  upserted safely under concurrency); a source registry with upstream lineage;
  raw responses stored once by SHA-256, compressed and encrypted with
  AES-256-GCM under a key in the secret store, with opaque file names and a
  retention period enforced by the worker.
* **Scope manager** (`scopes/`): recorded scopes of written authorisation
  (mode, who authorised it, reference, validity, targets and exclusions);
  checked when a plan is made, when a job is approved and immediately before
  it runs; revoked, never deleted.
* **Collection** (`collection/`): the planner (every source with its status and
  reason, cache reuse, cost, approval needs), a PostgreSQL job queue with
  leases, retries with backoff for retryable errors only, cancellation,
  approval, recovery of jobs whose worker was lost, and a job history; the
  worker runs the jobs.
* **Database**: migration `0002_intelligence_foundation` with 14 tables
  (evidence, entities, sources, raw objects, providers and usage, scopes and
  rules, collection requests, jobs, job events and results, search history,
  saved searches).
* **HTTP API**: `/search` (classify, types, history, saved searches),
  `/collection` (plan, requests, jobs and their actions), `/evidence`,
  `/entities`, `/sources`, `/scopes`, `/providers/adapters` and provider
  health checks. New permissions: `collection:read|run|approve`,
  `evidence:read|read_raw`, `scopes:read|manage`.
* **Command line**: `classify`, `search` and `investigate` (no longer planned
  stubs), `jobs list|show|approve|cancel|retry`, `evidence list|show`,
  `scopes list|create|revoke`; `providers list` shows the adapters and
  `providers test` runs their health checks.
* **Web interface**: Universal Search (classification, choice between
  readings, collection plan with options, run), collection history, request
  pages with job history and actions, evidence pages with provenance,
  integrity and the masked raw response, scope administration, adapters and
  health checks on the Integrations page, "Search for ..." in the command
  palette, and collection figures on the dashboard. Simulated data is labelled
  wherever it appears.
* **Backups** now include the raw responses (archive format 2), exported
  decrypted and encrypted again under the local key on restore;
  `--no-raw-responses` leaves them out. Phase 1 archives still restore.
* **Browser journey** for Phase 2 against a running worker: search, plan, run,
  evidence, a visible provider failure, and an active job that needs a scope
  and an approval.

### Changed

* Analysts may search, run collection and read evidence and scopes; auditors
  may read collection history, evidence and scopes. Approving active jobs,
  recording scopes and viewing raw responses unmasked stay with
  administrators.
* The dashboard counts collection requests, failed jobs, evidence and
  entities; simulated evidence is counted separately and only shown when there
  is some.
* The Phase 1 note that the sign-in throttle would move to Redis was
  corrected: OmniOSINT runs one API process, so the in-memory throttle already
  covers every attempt (SECURITY.md).
* A backup's partial archive is created readable only by its owner before
  anything is written to it.

### Phase 2 report

```
PHASE:            2 - Core intelligence foundation
STATUS:           Complete. Every acceptance criterion is met (docs/ROADMAP.md, Phase 2);
                  verified on Linux and, by the CI windows job, on Windows Server 2025.
FILES CREATED:    71 files, in summary:
                    src/omniosint/indicators/   classifier and parsers (14 files)
                    src/omniosint/providers/    contract, errors, registry, manager, rate
                                                limits, circuit breaker, simulated provider
                    src/omniosint/collection/   planner, queue, executor, runtime, service,
                                                input resolution
                    src/omniosint/evidence/     evidence, entities, sources, object store
                    src/omniosint/scopes/       rules, scope manager, service
                    src/omniosint/net/          address classification, guarded HTTP client
                    src/omniosint/database/     models (collection, intel, scope, search),
                                                migration 0002
                    src/omniosint/api/          search, collection, evidence and scope
                                                routers; schemas
                    src/omniosint/cli/          collection commands; core/filelock.py
                    tests/                      9 test modules (unit, integration, security)
                    frontend/                   search, request, evidence and scope pages,
                                                collection helpers, their tests
                    docs/images/                universal-search.png, collection-request.png
FILES MODIFIED:   76 files: API app, context, dependencies, dashboard and provider
                  routers; permissions; settings; secret store; paths; feature registry;
                  sign-in throttle notes; backup service and commands; CLI entry point
                  and provider commands; provider catalogue; worker and housekeeping;
                  seeds; test helpers and existing tests; frontend router, navigation,
                  palette, top bar, integrations and admin layout; e2e journey and its
                  runner; Python and npm lock files; version 0.2.0 across the Python
                  package, web interface and desktop shell; README, CHANGELOG, SECURITY,
                  PRIVACY and every guide in docs/.
FEATURES IMPLEMENTED:
                  Universal input classifier; indicator validation and normalisation;
                  provider base class and registry; normalisation; evidence manager;
                  source registry; rate limiter; cache; collection job system; scope
                  manager. Around them: guarded outbound HTTP, encrypted raw-response
                  store with retention, entity registry, simulated provider, API, CLI,
                  web interface, and backups that include raw responses.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle) with coverage,
                            pip-audit
                  Frontend: eslint, tsc, vitest, production build, npm audit
                  Browser:  Playwright, 10 journeys (6 from Phase 1, 4 new) against a
                            freshly started instance with its worker
                  Desktop:  cargo test of the control library on Linux, and on Windows
                            against the CI installation; the CI desktop job builds the
                            0.2.0 installer
                  Windows:  the CI windows job on Windows Server 2025: install.bat,
                            start.bat, health-check.bat, readiness, stop.bat, backup.bat
                            and restore.bat with the new archive format, doctor, pytest
                            on Windows (including DPAPI), uninstall.bat
TEST RESULTS:     Backend   501 passed, 1 skipped (Windows-only DPAPI test) on Linux,
                            86% line coverage including subprocesses; 498 passed,
                            4 skipped (Redis not configured there, POSIX-only checks)
                            on Windows; lint and types clean; no known vulnerabilities
                            in the pinned dependencies
                  Frontend  37 passed; lint and types clean; 0 runtime vulnerabilities
                  Browser   10 passed
                  Desktop   6 passed on Linux and on Windows; installer built
                  Windows   every step of the CI job passed; doctor 14 ok / 0 warnings
                            / 0 failures with the application running
                  CI        all five jobs passed on the final code
                            (https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/44351392905)
KNOWN LIMITATIONS:
                  * No real provider is integrated: collection works end to end only with
                    the simulated provider. The first integrations arrive in Phases 4 to 6.
                  * Scopes stand alone; they are attached to investigations in Phase 3.
                  * The scope manager checks a target as given. No active capability that
                    contacts anything exists yet; when one does (Phases 5 and 8), a domain
                    target's resolved addresses must pass the scope too.
                  * Raw-response masking works on field names in JSON; other content is
                    only shown unmasked, to holders of evidence:read_raw.
                  * Files are classified from the command line only (uploads: Phase 9);
                    questions are recognised but answered from Phase 10.
                  * Provider restriction in a plan is available in the API and CLI, not
                    yet in the web interface.
                  * Backups are not encrypted (Phase 13) and now also hold raw responses
                    in readable form, unless created with --no-raw-responses.
                  * Windows is verified on Windows Server 2025 in CI, not on a Windows 10
                    or 11 desktop.
                  * The project has no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Outbound requests cannot reach internal addresses (checked and pinned
                  per connection, IPv4 inside IPv6 included, redirects re-checked). No
                  active job can exist without a scope (database constraint); the scope is
                  checked three times and every active job is approved by a person, all
                  audited. Evidence is append-only and hashed; raw responses are encrypted
                  at rest and expire. Credential-like fields are masked in raw views;
                  unmasked views need a separate permission and are audited, and content
                  that cannot be masked is never shown as masked. Credentials typed into a
                  search are removed before storage. Simulated data cannot pass for real
                  data: its flag comes from the provider's registration and is shown
                  everywhere. Details in SECURITY.md.
NEXT PHASE:       3 - Investigation management: cases, workspaces, notes, findings,
                  activity log, case status, scope management (attaching the Phase 2
                  scopes to cases), case export.
```

During the phase, walking through the interface in a browser found a
truncated selector, acronyms written in lower case ("an ipv4 address"),
singular and plural mismatches, and an inaccurate notice on failed requests;
all were fixed. Writing the security notes found two real gaps, also fixed: a
masked raw view could show a non-JSON response in full, and 6to4 and Teredo
addresses leading to internal IPv4 addresses were treated as public.

## [0.1.0] - Unreleased - Phase 1: project foundation

### Added

* **Backend** (Python 3.12+, FastAPI, SQLAlchemy 2 on asyncpg, Alembic):
  layered settings with validation; structured JSON logging with credential
  redaction; one error envelope with stable codes; AES-256-GCM secret store
  with a DPAPI-protected master key on Windows; first-run setup protected by a
  one-time local token; Argon2id passwords; server-side sessions (cookie with
  CSRF token for browsers, bearer for the CLI and desktop); sign-in throttling
  and account lockout; role-based permissions with four built-in roles;
  append-only audit trail enforced by database triggers; user administration
  that never removes the last administrator; health checks; feature registry;
  provider catalogue (79 sources, all planned or excluded); dashboard built
  only from database records.
* **HTTP hardening**: loopback-only binding by default, Host allow-list
  (DNS-rebinding defence), origin and `Sec-Fetch-Site` checks, JSON-only
  request bodies, body size limit, strict Content-Security-Policy and other
  security headers, sanitised request ids.
* **Processes**: API and background worker started detached by one supervisor
  (`omniosint start|stop|restart|status`), graceful shutdown through a request
  file that works the same on Windows and Linux, heartbeats in the database.
* **Command line** (`omniosint`): `start`, `stop`, `restart`, `status`,
  `serve`, `worker`, `doctor`, `openapi`, `db check|wait|upgrade|current|bootstrap`,
  `admin create-user|list-users|reset-password|setup-token`,
  `secrets set|list|delete`, `config show|paths|validate|set|unset`,
  `backup create|list|verify|restore`, `providers list|test`. Commands for
  later phases exist only to say they are planned and exit with status 2.
* **Backup and restore**: zip archive with a PostgreSQL dump, user settings and
  checksums; atomic restore with an automatic safety backup.
* **Web interface** (React 19, TypeScript, Tailwind CSS 4, TanStack Query,
  React Router, Zustand, Radix UI, cmdk): first-run setup, sign-in, forced
  password change, application shell with the twenty sections of the brief,
  dashboard, provider catalogue, administration (users, roles, audit log,
  system status, my account), Ctrl+K command palette, dark and light themes,
  icon-rail sidebar on narrow windows.
* **Windows**: `install.bat` / `setup.ps1`, `start.bat`, `stop.bat`,
  `restart.bat`, `health-check.bat`, `update.bat`, `backup.bat`, `restore.bat`,
  `uninstall.bat`. Nothing is installed system-wide without consent.
* **Linux**: `scripts/linux/install.sh`; optional `docker-compose.yml` for
  PostgreSQL and Redis.
* **Desktop shell** (Tauri 2.12): starts, monitors and stops the backend and
  shows the interface; lifecycle in a separately tested Rust library.
* **CI** (`.github/workflows/ci.yml`): Linux lint, types, tests and dependency
  audits; browser tests; a Windows job that installs, starts, health-checks,
  backs up, restores, stops and uninstalls through the `.bat` scripts and runs
  the test suite on Windows; a Windows desktop build.
* **Documentation**: installation, user, administrator and developer guides,
  generated API reference and dependency inventory.

### Phase 1 report

```
PHASE:            1 - Project foundation
STATUS:           Complete. Verified on Linux, and on Windows (Windows Server 2025)
                  by the CI windows job; see "Windows verification" below.
FILES CREATED:    240 files, in summary:
                    src/omniosint/        80 files (api, auth, audit, backup, cli, core,
                                          database + migration 0001, providers, runtime,
                                          system, users, workers)
                    tests/                26 files (unit, integration, security, end_to_end)
                    frontend/             web interface, 29 component tests, Playwright journey
                    desktop/              backend-control library, Tauri app, status page, icons
                    scripts/              windows/ helpers, linux/install.sh, dev/ tools
                    *.bat, setup.ps1      Windows entry points
                    docs/                 INSTALLATION, USER_GUIDE, ADMIN_GUIDE,
                                          DEVELOPER_GUIDE, API_REFERENCE, DEPENDENCIES
                    .github/workflows/ci.yml, docker-compose.yml, .env.example,
                    requirements.txt, requirements-dev.txt, pyproject.toml, CHANGELOG.md
FILES MODIFIED:   README.md, SECURITY.md, .gitignore, docs/ARCHITECTURE.md,
                  docs/ROADMAP.md, docs/FEATURE_INVENTORY.md, docs/RISK_REGISTER.md
FEATURES IMPLEMENTED:
                  Repository structure; Python backend; React frontend; database
                  connectivity and migrations; configuration system; logging; error
                  handling; authentication and RBAC foundation; audit trail; health
                  checks; process lifecycle; CLI; backup/restore; Windows and Linux
                  scripts; basic desktop shell.
TESTS EXECUTED:   Backend:  ruff, ruff format, mypy --strict, pytest (unit, PostgreSQL
                            integration, security, process lifecycle), pip-audit
                  Frontend: eslint, tsc, vitest, production build, npm audit
                  Browser:  Playwright, 6 journeys against a freshly started instance
                  Desktop:  cargo test (incl. start/probe/stop of a real installation),
                            clippy -D warnings, cargo check for x86_64-pc-windows-gnu
                  Scripts:  shellcheck; fresh-clone install with scripts/linux/install.sh
                            followed by start, readiness, interface and stop;
                            static checks of the Windows scripts
                  Windows:  CI job on Windows Server 2025: install.bat (non-interactive,
                            creates role and database), start.bat, health-check.bat,
                            readiness over HTTP, stop.bat, no processes left, desktop
                            control library against the installation, backup.bat and
                            restore.bat, pytest on Windows (incl. DPAPI), uninstall.bat
TEST RESULTS:     Backend   287 passed, 1 skipped (Windows-only DPAPI test) on Linux,
                            85% line coverage including subprocesses; 284 passed,
                            4 skipped (Redis not configured, POSIX-only checks) on
                            Windows; lint and types clean; no known vulnerabilities
                            in the pinned dependencies
                  Frontend  29 passed; lint and types clean; 0 runtime vulnerabilities
                  Browser   6 passed
                  Desktop   6 passed; clippy clean; Windows type-check clean
                  Install   Linux: fresh clone installed in 80 s, doctor 12 ok /
                            1 warning (secret store on Linux uses file permissions,
                            not DPAPI) / 0 failures; started healthy, served the
                            interface, stopped with no processes left
                  Windows   every step of the CI job passed; doctor 14 ok / 0 warnings
                            / 0 failures with the application running
KNOWN LIMITATIONS:
                  * Windows is verified on Windows Server 2025 in CI, not on a Windows 10
                    or 11 desktop. The interactive prompts of install.bat (as opposed to
                    -NonInteractive) and the winget installs have not been run.
                  * The Tauri window has not been exercised by an automated test; its
                    control library is tested against a real installation and the CI
                    "desktop" job builds the installer.
                  * Backups are not encrypted (Phase 13).
                  * Restoring a backup also restores its audit trail; later entries survive
                    only in the automatic pre-restore backup.
                  * The sign-in throttle is per process and in memory.
                  * Redis is only health-checked; it is used from Phase 2.
                  * No provider integration and no intelligence module exists yet; the
                    interface marks those sections as planned.
                  * The project has no licence yet (owner decision).
SECURITY CONSIDERATIONS:
                  Loopback-only by default; Host, Origin and CSRF defences; no default
                  credentials; one-time setup token kept out of logs and URLs sent to the
                  server; Argon2id; hashed session tokens; append-only audit trail;
                  secrets encrypted at rest (DPAPI on Windows); strict CSP with no inline
                  scripts; hash-pinned dependencies; the desktop shell grants IPC only to
                  its bundled page. Details in SECURITY.md.
NEXT PHASE:       2 - Core intelligence foundation: input classifier, provider framework,
                  normalisation, evidence manager, source registry, rate limiter, cache,
                  job queue, scope manager.
```

### Windows verification

The CI `windows` job runs the lifecycle on Windows Server 2025 on every push
([passing run](https://github.com/meubaidkaleem-glitch/OmniOsint/actions/runs/44283837382)).
Its first runs found two Windows-only defects, both fixed:

* `install.bat -NonInteractive` waited for a typed password: `common.ps1`,
  dot-sourced into the caller's scope, reset a variable that had the same name
  as the caller's `-NonInteractive` switch. The run hung until GitHub's
  six-hour limit. Every CI job now has a time limit, and static tests guard
  against the collision and against unguarded prompts.
* `omniosint doctor` printed WSL's UTF-16 output as `D e f a u l t` and called
  Windows Server "Windows 11".

Two tests also assumed Linux timing: Windows reports a refused connection only
after about two seconds of retries.

## [0.0.0] - Phase 0: requirements and architecture

### Phase 0 report

```
PHASE:            0 - Requirements and architecture
STATUS:           Complete
FILES CREATED:    docs/ARCHITECTURE.md, docs/ROADMAP.md, docs/FEATURE_INVENTORY.md,
                  docs/DATABASE_SCHEMA.md, docs/PROVIDERS.md, docs/UI_NAVIGATION.md,
                  docs/RISK_REGISTER.md, config/providers.yaml, SECURITY.md,
                  PRIVACY.md, README.md, .gitignore, .gitattributes, .editorconfig
FILES MODIFIED:   none (empty repository)
FEATURES IMPLEMENTED:
                  Architecture with 17 decision records, roadmap and acceptance
                  criteria for fifteen phases, feature inventory, data model, provider
                  inventory of 79 sources and tools, security and privacy design,
                  navigation specification, risk register, dependency map.
TESTS EXECUTED:   Every provider documentation link fetched; broken or moved links
                  corrected; one provider without a reachable service excluded.
TEST RESULTS:     All catalogue links resolve except: GitHub-hosted pages (not
                  reachable from this build environment), crt.sh (timed out; the
                  service is often slow) and grep.app (rate-limited; excluded anyway
                  for lack of an official API).
KNOWN LIMITATIONS:
                  Provider access terms reflect public documentation at the time of
                  writing and are re-verified when each adapter is built.
SECURITY CONSIDERATIONS:
                  Threat model and controls in SECURITY.md; restricted operations of
                  brief section 17.2 are excluded by design.
NEXT PHASE:       1 - Project foundation.
```
