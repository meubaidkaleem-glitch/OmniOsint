# Release notes

## OmniOSINT 1.0.0

The first stable release: the fourteen phases of the development plan
(docs/ROADMAP.md) are complete. OmniOSINT runs on your own computer, listens
on that computer only, and keeps the evidence behind every statement it
shows.

### What it does

* **Universal search** classifies any indicator (domain, address, network,
  autonomous system, e-mail, phone number, username, URL, hash, CVE, package,
  file) and runs a collection plan through a job queue, a scope manager and an
  evidence store; passive by default, active steps only inside a recorded,
  authorised scope and after approval.
* **Investigations** with members and roles, indicators, evidence, findings
  that count as supported only while they cite evidence, notes, reviews,
  activity, comparison, export, deletion with a restore window.
* **Intelligence modules**: identity and infrastructure profiles, internet
  asset exposure compared across providers, threat reputation, vulnerabilities
  and software supply chain (CycloneDX and SPDX), network topology from
  authorised discovery or imported files, image and document analysis in an
  isolated parser, geospatial views, organisation, research, news and social
  sources.
* **Relationship graph** where every relationship links to its evidence and
  its status comes from that evidence; entity resolution that never merges on a
  name alone.
* **AI Investigation Center**: a local or cloud model plans, works with
  OmniOSINT's own permission-checked tools and writes a report whose findings
  are checked against cited evidence. Local-only by default; cloud use needs an
  administrator's key and the case owner's consent.
* **History and monitoring**: entity timelines, comparisons, watches with
  change alerts, lookalike-domain and feed watches, signed webhooks and e-mail,
  and opt-in system notifications from the browser (counts only) when new
  alerts open.
* **Workflows and analytics**: versioned pipelines of fixed stage types run by
  the worker as the user who started them; counts over what the reader may see.
* **Reports** in HTML, PDF, JSON, CSV and STIX 2.1 citing evidence by reference
  and hash; **encrypted backups**; audit log with filters and CSV export;
  configurable retention.
* **51 integrated providers**, 32 of them needing no account or key, and a
  catalogue of 93 sources with their access terms. A source without a key says
  "Not configured — API credentials required."; one not built says
  "Planned — integration not yet implemented."
* **Desktop shell** for Windows that starts, watches and stops the service,
  sits in the notification area and raises a notification if the service
  stops.

### Requirements

Windows 10 or 11 (64-bit) or Linux x86-64; Python 3.12 or 3.13; PostgreSQL 15
or later; Node.js 22.22 or later to build the web interface. Redis is optional.
See [INSTALLATION.md](INSTALLATION.md).

### Installing and upgrading

* New installation: `install.bat` (Windows) or the steps in INSTALLATION.md.
  The desktop installer (`OmniOSINT_1.0.0_x64-setup.exe`) is attached to the
  v1.0.0 release on GitHub with its `.sha256` file; it is built by the
  continuous integration desktop job from the tagged commit. It needs the
  program folder installed as above; it does not contain the service itself.
* From an earlier 0.x version: `update.bat`. It backs up first (sealed when
  `OMNIOSINT_BACKUP_PASSPHRASE` is set), then applies the database migrations.
  Every migration has been tested up, down and up again one step at a time, and
  backups made by every earlier version restore.

### Verified

Linux and Windows Server 2025 in continuous integration: the backend tests
(PostgreSQL, Redis, process lifecycle), the web interface tests, 27 browser
journeys against a running instance, install, start, health, backup,
restore, diagnostics and uninstall on Windows, and the desktop build. Python,
npm and Rust dependencies are audited. Performance was measured on 40,000
evidence records and 100,000 audit events (docs/DEVELOPER_GUIDE.md).

### Known limitations

* Windows is verified on Windows Server 2025 in CI, not on a Windows 10 or 11
  desktop. The desktop installer is not code-signed, so Windows SmartScreen
  warns before it runs.
* Live provider behaviour is verified only for the providers with recorded
  responses and opt-in live tests; a provider's terms or answers can change.
* Items deferred to after the first release are listed in
  docs/FEATURE_INVENTORY.md and docs/ROADMAP.md (among them custom roles, MISP
  and OpenCTI, SNMPv3, erasure of evidence by subject, report templates).
* The project has no licence yet; its owner decides.

### Security

Loopback only by default; Argon2id passwords, throttling and lockout; CSRF and
DNS-rebinding defences; strict content security policy; secrets under Windows
DPAPI; raw responses and reports encrypted at rest; append-only evidence,
reviews and audit trail. Details and the remaining risks: SECURITY.md,
PRIVACY.md and docs/RISK_REGISTER.md.
