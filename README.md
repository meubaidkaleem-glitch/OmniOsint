# OmniOSINT

An evidence-driven OSINT and intelligence investigation platform: collect from
lawful public and authorised sources, normalise everything into one entity and
relationship graph, keep the evidence behind every claim, and report it.

Windows 10/11 is the primary platform; Linux, including WSL2, is supported. It
runs on your own computer and listens on that computer only.

> **Project status: Phase 8 of 14 complete.** The platform foundation, the
> core intelligence pipeline, investigation management, the first
> intelligence modules, the internet asset providers, threat,
> vulnerability and software intelligence, and the relationship graph work: universal search
> classifies any indicator and runs a collection plan through a job queue, a
> scope manager and an evidence store; every investigation is a case with its
> own members, evidence and history; the **domain, IP, autonomous system,
> email, phone and username modules collect real public data** from 14
> providers that need no paid account; and **Internet Asset Intelligence**
> compares what Shodan, Shodan InternetDB, Censys, FOFA, ZoomEye, Netlas and
> ONYPHE recorded about an address or a domain. **Threat Intelligence** keeps
> each reputation service's own verdict (OTX, VirusTotal, AbuseIPDB, GreyNoise,
> URLhaus, ThreatFox, MalwareBazaar); **Vulnerability Intelligence** gathers a
> CVE's record, scores, known exploitation, exploitation probability,
> weaknesses and affected packages from NVD, CISA KEV, EPSS, CWE and OSV, each
> fact linked to its source; and **Software and Supply Chain** imports
> CycloneDX and SPDX SBOMs, maps their dependencies and checks their versions
> against OSV. Findings say whether a vulnerable product was *observed* or the
> vulnerability *verified*. The **Relationship Graph** joins everything in one
> graph: every relationship links to the evidence behind it, its status comes
> from that evidence (candidate, observed, supported by independent sources,
> or verified by an analyst), and candidates never look confirmed; duplicate
> records are merged only by an analyst, reversibly. **Network Topology**
> maps networks you are authorised to examine: Nmap (your installation) and
> read-only SNMP run only inside an approved scope, on the ports it permits,
> after approval, or you import lldpd, Nmap or Cisco CDP/LLDP output; private
> addresses and devices stay tied to their network and are never confused with
> public assets, and only links a source reported are drawn. Addresses in
> ranges published by six cloud and CDN operators are attributed to the
> operator, never to a customer. Keyed adapters built from documentation (six asset
> providers, six threat services) are labelled *not verified live* until
> checked with real keys. Unbuilt sections show *Planned — not yet
> implemented* with the phase that delivers each. See
> [docs/ROADMAP.md](docs/ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md).

![The OmniOSINT dashboard](docs/images/dashboard.png)

## Quick start (Windows)

1. Install Python 3.12+, Node.js 22.22+ and PostgreSQL 15+ (the installer
   checks, and can install the first two with winget if you agree).
2. Double-click **`install.bat`**. It creates the Python environment, builds the
   interface and sets up the database; it asks before changing anything.
3. Double-click **`start.bat`**. Your browser opens the first-run setup page;
   create the administrator account.

`stop.bat` stops it. `health-check.bat`, `backup.bat`, `restore.bat`,
`update.bat`, `restart.bat` and `uninstall.bat` do what their names say.

On Linux: `scripts/linux/install.sh`, then `.venv/bin/omniosint start --open`.

Full instructions: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## What works today

* **Internet Asset Intelligence**: the ports, services, software, names and
  certificates internet asset providers recorded for an address or under a
  domain, compared port by port, counting only independent sources;
  vulnerability identifiers shown as the providers' unverified reports;
  history where providers keep it. Lookups that cost credits wait for
  approval. Provider keys are stored by administrators from the Integrations
  page and never shown again; health checks read the remaining quota.
* **Historical Intelligence and Monitoring**: every entity's observations on
  a timeline by source, with a comparison of any two; watches that collect an
  indicator again on a schedule, check lookalike domains for new
  registrations, or follow an RSS or Atom feed, and raise an alert showing
  both observations when a source reports something different. Alerts can be
  acknowledged or suppressed, and sent to a signed webhook or by e-mail
  without case data by default.
* **Workflows**: saved, versioned pipelines (collect, take related entities,
  filter, set up watches, write a note) built in a diagram and run in an
  investigation by the worker as the user who starts them; every stage attempt
  is recorded with its input and output, and failures that may pass are tried
  again without repeating work.
* **Analytics**: counts over what you may see (lookups and failures per day
  and provider, evidence, alerts, runs), entities in more than one
  investigation, and a case graph's structure and centrality.
* **Reports**: a case summary, the findings, the evidence register, the
  entities or the collection log, in HTML, PDF, JSON, CSV or STIX 2.1, each
  statement citing its evidence by reference and hash, supported findings kept
  apart from candidates, simulated evidence labelled, credentials masked by
  default and a TLP marking on every page; stored encrypted, and every
  generation and download audited.
* **AI Investigation Center**: a language model reads an investigation,
  proposes a plan that runs only once you approve it, works with OmniOSINT's
  own permission-checked tools (collection waits for your decision), and
  writes a report whose findings are checked against the evidence they cite;
  unsupported claims are flagged, and nothing becomes a case finding unless
  you promote it. Local-only mode is the default: a model on your own
  computer or network (Ollama, llama.cpp, LM Studio), or Claude through the
  Anthropic API once an administrator stores a key and the case owner
  consents. Usage and cost are shown per session.
* **Network Topology**: a per-network inventory (devices, hosts with their
  open ports, segments, scans) and a map that keeps the public Internet and
  each internal network apart, built from authorised Nmap and SNMP discovery
  or imported lldpd, Nmap and Cisco files; an investigation's infrastructure
  on the same map. Cloud range attribution on every address profile.
* **Identity and Infrastructure Intelligence**: look up a domain, IP address,
  autonomous system, email address, phone number or username and collect from
  that module's own sources. The page says what will be sent where before
  anything runs. Each profile cites the evidence behind every statement, labels
  what OmniOSINT inferred, lists its caveats (a matching username is a
  candidate, not proof; a phone number's range carrier is not its subscriber)
  and shows which sources have run. **Offline mode** turns off everything that
  uses the network.
* **Universal search**: one box for 24 input types (email, phone, domain, URL,
  IP, range, AS number, hashes, certificate fingerprints, CVE, packages,
  repositories, coordinates and more). Input is validated and normalised on
  your computer; ambiguous input lists every reading for you to choose. Search
  history and saved searches.
* **Collection plans and jobs**: before anything runs, the plan lists every
  source that could serve the indicator and why it would or would not be used
  (planned, not configured, paid, cached, needs approval, blocked). Jobs run in
  the background with retries, cancellation, approval and a history that shows
  the real reason for every failure.
* **Investigations**: every investigation is a case with a reference, a status
  (draft to archived), members with owner, editor and viewer roles, scopes,
  indicators, collection history, attached evidence, findings that cite their
  evidence, notes, a timeline and an activity log. Cases are searched,
  filtered, duplicated, compared, archived, reopened, exported as a hashed JSON
  document and deleted with a restore window. What is collected for a case is
  visible to its members only.
* **Evidence store**: every observation is kept with its source, job, raw
  response and transformations, append-only and hashed, with an integrity check
  and an append-only log of analyst reviews. Raw responses are encrypted on disk
  and expire after 90 days by default, unless a finding cites them.
* **Scopes**: active work runs only inside a recorded scope (written
  authorisation, targets, exclusions, validity), checked three times and
  approved by a person.
* **Accounts and access**: first-run setup with a one-time token, sign-in,
  password policy, lockout, sessions you can review and end, four built-in
  roles, user administration that cannot lock you out.
* **Audit trail** of every security-relevant action, append-only in the
  database.
* **Dashboard** of real records only: figures that need unbuilt modules are
  listed as not yet available, never shown as zero.
* **Providers**: 49 integrated (DNS, RDAP, crt.sh, Cert Spotter, Wayback
  Machine, RIPEstat, libphonenumber, GitHub, GitLab, Codeberg, Hacker News,
  Keybase, Bluesky, mastodon.social, DEV; Shodan InternetDB, Shodan, Censys, FOFA,
  ZoomEye, Netlas, ONYPHE; AlienVault OTX, VirusTotal, AbuseIPDB, GreyNoise,
  URLhaus, ThreatFox, MalwareBazaar, NVD, CISA KEV, EPSS, CWE, OSV; Nmap and
  SNMP for authorised discovery; the published ranges of AWS, Google Cloud,
  Oracle Cloud, Cloudflare, Fastly and DigitalOcean; OpenStreetMap Nominatim;
  GLEIF, Companies House, Crossref, OpenAlex, ORCID, GDELT, RSS feeds and a lookalike-domain check) for collection,
  plus two model providers for the AI engine (Claude and a local model).
  Collectors sit behind one adapter contract with rate limits, circuit
  breaker, caching and an outbound HTTP client that cannot be pointed at
  internal addresses; private and reserved targets are never sent
  anywhere. A catalogue of 92 data sources and tools with their access terms
  and planned phase.
* **Operations**: `omniosint` command line (including `classify`,
  `investigate`, `profile`, `jobs`, `evidence`, `scopes`, `cases`, `sbom import`, `graph`, `topology`, `ai`, `monitoring`, `history`, `workflow`, `analytics` and `report`), health checks and `doctor`
  diagnostics, backup and atomic restore including raw responses and reports,
  optionally sealed with a passphrase, an audit log with filters and CSV
  export, configurable retention, protected secret storage (DPAPI on Windows).
* **Interface**: twenty-two-section navigation, Ctrl+K command palette (type an
  indicator to search for it), dark and light themes.
* **Desktop shell** (Tauri) that starts, watches and stops the service.

![A domain profile collected from public sources: every statement links to its evidence](docs/images/domain-profile.png)

![Universal search with a collection plan (simulated provider enabled)](docs/images/universal-search.png)

![An investigation workspace (simulated provider enabled)](docs/images/investigation.png)

## Principles

* **Evidence before conclusions.** A finding can be marked supported only
  while it cites stored, attributable observations. Observed facts, inferred relationships and AI
  summaries are kept apart.
* **Safe by default.** Passive collection unless you define a scope and approve
  an active operation. The interface is local-only.
* **Honest about coverage.** A source that is not configured, not implemented or
  failing is shown as exactly that. No sample data is presented as a result.

## Documentation

| Document | Contents |
|---|---|
| [INSTALLATION](docs/INSTALLATION.md) | Install, configure, update, back up, uninstall |
| [USER_GUIDE](docs/USER_GUIDE.md) | Using the interface and the command line |
| [ADMIN_GUIDE](docs/ADMIN_GUIDE.md) | Processes, health, accounts, audit, configuration |
| [DEVELOPER_GUIDE](docs/DEVELOPER_GUIDE.md) | Setup, tests, conventions |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Design and the decisions behind it |
| [ROADMAP](docs/ROADMAP.md) | The fifteen phases and their acceptance criteria |
| [FEATURE_INVENTORY](docs/FEATURE_INVENTORY.md) | Every feature, its phase and status |
| [DATABASE_SCHEMA](docs/DATABASE_SCHEMA.md) | Data model |
| [PROVIDERS](docs/PROVIDERS.md) | Provider framework and catalogue |
| [API_REFERENCE](docs/API_REFERENCE.md) | HTTP API (generated) |
| [UI_NAVIGATION](docs/UI_NAVIGATION.md) | Interface structure |
| [RISK_REGISTER](docs/RISK_REGISTER.md) | Known risks and mitigations |
| [DEPENDENCIES](docs/DEPENDENCIES.md) | Dependency inventory (generated) |
| [SECURITY](SECURITY.md) / [PRIVACY](PRIVACY.md) | Security design, data handling |
| [CHANGELOG](CHANGELOG.md) | Changes and phase reports |

## Responsible use

OmniOSINT is for lawful research and authorised security work. It does not
implement unauthorised account access, credential attacks, acquisition of
private subscriber records, tracking of people or phones, access-control bypass
or destructive testing, and it will not. You are responsible for having a
lawful basis and, for anything active, written authorisation.

## Licence

No licence has been chosen yet. Until the owner adds one, all rights are
reserved.
