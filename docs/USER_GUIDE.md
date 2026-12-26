# User guide

This guide covers what OmniOSINT can do today (Phases 1 to 3). Intelligence
features are added phase by phase; until then their sections in the interface
say **Planned — not yet implemented** and name the phase that delivers them.

**No real data source is connected yet.** Universal search classifies input
and plans collection, but every real provider is still planned (Phases 4 to
6). Collection can only be tried with the [simulated
provider](#the-simulated-provider), whose results are test data.

## Signing in

Open the address printed by `start.bat` (normally <http://127.0.0.1:8765>).

* **First run.** The first start opens the setup page with a one-time token.
  Create the first administrator account there. If you lost the link, run
  `omniosint admin setup-token` on the same computer.
* **Sign-in.** Use your username and password. After five wrong passwords in a
  row the account is locked for 15 minutes; an administrator can unlock it
  earlier.
* **Temporary passwords.** If an administrator created your account or reset
  your password, you are asked to choose a new one before anything else.

Passwords need at least 12 characters, at least five different characters, and
must not contain your username. Several unrelated words make a good password.

Sessions end after 2 hours without activity, or 12 hours after sign-in.

## The interface

* **Sidebar.** The twenty-two sections of OmniOSINT, grouped into Intelligence,
  Analysis, Operations and Platform. Sections not built yet are dimmed and show
  their phase (for example `P5`). Groups can be collapsed; the sidebar becomes
  an icon rail on narrow windows.
* **Command palette.** Press **Ctrl+K** (Cmd+K on a Mac) to jump to any section
  or run an action (switch theme, sign out). Type an indicator and choose
  "Search for ..." to open it in Universal Search.
* **Status indicator.** The dot in the top bar shows the overall system status.
* **Account menu.** Your account, the theme (dark or light) and sign-out.

If the OmniOSINT service stops while the page is open, a red banner says so and
the page reconnects automatically once it is running again.

## Dashboard

* Counts from the database: your active sessions, and for administrators active
  accounts and sign-ins in the last 24 hours.
* **System health**: database, Redis, background worker, data folder and web
  interface.
* **Recent activity** from the audit log (everyone's for auditors and
  administrators, only your own otherwise).
* **Collection** (with `collection:read`): requests and failed jobs in the
  last 24 hours; and with `evidence:read`, evidence records and entities.
  These count real records only. Simulated evidence, if there is any, has its
  own figure, labelled as test data.
* **Platform coverage**: how many sections and provider integrations exist,
  and each provider's quota as its last health check reported it.
* **Provider usage** (with `collection:read`): calls made to real providers
  today, and the credits they used by their declared costs.
* **Investigations** (with `cases:read`): the investigations you can see, the
  active ones, findings recorded in the last 7 days, and shortcuts to the
  investigations changed most recently.
* **Not yet available**: figures such as verified findings or alerts that need
  modules not built yet. They are listed with their phase and never shown as
  zero.

## Universal Search

![Universal search: classification and collection plan](images/universal-search.png)

Type or paste any indicator: an email address, phone number, username, domain,
URL, IPv4 or IPv6 address, address range or network prefix, AS number, file
hash, certificate fingerprint, CVE, package (`npm:left-pad`,
`pkg:pypi/requests`), repository or profile URL, coordinates, or an
organisation name. Defanged indicators (`hxxp://`, `example[.]com`) are read
correctly. Classification happens on your computer; nothing is sent anywhere.

* **Classification** shows the reading with its strength (strong, plausible,
  weak), the reason, and notes such as "documentation address" or "no country
  code". Credentials in a pasted URL are removed before anything is stored.
* **Ambiguous input** (a 40-character hex string can be a file hash or a
  certificate fingerprint) lists every reading. Nothing is planned until you
  choose one.
* **Phone numbers** need a country code (`+44 ...`) unless an administrator set
  a default region. A carrier or region from numbering data never identifies
  who holds a number.
* **Questions** and **files** are recognised but not collected for: ask a
  question as the objective of a session in the AI Investigation Center, and
  submit a file in Image and Document Intelligence.

### The collection plan

For an indicator that can be collected, the plan lists every source that could
serve it and what would happen: **Will run**, **Cached result** (a fresh
earlier result is reused), **Needs approval**, **Blocked** (with the scope
manager's reason), **Not chosen** (paid, while free sources come first),
**Planned** or **Not configured**. Options:

| Option | Effect |
|---|---|
| Mode | **Passive** never contacts the target. **Active** may contact it and needs a scope and an approval |
| Scope | In active mode, the recorded scope that authorises the work |
| Include paid sources | Plan paid sources too; above the configured credit threshold they wait for approval |
| Ignore cached results | Call again even if a fresh result exists |

**Run** queues the plan and opens the request. You need the `collection:run`
permission; others can see plans but not run them. Running a plan also adds it
to your recent searches.

### Collection history and requests

![A collection request with its job history and evidence](images/collection-request.png)

**Collection history** lists every request, newest first. A request shows its
jobs (one per source and capability) with status, attempts and result. Open a
job for its history (queued, started, scope checked, retried, finished), the
raw responses it received, and the evidence it produced.

* A failure shows the provider's real reason (timeout, rate limit, quota,
  credentials refused, malformed response, outage). Temporary failures are
  retried automatically with increasing delays; the others are not.
* **Approve** (`collection:approve`) releases a job that waits for approval.
* **Cancel** stops a job; a running job stops at its next checkpoint.
* **Retry** queues a failed or cancelled job again.
* **Not run** lists the sources in the plan that were not used, and why, as
  they were when the plan ran.

### Evidence

Each evidence record is one observation about one entity, with its
**provenance** (source, collection and observation times, the provider's own
identifier, the job, the transformation steps) and an **integrity check** that
recomputes the hashes of the record and of the raw response. Evidence is never
edited; a correction would be a new record.

The **raw response** is shown with credential-like fields masked. Showing it
unmasked needs `evidence:read_raw` and is recorded in the audit trail. A
response that is not JSON cannot be masked, so it is only shown unmasked.
Raw responses are kept for 90 days by default; after that the evidence keeps
their hash.

"Mentions" on evidence are entities the source named alongside the indicator.
They are candidate relationships, not confirmed links.

### Scopes

Anything active runs only inside a **scope**: a record that written
authorisation exists, who gave it, until when, and which targets it covers and
excludes. Analysts can see scopes and choose one in active mode; administrators
record and revoke them (**Administration > Scopes**). A scope can be checked
against a target before use. Active jobs always wait for approval, and the
scope is checked again when the job is approved and just before it runs.

### The simulated provider

When an administrator turns it on, a **Simulated provider** appears in plans.
It contacts nothing and generates test data in documentation ranges
(`192.0.2.x`, `*.simulated.example`). Everything it produces is labelled
**Simulated** (plans, requests, jobs, evidence, entities) and is counted apart
on the dashboard. Its **Simulated provider behaviour** option makes it fail on
purpose (timeout, outage, rate limit, quota, refused credentials, malformed or
partial response) so you can see how failures are handled.

### Recent and saved searches

Searches you classify or run appear under **Recent searches** (the newest 200
are kept; you can clear them). **Saved searches** keep a query under a name.

## Identity and Infrastructure Intelligence

Two sections of the sidebar hold the first intelligence modules (Phase 4):

| Section | Module | What a profile shows |
|---|---|---|
| Infrastructure Intelligence | Domain | DNS records; registration (registrar, dates, status, DNSSEC) from RDAP; email security; certificate transparency (names on certificates, issuers); first and latest Wayback Machine capture; who hosts the domain's DNS and mail, recognised from host names and labelled as derived; the network of each address it resolves to |
| | IP address | Registered network and holder (RDAP), routing and announced prefix (RIPEstat), reverse DNS, an approximate location with its precision, and the names whose collected records resolve to it |
| | Autonomous system | Registration (name, holder, abuse contact), routing, and the prefixes it announces |
| Identity Intelligence | Email address | The address's domain and how it receives and protects mail: MX, mail provider, SPF, DMARC, DKIM keys at known selectors, MTA-STS, TLS reporting |
| | Phone number | Validity, formats, number type, the area and original carrier of the number range, and time zones, worked out on this computer |
| | Username | Accounts with this name on GitHub, GitLab, Codeberg, Hacker News, Keybase (with its signed proofs), Bluesky and mastodon.social |

### Looking something up

Type a value in **Look up**. OmniOSINT recognises it locally and shows the
modules it fits; if it could be several things, it asks which you mean. Then:

* **Collect from N sources** runs the module's own sources. Next to the button
  it says what is sent where, for example "Sends the domain to: DNS, RDAP,
  crt.sh, ..."; for a phone number it says that nothing is sent anywhere.
  The collection runs in the background like any other (see
  [Collection history](#collection-history-and-requests)), and the profile
  opens and fills in as jobs finish.
* If something was collected before, the page offers to **open the profile**,
  and **Collect again** fetches fresh answers instead of reusing cached ones.
* Collecting needs `collection:run`; reading profiles needs `evidence:read`.
* **Recently seen** lists the names, addresses and accounts that evidence you
  can read is about or mentions.

### Reading a profile

![A domain profile: DNS records with their evidence, and the sources collected](images/domain-profile.png)

* Every statement has a link to the evidence it comes from, which shows the
  source, the time and the raw answer.
* Statements marked **derived** were worked out by OmniOSINT (a mail provider
  recognised from host names, an SPF policy read from the record); the label
  says from what.
* **Read with care** lists the module's caveats. They are part of the result:
  a phone number's range carrier is not its current carrier and nothing
  identifies the subscriber; a matching username is a candidate, not proof that
  one person holds the accounts; a location is an estimate of where a network
  is used.
* **Sources** lists every capability of the module: collected (and when), not
  collected yet, or unavailable with the reason (for example not configured,
  or off because of offline mode).
* Simulated evidence never appears in a profile; if any exists, the profile
  says how many records were left out.
* A profile shows only what you may read: evidence collected for an
  investigation you are not part of stays hidden, and so does a profile built
  only from it.

### What the modules never do

They do not check whether a mailbox exists, sign in anywhere, contact mail
servers, query subscriber records or track a phone, scrape profile pages, or
look up private or reserved addresses and names. An account whose holder asked
not to be indexed (Mastodon) is recorded only as existing.

### Offline mode

When an administrator turns on offline mode, every source that uses the network
is off: the module pages say "Offline mode is on", and a module with no local
source says "No source for this module can run in this installation." Phone
numbers keep working, because libphonenumber runs on this computer.

## Internet Asset Intelligence

What internet asset providers (Shodan, Shodan InternetDB, Censys, FOFA,
ZoomEye, Netlas, ONYPHE) have recorded about an address or a domain, from their
own scans. Nothing is sent to the host itself.

Look something up as in the other intelligence sections. Each source shows
its status, its cost per call where the provider states one ("1 credit per
call", or "cost not stated by the provider"), and "Not verified live" when its
adapter was built from documentation. Lookups that cost credits, or whose cost
is not stated, **wait for approval**: approve them from the request's page
(**Jobs and history**), and the profile fills in when they run. Shodan
InternetDB is free and needs no key. The others need a key, which an
administrator stores under [Integrations](#integrations).

The profile of an **address** shows:

* **At a glance**: the ports any provider reports, the providers with and
  without a record, and the ports seen by more than one *independent* source.
  InternetDB repeats Shodan's data, so the two count as one source.
* **Ports by provider**: for each port, its transport and service, the
  software providers identified, who saw it and when, how many independent
  sources, and whether providers disagree about the software.
* **Services as each provider saw them**, **Network and location, per
  provider**, **Names linked to the address**, and **Certificates presented**.
* **Vulnerability identifiers reported by providers**: what each provider
  inferred from the software versions it saw. They are *not verified*: a
  version string does not show that the host is vulnerable.
* **History**: older banners Shodan keeps, the events Censys recorded, and
  ports that appear only in older records.

The profile of a **domain** shows the hosts and services providers found
under it, which providers found nothing, and the subdomains and DNS records
Shodan has seen.

An address also has its main profile under Infrastructure Intelligence
(registration, routing, reverse DNS). The two use different sources and link
to the same evidence store.

## Threat Intelligence

What reputation and threat services say about an **address, domain, URL or
file hash**: AlienVault OTX (no key needed), VirusTotal, AbuseIPDB,
GreyNoise, URLhaus, ThreatFox and MalwareBazaar (keys stored by an
administrator; abuse.ch's one key serves URLhaus, ThreatFox and MalwareBazaar).
The keyed adapters were built from documentation and say "Not verified live".

The profile lists **each service's own verdict** in its own words, with the
tags, reports and dates it gave and a link to its page: *flagged*, *not
flagged*, *benign* (on the service's allowlist, or a known business service)
or *no record*. The verdicts are **never combined into a score**: services
measure different things, and a count of how many flag the indicator is all
that is derived. Only lookups are made: nothing is submitted for scanning,
uploaded or downloaded.

## Vulnerability Intelligence

Look up a **CVE identifier** (or an OSV or GHSA identifier). The profile
gathers, each statement linked to its source:

* **Record** (NVD): description, status, dates, CVSS scores with their vectors
  and who scored them, the products and version ranges NVD lists (CPEs), and
  the references.
* **Known exploitation** (CISA KEV): whether CISA lists it, with the date added,
  the remediation due date and the required action. Not being listed means
  CISA has not listed it, not that it is unexploited.
* **Exploitation probability** (EPSS): a model's estimate for the next 30 days,
  with its percentile and date. It is not a severity.
* **Weaknesses** (CWE): the weaknesses NVD assigns, named and described from
  MITRE's catalogue; NVD's placeholders (NVD-CWE-noinfo) are shown as such.
* **Affected packages** (OSV): ecosystems, package names and fixed versions,
  including those listed under the vulnerability's GitHub advisory alias.
* **Observed products**: hosts whose provider-reported software names this
  vulnerability, and packages from your SBOMs in an affected range. These are
  labelled **Product observed — not verified**.
* **Findings** about it in the investigations you can see.

## Software and Supply Chain

Look up a **package** by its package URL (`pkg:npm/lodash@4.17.20`) to see
the OSV vulnerabilities for that version, or **import an SBOM**:

1. Open **Software and Supply Chain**, choose a CycloneDX (1.2 to 1.6) or SPDX
   (2.2, 2.3) file in **JSON** form, and decide whether to **check the
   components against OSV**. The page says what is sent: only the package
   URLs and versions of the components, never the file.
2. **Import**. The file is kept encrypted as evidence; nothing in it is run or
   fetched. With the check on, a collection request runs it; the SBOM's
   profile opens and fills in when the check finishes. If the check cannot
   run (offline mode, for example), the page says why.

The SBOM's profile shows what it describes, its format and tools, the
**components** (version, package URL, licences, whether each is a direct
dependency, and the vulnerabilities OSV lists for it), the **dependency map**
and the newest OSV check. A component in an affected range is affected
*according to OSV*: whether the vulnerable code is present or reachable is not
verified. From the command line: `omniosint sbom import bom.json`.

## Investigations

Every investigation is a **case**: an independent record with its own members,
scopes, indicators, collection history, evidence, findings, notes and activity
log. Open **Investigations** in the sidebar.

![An investigation's overview](images/investigation.png)

### Creating and finding investigations

**New investigation** asks for a title and, optionally, an objective, a
description and tags. You become its owner. Each case gets a reference such as
`CASE-2026-0001`.

The list can be searched by title, reference, objective, description, tag or
any indicator in the case, and filtered by status, tag and creation date.
**Compare** shows what two investigations share: indicators, entities and
sources.

### Status

| Status | Meaning |
|---|---|
| Draft | Being prepared |
| Planned | Ready to start |
| Running | Collection and analysis in progress (collecting starts a draft or planned case) |
| Paused | On hold |
| Awaiting review | Waiting for someone to check the work |
| Completed | Finished; read-only |
| Archived | Put away; read-only |

**Change status** offers only the moves that make sense from the current status.
Completed and archived cases are read-only until an owner **reopens** them; their
history stays as it was.

### Members and roles

| Role | Can |
|---|---|
| Viewer | Read everything, export, duplicate |
| Editor | Also add indicators, collect, attach evidence, write findings and notes, review evidence, change the status |
| Owner | Also edit the details, add and remove members, attach scopes, archive and reopen |

Other users cannot see the case at all: not in the list, not in collection
history, not in evidence or entity lists. Auditors can read every case, and
administrators can manage every case.

### Collecting for an investigation

Add **indicators** on the Overview (a domain, an address, an email, a hash...),
then use **Collect** next to one. Universal Search opens with the indicator and
the investigation already chosen. You can also pick the investigation in
Universal Search yourself. Everything the collection produces belongs to the
case: the request and its jobs appear under **Tasks**, the evidence under
**Results** and **Evidence**.

A cached result is reused only if it was collected for the same case or outside
any case. Active work in a case can use only the **scopes** its owners attached
to it.

### The workspace tabs

| Tab | What it shows |
|---|---|
| Overview | Details, counts, indicators, findings, members, scopes |
| Entities | The entities behind the indicators and the evidence |
| Results | Every observation, as a table or as cards; search, filter, sort, choose columns, download CSV |
| Graph | The relationships between the case's entities, each linked to its evidence (see Relationship Graph) |
| Timeline | Observations, collection runs, findings and status changes in time order |
| Evidence | The attached evidence and how each piece got there |
| Notes | Notes about the case and about its evidence, findings, indicators and entities |
| Tasks | Each collection run with its jobs, their status and any failure reason |
| Reports | Generate, download and delete the case's reports (see Reports) |
| Activity | Everything done in the case, from the audit trail |

![The Results tab: every observation, with filters and views](images/investigation-results.png)

### Evidence in a case

Evidence arrives in a case in three ways: **collected** for it, **reused** from a
fresh cached result, or **attached** by an analyst (on an evidence page, choose
the investigation in **Attach to an investigation**; or `omniosint cases attach`). Collected and reused evidence
cannot be removed: it is the case's collection history. Attached evidence can be
detached unless a finding cites it.

On an evidence page you can **review** it (with `evidence:review`): choose
unverified, corroborated, verified or disputed and give a reason. Reviews are
never changed; a new review replaces the current status and the earlier ones
stay listed. Simulated evidence cannot be reviewed.

### Findings and notes

A **finding** states a conclusion: a title, a summary, a severity and a status
(candidate, needs review, supported, rejected). It cites the evidence it rests
on, from the evidence's page. A finding can be **supported** only while it
cites at least one piece of evidence. Relationships between entities carry their own
confidence, assessed in the Graph tab.

A finding about a vulnerability has a **kind** and the vulnerability's
identifier:

* **Product observed**: a product, version or package that the vulnerability
  affects was seen (a banner, an SBOM line). It must cite the evidence of the
  observation. The vulnerability itself is not confirmed.
* **Vulnerability verified**: the vulnerability was confirmed. It must cite
  evidence that an analyst has reviewed as **verified** (on the evidence's
  page); a version match is not enough. If that review is later replaced, the
  finding shows a warning, and its last basis cannot be uncited.

**Notes** are free text about the case or about one of its indicators, pieces
of evidence, findings or entities. Their author and the case owners can edit or
delete them.

### Duplicate, export, delete

* **Duplicate** creates a new draft with the same details, tags and indicators,
  and the scopes that can still be used. Evidence, findings, notes and members
  stay with the original.
* **Export** downloads one JSON file with the case, its members, scopes,
  indicators, collection history, evidence (with hashes and reviews), findings
  and notes. Raw responses are left out unless you ask for them, and are then
  masked. Every export is recorded, with the SHA-256 of the file.
* **Delete** (with `cases:delete`) hides the case at once. It can be restored
  for 30 days, then it is purged. The purge keeps the collection requests, the
  evidence and the audit trail.

Raw responses are normally kept for 90 days; while a finding cites evidence
derived from one, it is kept for as long as the citation lasts.

## Relationship Graph

Every module records how the things it finds are related: a domain resolves to
an address, an address belongs to a network held by an organisation, a phone
number is in a range allocated to a carrier. The **Graph** tab of an
investigation draws these relationships for the case's entities, and the
**Relationship Graph** page (`/graph`) opens any investigation's graph or the
neighbourhood of one entity (also from **Relationship graph** on a profile).

![An investigation's graph: the phone number in the middle, its range holder as a dashed candidate, and simulated test data marked](images/relationship-graph.png)

### Reading the graph

Shapes tell entity types apart (a diamond is a phone number, a hexagon an
address, a rectangle an organisation); the case's own entities have a thick
blue outline, and test data from the simulated provider is marked `[SIM]`
with a dashed outline. Each relationship's **status** has its own line, so it
does not depend on colour (the legend under the graph explains each):

| Status | Line | Meaning |
|---|---|---|
| Verified | solid green, thickest | An analyst verified it against evidence reviewed as verified. The only status shown as **confirmed** |
| Supported | solid blue | Reported by two or more independent sources (sources sharing an upstream dataset count once) |
| Observed | solid grey | Reported by one source |
| Candidate | dashed amber | A provider's inference (a number range holder, a reported vulnerability, a matching username) or an analyst's hypothesis |
| Derived | dotted | Follows from the identifiers (an email address and its domain); nothing was observed |
| Needs review | double amber | Evidence behind it was disputed, or an analyst asked for review |
| Conflicting, Rejected | dashed or dotted red | An analyst's decision. Rejected relationships are hidden unless **Rejected** is ticked |

The status is worked out from the evidence **you** may see, so it can differ
between analysts with different access, and changes as evidence is reviewed or
removed by retention.

**Evidence** chooses whether only the evidence attached to the case counts, or
everything you may see; **Depth** how many steps out from the case's entities
to go; **Status** and **Entity type** filter what is drawn. Large graphs are
drawn up to 1,000 entities; the page says when it stopped. **Table view** lists
the same relationships as a table, for keyboard and screen-reader use.

### Where a relationship comes from

Select a relationship (on the graph or in the table) to see its sources, how
many are independent, when it was first and last seen, and every piece of
evidence behind it with its review status; each opens in the evidence view.

![A candidate relationship with its source and evidence](images/relationship-provenance.png)

With `evidence:review` and edit rights on the case you can **record a
decision**: verified (citing evidence already reviewed as verified), needs
review, conflicting or rejected, always with a rationale; **Clear my decision**
returns it to what the evidence says. **Assess confidence** records one of six
dimensions (source reliability, identity match, relationship, factual
verification, freshness, completeness) with a reason; computed dimensions are
shown next to yours, and nothing is blended into one score. Administrators set
a source's reliability, with a reason, through the API
(`PUT /api/v1/sources/{id}/reliability`).

**Assert relationship** records your own hypothesis between two entities with
a reason. It is drawn as a candidate and seen only in this investigation.

### Paths, snapshots and exports

Select an entity, choose **Paths from here**, select another and choose
**Paths to here**: up to five shortest paths, at most six steps, are listed and
highlighted. **Snapshots** keep the graph as it is drawn now, with its layout,
in the case; opening one shows it as it was then. **Export graph** saves a PNG
or SVG image of what is drawn, or the data with every status, source and
evidence id as JSON, GraphML (for Gephi, yEd or Cytoscape desktop), or CSV
(entities and relationships). Data exports are recorded in the audit trail.

### Entity resolution

Two records can describe the same thing: `www.example.org` collected as a
domain and as a subdomain, or an address written two ways. **Entity
resolution** in the Graph tab lists these candidates, found by identifier rules
or proposed by an analyst. With `entities:resolve`, an analyst merges a pair
(choosing the record to keep, with a rationale and the evidence that shows they
are one) or records that they are not the same. Records are never merged on a
name, username, avatar or location alone, and people and organisations need
evidence reviewed as verified. A merged record is drawn as one entity listing
its other records; **Undo merge** separates them again. Every decision is
audited.

## Network Topology

**Network Topology** (`/network-topology`) maps networks you are authorised to
examine, and the public infrastructure an investigation reaches.

![A test network's topology: the internal network drawn as a box around its router, host and addresses](images/network-topology.png)

### Getting a network in

A network is an authorised scope (Administration, **Scopes**) in discovery or
assessment mode. Everything found inside it belongs to that scope: the same
private address in two scopes is two different things, and nothing inside a
scope is ever merged with a public address.

* **Discovery.** In Universal Search, choose active mode and the scope, and
  enter an address or a range inside it. Two sources can run:
  * **Nmap**: host discovery and TCP connect scans of the ports the scope
    permits. OmniOSINT runs the Nmap you installed (from nmap.org; Settings
    and `omniosint doctor` show whether it was found) and never installs it.
    If the scope permits only some ports, set them in the plan step's
    options, for example `{"ports": [22, 80]}`; the default list is blocked
    otherwise.
  * **SNMP (read-only)**: a walk of a device's system, interface, address,
    route and LLDP neighbour tables with SNMPv2c. Store the read-only
    community under Integrations; it is sent only to the device and never kept
    with the results. SNMPv3 is not built yet.

  Each job waits for an approval and runs only on the addresses and ports the
  scope covers. Offline mode turns both off.
* **Import.** On the **Import** tab, upload a file you produced yourself:
  `lldpcli -f json show chassis show neighbors details` (lldpd), Nmap XML
  (`-oX`), or the text of Cisco's `show cdp neighbors detail` or
  `show lldp neighbors detail`. Nothing is contacted. Name the device when the
  file does not (Cisco tables), and choose an investigation to add the evidence
  to it (the scope must be attached to the investigation). Hosts in an Nmap
  file that the scope does not cover are left out, with a warning.

### Reading the map and the inventory

The **Map** draws the public Internet, the internal network, and addresses
that were seen without a network, each as a box. A line is drawn only when a
source reported it (an SNMP table, an LLDP or CDP neighbour, a scan): nothing
is inferred, and analyst assertions stay in the Relationship Graph. A
neighbour table records what a device saw when the file was made, not that a
link is up now. The table under the map lists the same links with their
sources. Choose an investigation instead of a network to see the
infrastructure behind its addresses and domains.

The **Inventory** lists devices (with the addresses they reported and where
their type came from), hosts with the open ports of their latest scan, the
segments devices have interfaces in, and every scan, including those that
found nothing. A host missing from one scan may simply not have answered.

### Cloud ranges

An address profile shows whether the address is in a range that AWS, Google
Cloud, Oracle Cloud, Cloudflare, Fastly or DigitalOcean publishes, with the
service and region the operator lists. That shows who operates the network,
never who rents the address. Private addresses are never looked up.

## Image and Document Intelligence

**Image and Document Intelligence** (`/image-document`) reads images and
documents you submit and keeps what they say as evidence.

![An analysed photo: its camera fields, stated location and hashes, each linked to evidence](images/image-profile.png)

* **Submit a file** in the panel at the top (or `omniosint file analyse PATH`),
  optionally into an investigation. Accepted: JPEG, PNG, GIF, WebP, TIFF and BMP
  images; PDF; Word, Excel and PowerPoint in the current formats (.docx, .xlsx,
  .pptx); plain text, HTML, SVG (read as text); and e-mail messages (.eml), up
  to `server.max_upload_bytes` (20 MB by default). Programs, legacy Office files
  (.doc, .xls), RTF, HEIF/AVIF images and archives are refused with the reason.
* **How it is read.** The file goes to a separate process with a time limit
  (and memory and CPU limits on Linux and macOS). Nothing in it is run, opened
  in a viewer or fetched: macros, scripts and remote images are reported, never
  executed. The file is then stored encrypted as evidence.
* **What you get.** Metadata (EXIF camera fields and times, document
  properties, an e-mail's headers and relays), the SHA-256, an excerpt of the
  text, and flags such as macros, JavaScript or encryption. Identifiers in the
  text (e-mail addresses, domains, URLs, IP addresses, hashes, CVEs, packages,
  LEIs, DOIs, ORCID iDs) are linked as things the file mentions: look them up to
  learn more. A GPS position written into a photo appears on the map as a
  position the file states.
* **Text in images (OCR)** uses Tesseract if you installed it (from the
  Tesseract project; OmniOSINT never installs it). The panel says whether it
  was found; untick "Read text in images" to skip it.
* **Similar images.** Earlier images you can see whose perceptual hashes are
  close are listed as visually similar: a lead to check, never proof that two
  images show the same thing or come from the same source.
* **Names in metadata** (authors, editors, camera owners) are shown on the
  file's profile but never become people or organisations: a file says
  whatever its software or user typed.

## Geospatial Intelligence

**Geospatial Intelligence** (`/geospatial`) puts location evidence on a map.

![The map with a position stated in a photo, its precision and time, and the caveat that it is not proof anyone was there](images/geospatial-map.png)

* **Layers.** *Stated in files* (GPS positions written into images), *IP
  estimates* (a provider's estimate of where an address's network is) and
  *Place names* (places you looked up). Close points are clustered; choose an
  investigation and a time range to narrow the map.
* **Every point says what it is**: its accuracy, its time where one is
  stated, the evidence it comes from, and a caveat. A position in a file is
  where the device recorded it, if the value was not edited; it is not proof
  that any person was there. An IP estimate is never a street address.
* **Place names** come from OpenStreetMap's Nominatim, only when you search
  or when coordinates are investigated; results are cached for a day and the
  search is recorded in the audit trail. The public Nominatim service allows
  a low request rate; an administrator can point `geo.nominatim_url` at your
  own instance.
* **Map tiles are off by default**, so points are drawn on a plain grid. The
  tile server learns which areas you view, so an administrator chooses it
  (`geo.tile_url`, HTTPS only). Offline mode turns tiles and place search off.
* There is no live tracking, and nothing locates a person or a device.

## Social and Media Intelligence

**Social and Media Intelligence** (`/social-media`) covers organisations, news
mentions and published research. Public profiles of usernames stay in
Identity Intelligence, which now also checks DEV.

* **Organisations.** Enter an LEI (20 characters, checked) to read the GLEIF
  record: legal name, jurisdiction, legal form, status, addresses, registration
  and the corroboration level, with the direct and ultimate parents the entity
  reported to GLEIF. Enter a name to list registered entities whose names
  match: candidates, not the organisation you mean. With a free Companies
  House key (Integrations), UK companies are listed too. Company officers and
  owners are never looked up, and the addresses of sole proprietors are not
  kept.
* **News mentions.** An organisation's name is sent to GDELT, which lists
  online news articles from the last three months that contain it: the title,
  outlet, language and when GDELT saw it. Articles are not fetched. A mention
  is not proof that an article is about that organisation.
* **Research.** Enter a DOI for a work's registered metadata (Crossref) and
  OpenAlex's record (citations, retraction, open access, authors and their
  institutions). Enter an ORCID iD for the researcher's own public ORCID
  record and OpenAlex's author record. OpenAlex groups works under authors
  automatically and can merge different people: the profile warns when its
  name differs from the ORCID record. Authors are linked only by ORCID iD,
  never by name. E-mail and postal addresses in ORCID records are not kept.
* Companies House and GDELT were built from their documentation and are
  labelled "Not verified live".

## AI Investigation Center

**AI Investigation Center** (`/ai`) lets a language model work on an
investigation for you: it reads the case, proposes a plan, runs the steps you
approve with OmniOSINT's own tools, and writes a report whose findings are
checked against the evidence. It works for you, with your permissions, and
never in place of your judgement.

![An AI session's report: each finding checked against the evidence it cites](images/ai-investigation.png)

* **Choose a model.** The page lists the models your administrator set up,
  each with what it is sent and where. **Local-only mode** (the default) means
  only a model on your own computer or network can be used; a cloud model is
  listed as blocked. The start form offers only models that can be used now.
* **Cloud consent.** When local-only mode is off and a cloud model is set up,
  each case needs its owner's consent before its content is sent. The owner
  reads the provider's data note (Claude Opus 5.6, for example, requires
  30-day data retention by Anthropic), ticks the box and gives consent; it can
  be withdrawn at any time, which cancels the case's waiting cloud sessions
  and stops running ones before their next request.
* **Start a session** with an investigation, a model and an objective (what
  you want to find out). It needs the `ai:use` permission and edit rights on
  the case. The worker then prepares a plan.
* **Approve the plan.** The plan lists its steps, each given to an *evidence
  analyst* (reads the case's evidence, profiles and relationships) or a
  *collection specialist* (classifies indicators and collects passively for
  the case). Approve the whole plan, tick only some steps, or reject it.
  Nothing runs before you decide.
* **Decide on collection.** Collection changes the case, so each time the
  model wants to collect, the session waits under **Waiting for your
  decision** with the exact indicator. Approve or deny it, with a note if you
  like; the model is told. Approving needs the collection permission yourself.
  Only passive collection is possible, inside the case.
* **Read the report.** Each finding names the evidence it cites, linked to the
  evidence pages. A finding is **Supported by evidence** only if it cites
  evidence you can see that a tool returned during the session; anything else
  is shown as **Flagged: not supported**, with the reason (for example "Cites
  no evidence."). Supported means the citations are real, not that the
  finding is right: read the evidence.
* **Promote a finding** you agree with: it becomes a *candidate* finding on the
  case, with its evidence attached, for review like any other. Flagged claims
  cannot be promoted.
* **Usage and cost.** Each session shows the tokens used and an estimate from
  the prices your administrator configured (none without a price). The tool-call
  log shows every call the model asked for and what happened to it, and the
  transcript shows the conversation.
* **Simulated sessions.** On test installations a *simulated model* may be
  offered. It follows a script, contacts nothing, and is labelled everywhere;
  its sessions are not investigation results and cannot be promoted.

The command line has the same: `omniosint ai start --case CASE --as USER
--objective "..."`, `ai show`, `ai plan --approve [--step N]`, `ai decide`,
`ai cancel`.

## Historical Intelligence

**Historical Intelligence** (`/historical/ENTITY`, or **History** on any entity
profile) shows every observation of an entity that you may see, grouped by
source and kind of data, newest first. Each observation is marked **changed**
or **same as before** compared with the previous one from the same source.
Tick two observations to compare them: the earlier one is always shown first,
with what was added, removed or changed, related entities that appeared or
went, and values that vary between lookups (TTLs, the resolver, timings) kept
apart, because they are not changes.

History starts with OmniOSINT's first collection of the entity: there is no
bought historical DNS or WHOIS data. A change happened at some time between
two collections; the exact moment is not known.

## Monitoring and Alerts

**Monitoring and Alerts** (`/monitoring`) watches things for you and tells you
when a source reports something different from last time.

![Setting up a watch](images/monitoring.png)

* **Set up a watch** for an investigation you can change (it needs the
  `collection:run` permission). Choose what to watch:
  * **an indicator**: a domain, address, network, hash or other indicator; its
    free passive sources are asked again on each run;
  * **lookalike domains**: names that look like a domain (typing errors,
    swapped or lookalike letters, other suffixes) are checked in DNS, and you
    are told when one appears;
  * **a feed**: an RSS or Atom address; you are told about new items, or only
    those mentioning one of your keywords.
  Choose how often (at most as often as your administrator allows) and whether
  to notify by webhook or e-mail, from which severity.
* **How it runs.** Each run is an ordinary passive collection in the
  investigation, run by the worker on your behalf with your permissions, within
  the providers' quotas. Nothing that needs an approval runs unattended. If you
  lose access, or the case is completed or archived, the watch pauses and says
  why; while a case is paused, runs are skipped.
* **Alerts.** The first run records a baseline. Later runs compare each source
  with its own previous observation; when something differs, an alert shows
  the two observations side by side, their sources and collection times, and
  what differs. Severity follows fixed rules: changed name servers or mail
  servers, a newly registered lookalike and threat listings are high; other
  DNS, certificate and registration changes medium; new feed items low; a
  change that only removes something is one level lower.
* **Decide.** Acknowledge an alert, or suppress it until a date (new alerts
  for the same source and entity are then recorded as suppressed and not
  notified), with a note; reopen it if needed. Decisions are in the case's
  activity log. The Monitoring link shows the number of open alerts.
* **Watch pages** show the settings, the alerts and every run with a link to
  its collection; **Run now**, **Pause**, **Resume** and **Delete** are there.
  Deleting a watch deletes its runs and alerts; its evidence stays.

![A watch with its baseline run](images/monitoring-watch.png)

An alert says a source now reports something different. It does not say who
made the change or why; a newly registered lookalike may well belong to the
brand itself.

**System notifications.** Under **My account**, tick **Notify me of new
monitoring alerts** to get a notification from your computer when the number
of open alerts rises while OmniOSINT is open in your browser. The browser asks
for permission the first time; if you refuse, allow notifications for
OmniOSINT in its site settings and tick the box again. A notification holds
counts only (for example "2 new alerts. 4 open, 1 high."), never a case,
watch or indicator, because anyone at the screen can read it; click it to open
Monitoring. The setting is stored in that browser only.

## Workflows

**Workflows** (`/workflows`) saves a sequence of steps you would otherwise do
by hand, and runs it in an investigation.

![Building a workflow](images/workflows.png)

* **Stages.** A workflow is a list of stages, each of one of five types:
  * **Collect**: a passive collection for each indicator it reads, with the
    plan's free sources or the providers you name, at most 25 indicators;
  * **Extract related**: takes entities of the types you choose (domains,
    addresses, networks, e-mail addresses and more) from what a collect stage
    found, as new indicators; each remembers the evidence it came from;
  * **Filter**: keeps indicators of some types, or containing or ending with
    a text, and drops exact values you list;
  * **Watch**: sets up a monitoring watch for each indicator (at most 10);
  * **Write a note**: adds a note to the investigation listing what each stage
    did. It draws no conclusions, and says so when evidence is simulated.
  Each stage reads the run's input or an earlier stage; an extract stage reads
  a collect stage.
* **Building.** **New workflow** opens with an example: collect, take the
  related domains and addresses, collect on those, write a note. Select a stage
  in the diagram to change it, move it or remove it; add stages under the
  diagram. Saving needs the `workflows:manage` permission (analysts have it).
  Each save of a changed definition is a new version, with an optional note;
  older versions can be opened in the builder and saved again.
* **Running.** Choose an investigation you can change (draft, planned or
  running) and type up to ten indicators, then **Run version N**. The worker
  carries the run out as you: every collection is passive, inside the
  investigation, within the providers' quotas, and steps that need approval
  are left out.
* **Inspecting.** The run page draws the pipeline with each stage's status and
  lists every attempt of every stage with its message; **Details** shows the
  indicators it produced, links to the evidence it collected, and its input,
  output and error.
* **When a stage fails.** Errors that may pass (an unexpected error, or every
  lookup of a collect stage failing) are tried again after a growing wait, up
  to three attempts; a new attempt continues from where the previous one got,
  so nothing is collected, watched or written twice. A run that still fails
  can be retried by hand (**Retry the failed stage**), and a running one can be
  cancelled before its next stage.

![A run with each stage's attempts](images/workflow-run.png)

## Analytics

**Analytics** (`/analytics`) counts what was collected in the investigations
you may see. Nothing is estimated or forecast.

![Analytics](images/analytics.png)

* **The period** (7, 30 or 90 days): lookups finished and the share that
  failed, evidence collected (simulated evidence counted apart), alerts raised
  and workflow runs started.
* **Lookups per day**, succeeded and failed; hover a day for its figures or
  use **Show as table**.
* **Providers**: each source's lookups, failures, failure rate, median duration
  and evidence.
* **Evidence** by entity type and kind of observation; investigations, alerts
  and workflow runs by status.
* **Case graph**: for an investigation you choose, how many entities and
  relationships its graph has, how many separate groups, how dense it is, and
  which entities have the most connections or lie most often on the shortest
  path between others (betweenness). These describe the collected data: an
  entity with many connections is well documented, not necessarily important.
* **Entities in more than one investigation**, with links to each.

## Reports

**Reports and Evidence** (`/reports`) and an investigation's **Reports** tab
turn what an investigation holds into a document you can hand on.

![Reports](images/reports.png)

1. Choose the investigation (in the tab it is the open one), the report and
   the format:

   | Report | What it holds | Formats |
   |---|---|---|
   | Case summary | The investigation, its scope and indicators, supported findings, open candidates, the evidence they cite, method and limitations | HTML, PDF, JSON, CSV, STIX 2.1 |
   | Findings | Each finding with its status, severity and the evidence it cites | HTML, PDF, JSON, CSV, STIX 2.1 |
   | Evidence register | Every evidence record: source, times, what it says, hashes, reviews | HTML, PDF, JSON, CSV, STIX 2.1 |
   | Entities | The entities the evidence is about, with counts and sources | HTML, PDF, JSON, CSV, STIX 2.1 |
   | Collection log | Every lookup that ran, its provider and outcome | HTML, PDF, JSON, CSV |

2. Choose a **marking** (TLP:CLEAR, GREEN, AMBER or RED), printed at the top
   and bottom of every page. Leave **Mask credentials** on unless the reader
   needs the values: keys, tokens and passwords found in evidence then appear
   as `***`. Turning it off shows a warning and is recorded.
3. **Generate**. The report is stored encrypted; the page shows its file name
   and SHA-256, and the list below shows every report you may see.

Every evidence record in a report has a reference (E1, E2, …) with its
identifier and content hash, and every finding lists the references it cites.
Supported findings are kept apart from candidates; rejected ones appear only if
you tick **List rejected findings**. Evidence from the simulated provider is
counted and labelled: such a report says on its first page that it contains
test data, not real findings. Raw provider responses are never included, only
their hashes.

A report shows only what its reader may see. Downloads are checked against the
stored hash and recorded in the audit log, as are generation and deletion. You
can delete a report you generated, or any report of a case you can change. The
PDF uses the standard PDF fonts, so characters outside Western European
scripts appear as `?` (the PDF says so); the HTML and JSON forms keep them.
STIX bundles describe what was observed and the findings as notes; they never
contain indicators of compromise.

## Integrations

The catalogue of data sources and tools OmniOSINT is designed to use (Shodan,
Censys, VirusTotal, NVD and many more), with each one's access model, the phase
that integrates it, and notes about tiers and limits. Filter by category,
status or text.

**Adapters** lists the provider adapters that exist (21 real providers, and
the simulated provider when it is enabled) with their capabilities, status and
today's usage, and runs a health check on request. A source turned off by
offline mode says so. An adapter labelled **Not verified live** was built from
the provider's documentation and has not yet been run against the live service
(the six keyed internet asset providers, until their live checks pass).

Each adapter lists the credentials it uses: stored, missing, or optional and
not set, with where the account holder finds the value. Administrators can
paste a key into the password field and **Save** it, or **Remove** it. The
value goes to the protected secret store on this computer and is never shown
again; the audit trail records who set or removed which key, never the value.
A health check then shows whether the provider accepts the key and, where the
provider documents it, the plan and what is left (Shodan query credits, Censys
credits, ZoomEye points).

## Administration and Settings

What you see depends on your role.

| Page | Who | What |
|---|---|---|
| My account | Everyone | Profile, permissions, password change, theme, active sessions (end any of them) |
| Users | `users:read`; changes need `users:manage` | Create, edit, deactivate, delete, reset passwords, clear lockouts |
| Roles | `roles:read` | The built-in roles and their permissions |
| Scopes | `scopes:read`; changes need `scopes:manage` | Record, check and revoke scopes for active work |
| Audit log | `audit:read` | Every security-relevant action; filter by category, outcome, target, actor and action, open an entry for its details, and **Export CSV** for every matching entry (the export is itself recorded) |
| System status | `system:read` | Component checks, version, runtime and data folder |

Built-in roles:

| Role | Purpose |
|---|---|
| administrator | Everything, including user management, recording scopes, approving active jobs and unmasked raw responses |
| analyst | Search, run collection, read evidence (masked raw responses) and scopes, create investigations, review evidence |
| auditor | Read-only: users, roles, audit log, system status, collection history, evidence, scopes and every investigation |
| viewer | Read-only access to the investigations they are members of |

OmniOSINT never lets the last active administrator be deactivated, demoted or
deleted. A deleted account cannot sign in again and its username cannot be
reused, so the audit log stays unambiguous.

## Command line

Everything the scripts do is available as `omniosint` (inside `.venv`):

```text
omniosint classify INPUT | --file PATH
omniosint search INPUT [--type T] [--mode active --scope ID]
omniosint investigate INPUT [--type T] [--mode passive|active] [--scope ID]
                      [--provider P ...] [--include-paid] [--force-refresh]
                      [--case CASE] [--dry-run] [--wait | --no-wait] [--json]
omniosint jobs list | show | approve | cancel | retry
omniosint evidence list | show [--raw]
omniosint profile INPUT [--type T] [--module M] [--json]
omniosint sbom import PATH [--check | --no-check] [--run-here] [--case CASE] [--json]
omniosint file analyse PATH [--ocr | --no-ocr] [--case CASE] [--json]
omniosint file status
omniosint graph show CASE [--depth N] [--all-evidence] [--include-rejected] [--json]
omniosint graph export CASE --format json|graphml|nodes.csv|edges.csv [-o FILE]
omniosint graph path FROM TO [--case CASE] [--max-depth N] [--json]
omniosint topology import PATH --scope ID [--format F] [--device NAME]
                      [--device-type T] [--case CASE] [--json]
omniosint topology networks | inventory --scope ID
omniosint ai status | list [--case CASE] | show ID | cancel ID | run
omniosint ai start --case CASE --as USER --objective TEXT [--provider P] [--json]
omniosint ai plan ID --approve | --reject [--step N ...] [--note TEXT]
omniosint ai decide ID CALL_ID --approve | --deny [--note TEXT]
omniosint monitoring watches | alerts [--case ID] [--status S ...] | run-due [--json]
omniosint history ENTITY_ID [--json]
omniosint workflow list [--archived] | save FILE --as USER [--id WORKFLOW] | run WORKFLOW --case ID --as USER --input VALUE ... | runs [--case ID] | show RUN | retry RUN --as USER | cancel RUN | run-pending [--json]
omniosint analytics overview [--days N] [--json]
omniosint scopes list | create | revoke
omniosint cases list | show | create | status | archive | reopen | duplicate
                add-indicator | note | attach | member | remove-member | scope
                activity | compare | export | delete | restore
omniosint start | stop | restart | status
omniosint doctor
omniosint db check | upgrade | current | bootstrap
omniosint admin create-user | list-users | reset-password | setup-token
omniosint secrets set | list | delete
omniosint config show | paths | validate | set | unset
omniosint report types | generate --case CASE --as USER --type T --format F [--tlp L]
                 [--no-redact] [--notes] [--rejected] [-o FILE] | list [--case CASE]
                 | download ID --as USER -o FILE | delete ID --as USER
omniosint backup create [--no-raw-responses] [--encrypt] | list | verify | restore
omniosint providers list | test
omniosint openapi
```

* `classify` works offline. `--file` classifies a file from its first bytes.
* `search` shows the plan without collecting anything. `investigate` runs it:
  the worker does the work (start OmniOSINT first), and `--wait` (the default)
  shows the results when the jobs finish.
* `scopes create` needs `--confirm-authorization`, your statement that written
  authorisation exists for every target listed.
* `investigate --case CASE-2026-0001` collects for an investigation; cases are
  named by reference or id. `cases export CASE -o file.json` writes the export
  and prints its SHA-256; `--include-raw` adds the raw responses, masked.
* `profile example.com` prints the profile of something already collected
  (the same sections, facts and evidence ids as the web page); `--type`
  chooses the reading when the input could be several things; `--module
  exposure` shows an address's or a domain's internet exposure instead of its
  main profile.
* `graph show` prints a case's relationships with their status and sources;
  `graph path` finds the shortest paths between two entities, named by id,
  `type:value` or value. Exports are recorded in the audit trail.
* `providers test` runs the health check of each adapter that can be tested:
  status 0 when all pass, 1 when one fails, 2 when there was nothing to test.

Commands run as the local operator (recorded in the audit trail as `cli`),
except `ai start`, whose session runs as the user named with `--as`, with
that user's permissions.
`report generate` also runs as the user named with `--as`, and the report
shows only what that user may see.
* `backup create --encrypt` asks for a passphrase twice (or reads
  `OMNIOSINT_BACKUP_PASSPHRASE`) and writes only the sealed `.zip.enc` file;
  `verify` and `restore` ask for it when the archive is encrypted. The
  passphrase is not stored anywhere: without it the backup cannot be opened.
