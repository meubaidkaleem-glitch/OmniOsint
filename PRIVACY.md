# Privacy

OmniOSINT processes information about organisations, infrastructure and,
sometimes, people. This document states what the software stores, where, what
leaves the machine, and the rules built into it. It describes the software; it
is not legal advice, and whoever operates OmniOSINT is responsible for having a
lawful basis for each investigation.

## Where data lives

Everything is stored locally, under the control of the person running it:

| Data | Location |
|---|---|
| Accounts, sessions, audit trail, search history, collection requests and jobs, evidence and entities, scopes, investigations (members, indicators, findings, notes, evidence reviews) | The PostgreSQL database you configure |
| Configuration, logs, backups, secret store | The data directory: `%LOCALAPPDATA%\OmniOSINT` on Windows, `~/.local/share/OmniOSINT` on Linux |
| Raw provider responses (Phase 2) and uploaded files (Phase 9) | The data directory (`data/storage/objects`), encrypted at rest with AES-256-GCM under a key in the secret store |

OmniOSINT has no telemetry, analytics or update check. It does not contact any
server operated by the project.

## What leaves the machine

Only what an investigation requires, and only to the provider that serves it:

* **Classification always happens locally**, and nothing is sent until the
  analyst runs a collection plan. The plan names every provider that will run.
* **Since Phase 4**, running a plan sends the indicator (a domain, an address,
  an AS number, the domain of an email address, a username) to each provider
  the plan selected, and to nobody else. What each provider receives is listed
  in [PROVIDERS](docs/PROVIDERS.md#integrated-providers-phase-4), and the
  module pages say it before you collect ("Sends the domain to: ..."). An email
  address's checks query DNS for its domain; the address itself is not sent.
  Phone numbers are never sent anywhere: libphonenumber runs on this computer.
* **Since Phase 5**, internet asset providers (Shodan, Shodan InternetDB,
  Censys, FOFA, ZoomEye, Netlas, ONYPHE) receive the address or domain you
  look up, when the plan includes them. They answer from their own scan
  records; nothing is sent to the host itself. Keyed lookups that cost credits
  wait for approval, so they never run unnoticed.
* **Since Phase 6**, threat intelligence services (VirusTotal, AbuseIPDB,
  GreyNoise, AlienVault OTX, URLhaus, ThreatFox, MalwareBazaar) receive the
  address, domain, URL or file hash you look up, when the plan includes them.
  Only lookups are made: nothing is ever submitted for scanning, no file is
  uploaded and no sample is downloaded. Their keys identify your account, so
  the service knows which account asked about what. Vulnerability sources
  (NVD, CISA KEV, EPSS, MITRE's CWE catalogue, OSV) receive a vulnerability
  identifier, or a package URL with its version.
* **Imported SBOMs stay on this computer.** The file is stored encrypted as
  evidence. When you leave "Check the components against OSV" on, only the
  package URLs and versions of its components are sent to OSV (api.osv.dev);
  the file, its name, the product it describes and components without a
  package URL are not. Turn the check off to send nothing.
* **Since Phase 8**, network discovery sends packets only to the addresses
  and ports of an authorised scope, after approval: Nmap probes and SNMP
  requests (with the community string you stored) go to your own devices,
  never to a third party. Imported network files stay on this computer,
  encrypted as evidence. Inventories hold device names, descriptions,
  addresses and MAC addresses as the devices reported them; SNMP's sysContact
  (often a person's name and email address) is never read. Cloud range checks
  download each operator's published range list (AWS, Google Cloud, Oracle
  Cloud, Cloudflare, Fastly, DigitalOcean) and compare addresses locally:
  the address you look up is not sent to the operator, and private addresses
  are never checked.
* **Since Phase 9**, submitted images and documents stay on this computer,
  encrypted as evidence, and are parsed locally; OCR uses your own Tesseract.
  Nothing a file links to is fetched. Organisation lookups send the LEI or
  name to GLEIF (and, with a key, the name to Companies House); news lookups
  send the organisation's name to GDELT; research lookups send the DOI to
  Crossref and OpenAlex, and the ORCID iD to ORCID and OpenAlex. Place names
  send the coordinates being investigated or the text you searched to
  the Nominatim service set in `geo.nominatim_url`. Map tiles, when an
  administrator turns them on, are fetched by your browser from the tile
  server, which then learns which areas you view.
* **DNS queries go to the resolvers you choose**: the system's by default,
  specific resolvers (`dns.resolvers`), or a DNS-over-HTTPS service
  (`dns.doh_url`), which keeps the queries from the local network but shows
  them to that service.
* **Private and reserved targets are never sent.** Loopback, private,
  link-local, documentation and other special-use addresses, and names under
  reserved suffixes, are skipped when the plan is made.
* **Offline mode** (`collection.offline_mode`) turns off every provider that
  uses the network. Nothing leaves the computer; only local sources run.
* **Provider keys** identify your account to that provider, so the provider
  knows which account looked up what. Optional keys (Cert Spotter, GitHub,
  GitLab) can be left unset to use the public interfaces anonymously; the
  internet asset providers other than InternetDB need one. Keys stay in the
  protected secret store on this computer and are sent only to their own
  provider.
* **Some lookups disclose the target to third parties by their nature.**
  Submitting a URL to a scanning service, for instance, makes that service fetch
  it and may publish the result. Such operations are treated as active, shown as
  such, and need approval.
* **Since Phase 11**, watches send their indicator to the same providers a
  search would, on a schedule, until they are paused or deleted. A lookalike
  watch sends up to three DNS questions per generated name to the resolver in
  use; a feed watch fetches only the feed address. Notifications go to the
  webhook or mailbox an administrator configured and, by default, carry no
  case data: the severity, the watch's name, identifiers and a link.
* **Since Phase 12**, a workflow run sends its indicators, and the related
  entities its extract stages take from the evidence, to the providers its
  collect stages use, exactly as searches would; nothing else leaves the
  computer. Analytics are computed locally from records the reader may see.
* **Since 1.0.0**, a user can turn on system notifications for new alerts in
  their browser. The notification goes to that computer's notification centre
  only, through the browser, and holds counts only, never a case, watch or
  indicator.
* **Since Phase 13**, reports are generated locally and sent nowhere; a report
  leaves the computer only when someone downloads it and passes it on. It
  holds only what its generator may see, masks credentials by default, never
  includes raw responses and carries the TLP marking chosen. Every generation,
  download and deletion is recorded with the file's hash.
* **Cloud AI models** receive case content only when an administrator has turned
  local-only mode off and stored a key, and the case's owner has consented for
  that case after reading the provider's data note (stored with the consent).
  Local-only mode, the default, prevents it entirely. What is sent is the
  objective, the agents' instructions and the results of the tools the model
  called: case details, profiles and evidence summaries, masked for secrets and
  cut to `ai.tool_result_chars`. Anthropic's Claude Opus 5.6 requires 30-day
  data retention by Anthropic. A local model receives the same, but only on
  an address in `ai.local.allowed_networks`.

## Rules built into the software

1. **Public and authorised sources only.** No access to private accounts,
   mailboxes, subscriber records or anything behind a login or access control.
2. **People are evidence-backed public references, not inferred identities.** A
   person entity exists only because a public source names them, and links to
   that source.
3. **Matches are candidates.** The same username, name, avatar or location never
   merges two records automatically. An analyst decides, with a rationale and
   the evidence that shows they are one (evidence reviewed as verified for
   people and organisations); every merge is audited and can be undone. In
   the relationship graph, inferences (a number's range holder, a matching
   account) stay candidates until an analyst verifies them against verified
   evidence, and only that is shown as confirmed.
4. **Estimates are labelled.** IP geolocation is shown as approximate, with
   its precision, and never as an address. Carrier data is shown as the
   original range allocation, not subscriber identity. Hosting and mail
   providers recognised from host names are labelled as derived.
5. **Individuals are not profiled from registry records.** RDAP observations
   and profiles keep organisations, roles and abuse contacts, and leave out
   the names and contact details of individuals. The registry's answer itself
   is kept as received, encrypted like every raw response, because it is the
   evidence; it can contain what the registry published about a person (most
   registries now withhold it). Platform profiles keep only what the public
   profile shows. An account whose holder asked not to be indexed (Mastodon's
   `noindex` or `discoverable: false`) is recorded only as existing, and its
   details are not stored at all, not even in the raw answer.
6. **No tracking.** There is no live location tracking of people or phones.
   A location on the map says what kind it is (stated in a file, an IP
   estimate, a place looked up), and a position in a photo is never presented
   as where a person was.
7. **Sensitive values are redacted by default** in views, exports and logs.
   Credential-like fields in raw responses are masked; seeing them needs a
   separate permission and is audited. Credentials typed into a search are
   removed before anything is stored.
8. **AI output is never evidence.** A model's findings cite the evidence they
   rest on and are checked against it; unsupported statements are flagged.
   Nothing a model writes becomes a case finding unless an analyst promotes it,
   and AI sessions are deleted with their investigation.
9. **Investigations are need-to-know.** A case, and everything collected for it,
   is visible to its members only, and to auditors and administrators for
   oversight. Other users cannot find it, its collection history, its evidence
   or the entities it touched, and do not even learn that a cached lookup exists.
10. **Exports are deliberate and recorded.** A case export leaves raw responses
   out unless asked, includes them only masked, and is audited with the hash of
   the file. Graph exports (JSON, GraphML, CSV) are audited too; they carry
   entity labels and evidence identifiers, not raw responses. PNG and SVG
   images are drawn in the browser from what is on screen. Once downloaded, the
   file is the operator's to protect, like a backup.
11. **The graph shows only what the reader may see.** A relationship's
   status is worked out from the evidence that reader may see; analyst
   assertions are visible only in their case; a graph snapshot is kept with
   its case and purged with it.
12. **Contact details in public records are not kept.** ORCID records are
   stored without their e-mail and postal addresses, GLEIF records of sole
   proprietors without their addresses, and company officers are never looked
   up. Names in a file's metadata are shown with the file and never become
   people.

## Retention and deletion

| Data | Default |
|---|---|
| Expired sessions | Removed 7 days after expiry |
| Audit trail | Kept; `audit.retention_days` (at least 30) deletes older entries, and each purge is recorded |
| Generated reports | Kept until deleted; `reports.retention_days` deletes older ones and their files |
| Search history | The newest 200 searches per user; users can clear their own |
| Raw provider responses | 90 days (`collection.raw_retention_days`), then deleted; the evidence keeps their hash. Kept for as long as a finding cites evidence derived from them |
| Investigations | Until deleted. A deleted investigation can be restored for 30 days (`cases.deleted_retention_days`); then its members, indicators, attachments, findings, notes, graph snapshots and relationship assertions are purged |
| Evidence and entities | Kept: evidence is append-only, and the same observation may support several investigations. Erasure by subject is not built yet |

Deleting a user deactivates the account and keeps the username reserved, so
earlier audit entries remain attributable.

Deleting an investigation (Phase 3) removes it from every list at once and
purges its own records after the restore window. It does not remove evidence,
the raw responses behind it (those follow their own retention), collection
requests (they are kept, unlinked from the case) or audit entries. Erasing
everything known about one person or identifier, across investigations and
including evidence, needs an audited purge that the append-only stores allow
only to the retention job. It is **not built**: Phase 13 added retention for
audit entries and reports, not erasure of evidence by subject. Until it is, a
request to erase one person's data has to be handled by deleting the
investigations concerned and, for evidence, by an administrator working in the
database, which the append-only triggers make deliberate.

## Account data

For each user account OmniOSINT stores a username, a display name, an optional
email address, a password hash, sign-in timestamps, and for each session the IP
address and browser user agent as seen by the local server. Audit entries record
who did what and when.

## Backups

Backups contain the whole database, including password hashes and case data,
the generated reports and, unless created with `--no-raw-responses`, the raw
provider responses. Created with `--encrypt`, a backup is sealed with a
passphrase you choose (scrypt and AES-256-GCM) and unreadable without it;
OmniOSINT does not keep the passphrase. Without `--encrypt` everything in it is
readable: store it on an encrypted volume and control who can read it.
