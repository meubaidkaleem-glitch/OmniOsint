import { ArrowRight, Play, Search, Upload } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { useImportSbom, useModules, useProfileLookup, useRecentEntities, useSboms } from "@/api/intelligence";
import { useClassify, useSubmitCollection } from "@/api/queries";
import type { CandidateOut, ModuleOut, PlanRequest } from "@/api/types";
import { useCan, useShell } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Input } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { formatDateTime } from "@/lib/format";
import { FileList, FilePanel } from "@/pages/files/FilePanel";
import { MapWorkspace } from "@/pages/geo/MapWorkspace";
import { PROVIDER_STATUS, costLabel, sectionProfilePath, type IntelligenceSection } from "@/lib/intelligence";

type Section = IntelligenceSection;

const EXAMPLES: Record<Section, string> = {
  infrastructure: "example.com, 192.0.2.10, AS64500...",
  identity: "name@example.com, +44 20 7946 0000, a username...",
  internet_assets: "192.0.2.10, example.com...",
  threat: "192.0.2.10, example.com, a URL, a file hash...",
  vulnerability: "CVE-2021-44228...",
  software_supply_chain: "pkg:npm/lodash@4.17.20, pypi:requests...",
  image_document: "the SHA-256 of a file you submitted...",
  geospatial: "coordinates such as 51.5007, -0.1246...",
  social_media: "an organisation name, an LEI, a DOI or an ORCID iD...",
};

/** The module that collects for a classifier reading in this section, if any. */
function moduleFor(modules: ModuleOut[], candidate: CandidateOut): ModuleOut | undefined {
  return modules.find((module) => module.indicator_types.includes(candidate.type));
}

export function IntelligencePage({ section }: { section: Section }) {
  const { features } = useShell();
  const feature = features.get(section);
  const modules = useModules();
  const inSection = (modules.data?.items ?? []).filter((module) => module.section === section);
  const entityTypes = inSection.flatMap((module) => module.entity_types);
  const recent = useRecentEntities(entityTypes);

  return (
    <>
      <PageHeader
        title={feature?.title ?? section}
        description={feature?.summary}
        meta={feature ? `Phase ${feature.phase} · ${feature.status === "partial" ? "Partly available" : "Available"}` : undefined}
      />
      {modules.data?.offline_mode ? (
        <Notice tone="warn" className="mb-4" title="Offline mode is on">
          Nothing is sent to network services, so only sources that run on this computer can collect. An administrator
          can turn offline mode off (collection.offline_mode).
        </Notice>
      ) : null}
      {section === "geospatial" ? (
        <div className="mb-5">
          <MapWorkspace />
        </div>
      ) : null}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="space-y-5">
          {section === "image_document" ? <FilePanel /> : <Lookup section={section} modules={inSection} />}
          {section === "software_supply_chain" ? <SbomImport /> : null}
          {section === "image_document" ? <FileList /> : null}
          {modules.isPending ? (
            <Skeleton className="h-48" />
          ) : modules.isError ? (
            <ErrorState error={modules.error} onRetry={() => void modules.refetch()} />
          ) : (
            inSection.map((module) => <ModuleCard key={module.key} module={module} />)
          )}
        </div>
        <aside className="space-y-5">
          <Panel title="Recently seen" description="Names, addresses and accounts the evidence is about or mentions, newest first.">
            {recent.isPending ? (
              <Skeleton className="h-24" />
            ) : !recent.data?.length ? (
              <p className="text-sm text-fg-muted">Nothing collected yet.</p>
            ) : (
              <ul className="space-y-1.5 text-sm">
                {recent.data.map((entity) => (
                  <li key={entity.id} className="flex items-baseline gap-2">
                    <span className="w-24 shrink-0 text-xs text-fg-subtle">{entity.label}</span>
                    <Link className="min-w-0 break-all text-accent hover:underline" to={sectionProfilePath(section, entity.id)}>
                      {entity.display_name}
                    </Link>
                    {entity.is_simulated ? <Badge tone="warn">Simulated</Badge> : null}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
          {feature?.limitations ? (
            <Panel title="Not yet available">
              <p className="text-sm text-fg-muted">{feature.limitations}</p>
            </Panel>
          ) : null}
        </aside>
      </div>
    </>
  );
}

function Lookup({ section, modules }: { section: Section; modules: ModuleOut[] }) {
  const can = useCan();
  const navigate = useNavigate();
  const classify = useClassify();
  const submit = useSubmitCollection();
  const [text, setText] = useState("");
  const [chosen, setChosen] = useState<CandidateOut | null>(null);
  const readings = (classify.data?.candidates ?? []).filter((candidate) => moduleFor(modules, candidate));
  const reading = chosen ?? (readings.length === 1 ? readings[0] : undefined);
  const module = reading ? moduleFor(modules, reading) : undefined;
  const existing = useProfileLookup(module?.key ?? null, reading?.value ?? null);
  const runnable = (module?.providers ?? []).filter((provider) => provider.status === "available");

  function lookUp(event: FormEvent) {
    event.preventDefault();
    setChosen(null);
    if (text.trim()) classify.mutate({ input: text.trim() });
  }

  function collect(forceRefresh: boolean) {
    if (!reading || !module) return;
    const request: PlanRequest = {
      input: reading.value,
      type: reading.type,
      mode: "passive",
      strategy: "free_first",
      force_refresh: forceRefresh,
      providers: runnable.map((provider) => provider.provider_id),
    };
    submit.mutate(request, {
      onSuccess: (created) => {
        const path = created.entity_id
          ? `${sectionProfilePath(section, created.entity_id)}?request=${created.id}`
          : `/search/requests/${created.id}`;
        void navigate(path);
      },
    });
  }

  return (
    <Panel title="Look up" description={`Enter ${EXAMPLES[section]}`} bodyClassName="space-y-3">
      <form onSubmit={lookUp} className="flex gap-2">
        <Input aria-label="Indicator to look up" placeholder={EXAMPLES[section]} value={text} onChange={(event) => setText(event.target.value)} />
        <Button type="submit" variant="primary" icon={<Search className="size-4" />} loading={classify.isPending} disabled={!text.trim()}>
          Look up
        </Button>
      </form>
      <FormError error={classify.error} />
      {classify.data && !readings.length ? (
        <Notice tone="info" title="Not something this section covers">
          {classify.data.message} Try{" "}
          <Link className="text-accent hover:underline" to={`/search?q=${encodeURIComponent(text.trim())}`}>
            Universal Search
          </Link>
          .
        </Notice>
      ) : null}
      {readings.length > 1 && !chosen ? (
        <fieldset className="space-y-1.5">
          <legend className="mb-1 text-sm text-fg">Which do you mean?</legend>
          {readings.map((candidate) => (
            <label key={`${candidate.type}:${candidate.value}`} className="flex items-center gap-2 text-sm">
              <input type="radio" name="reading" onChange={() => setChosen(candidate)} />
              <span className="text-fg">{candidate.label}</span>
              <span className="text-fg-muted">{candidate.display}</span>
            </label>
          ))}
        </fieldset>
      ) : null}
      {reading && module ? (
        <div className="space-y-2 rounded-md border border-line p-3">
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <Badge tone="accent">{reading.label}</Badge>
            <span className="break-all font-medium text-fg">{reading.display}</span>
          </div>
          {existing.data ? (
            <p className="text-sm text-fg-muted">
              Already collected.{" "}
              <Link className="text-accent hover:underline" to={sectionProfilePath(section, existing.data.entity.id)}>
                Open the profile <ArrowRight className="inline size-3.5" />
              </Link>
            </p>
          ) : null}
          {!runnable.length ? (
            <p className="text-sm text-fg-muted">No source for this module can run in this installation.</p>
          ) : can("collection:run") ? (
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" icon={<Play className="size-4" />} loading={submit.isPending} onClick={() => collect(Boolean(existing.data))}>
                {existing.data ? "Collect again" : "Collect"} from {runnable.length} source{runnable.length === 1 ? "" : "s"}
              </Button>
              <span className="text-xs text-fg-muted">{disclosure(reading.label, runnable)}</span>
            </div>
          ) : (
            <p className="text-sm text-fg-muted">Collecting needs the collection:run permission.</p>
          )}
          <FormError error={submit.error} />
        </div>
      ) : null}
    </Panel>
  );
}

/** Exactly who receives the value: network sources by name, or nobody. */
function disclosure(label: string, providers: ModuleOut["providers"]): string {
  const unique = (names: string[]) => names.filter((name, index) => names.indexOf(name) === index);
  const remote = unique(providers.filter((provider) => provider.uses_network).map((provider) => provider.provider_name));
  const local = unique(providers.filter((provider) => !provider.uses_network).map((provider) => provider.provider_name));
  const what = label.toLowerCase();
  if (!remote.length) return `Runs on this computer (${local.join(", ")}): the ${what} is not sent anywhere.`;
  const sent = `Sends the ${what} to: ${remote.join(", ")}.`;
  const costly = providers.filter((provider) => costLabel(provider.cost)).length;
  const approval = costly
    ? ` ${costly} lookup${costly === 1 ? " uses" : "s use"} credits or has an unstated cost and waits for approval.`
    : "";
  return (local.length ? `${sent} ${local.join(", ")} runs on this computer.` : sent) + approval;
}

function ModuleCard({ module }: { module: ModuleOut }) {
  return (
    <Panel title={module.title} description={module.summary} bodyClassName="space-y-3">
      {module.providers.length ? (
        <ul className="space-y-1.5 text-sm">
          {module.providers.map((provider) => {
            const status = PROVIDER_STATUS[provider.status] ?? { label: provider.status, tone: "neutral" as const };
            return (
              <li key={provider.capability_id} className="flex flex-wrap items-baseline gap-2">
                <Badge tone={status.tone}>{status.label}</Badge>
                <span className="text-fg">{provider.capability_name}</span>
                <span className="text-xs text-fg-subtle">{provider.provider_name}</span>
                {costLabel(provider.cost) ? <span className="text-xs text-fg-subtle">· {costLabel(provider.cost)}</span> : null}
                {!provider.verified_live ? (
                  <span title="Built from the provider's documentation; not yet run against the live service.">
                    <Badge tone="neutral">Not verified live</Badge>
                  </span>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : (
        <EmptyState title="No source yet" />
      )}
      {module.caveats.length ? (
        <ul className="list-disc space-y-0.5 pl-4 text-xs text-fg-muted">
          {module.caveats.map((caveat) => (
            <li key={caveat}>{caveat}</li>
          ))}
        </ul>
      ) : null}
    </Panel>
  );
}


/** Import an SBOM file (CycloneDX or SPDX JSON) and list the ones imported. */
function SbomImport() {
  const can = useCan();
  const navigate = useNavigate();
  const sboms = useSboms();
  const upload = useImportSbom();
  const [file, setFile] = useState<File | null>(null);
  const [check, setCheck] = useState(true);
  const [notQueued, setNotQueued] = useState<{ message: string; path: string } | null>(null);

  function send(event: FormEvent) {
    event.preventDefault();
    if (!file) return;
    setNotQueued(null);
    upload.mutate(
      { file, check },
      {
        onSuccess: (result) => {
          const path = sectionProfilePath("software_supply_chain", result.document_entity_id);
          if (check && !result.check_request_id && result.check_message) {
            // Imported, but the check could not be queued: say why before moving on.
            setNotQueued({ message: result.check_message, path });
            return;
          }
          void navigate(result.check_request_id ? `${path}?request=${result.check_request_id}` : path);
        },
      },
    );
  }

  return (
    <Panel
      title="SBOMs"
      description="Import a software bill of materials to map its components and dependencies and check their versions against OSV."
      bodyClassName="space-y-3"
    >
      {can("collection:run") ? (
        <form onSubmit={send} className="space-y-2 rounded-md border border-line p-3">
          <label className="block text-sm text-fg">
            SBOM file (CycloneDX 1.2-1.6 or SPDX 2.2/2.3, JSON)
            <input
              type="file"
              accept=".json,application/json"
              aria-label="SBOM file"
              className="mt-1 block w-full text-sm text-fg-muted file:mr-3 file:rounded file:border file:border-line file:bg-surface-2 file:px-2 file:py-1 file:text-fg"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </label>
          <label className="flex items-center gap-2 text-sm text-fg">
            <input type="checkbox" checked={check} onChange={(event) => setCheck(event.target.checked)} />
            Check the components against OSV
          </label>
          <p className="text-xs text-fg-muted">
            The file is kept encrypted as evidence; nothing in it is run or fetched.
            {check ? " The package URLs and versions of its components (not the file) are sent to OSV (api.osv.dev)." : ""}
          </p>
          <Button type="submit" variant="primary" icon={<Upload className="size-4" />} loading={upload.isPending} disabled={!file}>
            Import
          </Button>
          <FormError error={upload.error} />
          {notQueued ? (
            <Notice tone="warn" title="Imported without an OSV check">
              {notQueued.message}{" "}
              <Link className="text-accent hover:underline" to={notQueued.path}>
                Open the SBOM
              </Link>
            </Notice>
          ) : null}
        </form>
      ) : (
        <p className="text-sm text-fg-muted">Importing an SBOM needs the collection:run permission.</p>
      )}
      {sboms.isPending ? (
        <Skeleton className="h-16" />
      ) : sboms.isError ? (
        <ErrorState error={sboms.error} onRetry={() => void sboms.refetch()} />
      ) : !sboms.data.items.length ? (
        <p className="text-sm text-fg-muted">No SBOM imported yet.</p>
      ) : (
        <ul className="space-y-1.5 text-sm">
          {sboms.data.items.map((item) => (
            <li key={item.evidence_id} className="flex flex-wrap items-baseline gap-2">
              <Link
                className="min-w-0 break-all text-accent hover:underline"
                to={sectionProfilePath("software_supply_chain", item.document_entity_id)}
              >
                {item.name ?? item.file_name ?? item.sha256.slice(0, 12)}
              </Link>
              <span className="text-xs text-fg-subtle">
                {item.format} · {item.components ?? "?"} components · {formatDateTime(item.imported_at)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
