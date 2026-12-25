import { useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Info, RefreshCw } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { intelligenceKeys, useModules, useProfile } from "@/api/intelligence";
import { useCollectionRequest, useSubmitCollection } from "@/api/queries";
import type { FactOut, IndicatorType, ProfileOut, SectionOut } from "@/api/types";
import { useCan, useShell } from "@/app/context";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { JOB_STATUS, REQUEST_STATUS, statusOf } from "@/lib/collection";
import { formatDateTime } from "@/lib/format";
import { COVERAGE_STATUS, SECTION_PATH, safeUrl, sectionProfilePath, type IntelligenceSection } from "@/lib/intelligence";

const TONE: Record<string, "ok" | "warn" | "danger"> = { good: "ok", warn: "warn", bad: "danger" };
const UNSETTLED = new Set(["queued", "running", "awaiting_approval"]);
// Indicator type to collect again with, by the module's entity type.
const COLLECT_AS: Record<string, IndicatorType> = {
  domain: "domain",
  subdomain: "domain",
  email: "email",
  phone: "phone",
  username: "username",
  asn: "asn",
  url: "url",
  file_hash: "file_hash",
  vulnerability: "cve",
  package: "package",
};

function isTimestamp(value: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value);
}

/** An address without its scheme, for reading: "github.com/octocat". */
function shortUrl(url: string): string {
  const parsed = new URL(url);
  const path = parsed.pathname === "/" ? "" : parsed.pathname;
  return `${parsed.host}${path}${parsed.search}`;
}

/** One value as it should read: links only for http(s) URLs, dates formatted.
 *  In tables (`compact`) a link reads "open", with the address in its tooltip. */
function Value({ value, compact = false }: { value: unknown; compact?: boolean }): ReactNode {
  if (value === null || value === undefined || value === "") return <span className="text-fg-subtle">-</span>;
  if (Array.isArray(value)) {
    return (
      <span className="flex flex-col">
        {value.map((item, index) => (
          <span key={index} className="break-all">
            <Value value={item} compact={compact} />
          </span>
        ))}
      </span>
    );
  }
  if (typeof value === "object") {
    const record = value as { text?: unknown; url?: unknown };
    const url = safeUrl(record.url);
    const text = record.text ?? record.url;
    return url ? (
      <a href={url} target="_blank" rel="noreferrer noopener" className="break-all text-accent hover:underline">
        {typeof text === "string" && isTimestamp(text) ? formatDateTime(text) : String(text)}
        <ExternalLink className="ml-1 inline size-3" aria-hidden />
      </a>
    ) : (
      <span className="break-all">{String(text ?? JSON.stringify(value))}</span>
    );
  }
  if (typeof value === "string") {
    const url = safeUrl(value);
    if (url) {
      return (
        <a
          href={url}
          target="_blank"
          rel="noreferrer noopener"
          title={url}
          className={compact ? "whitespace-nowrap text-accent hover:underline" : "break-all text-accent hover:underline"}
        >
          {compact ? "open" : shortUrl(url)}
          <ExternalLink className="ml-1 inline size-3" aria-hidden />
        </a>
      );
    }
    if (isTimestamp(value)) return <span className="whitespace-nowrap">{formatDateTime(value)}</span>;
    return <span className="break-words">{value}</span>;
  }
  return <span>{String(value)}</span>;
}

function Sources({ ids }: { ids: string[] }) {
  if (!ids.length) return null;
  return (
    <span className="ml-2 inline-flex flex-wrap gap-1 align-middle">
      {ids.slice(0, 4).map((id, index) => (
        <Link
          key={id}
          to={`/search/evidence/${id}`}
          className="rounded border border-line px-1 text-[11px] text-fg-subtle hover:border-line-strong hover:text-fg"
          title="Open the evidence behind this statement"
        >
          {ids.length === 1 ? "evidence" : `evidence ${index + 1}`}
        </Link>
      ))}
      {ids.length > 4 ? <span className="text-[11px] text-fg-subtle">+{ids.length - 4}</span> : null}
    </span>
  );
}

function FactRow({ fact }: { fact: FactOut }) {
  const tone = fact.tone ? TONE[fact.tone] : undefined;
  return (
    <div className="grid gap-1 border-b border-line py-2 last:border-0 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)]">
      <dt className="text-sm text-fg-muted">{fact.label}</dt>
      <dd className="text-sm text-fg">
        {tone ? <Badge tone={tone} className="mr-2">{fact.tone === "good" ? "good" : fact.tone === "bad" ? "weak" : "note"}</Badge> : null}
        <Value value={fact.value} />
        {fact.derived ? (
          <span className="ml-2 inline-flex items-center gap-1 rounded bg-surface-3 px-1.5 text-[11px] text-fg-muted" title={fact.derived}>
            <Info className="size-3" aria-hidden />
            derived: {fact.derived}
          </span>
        ) : null}
        <Sources ids={fact.evidence_ids} />
      </dd>
    </div>
  );
}

function ProfileSection({ section }: { section: SectionOut }) {
  const empty = !section.facts.length && !section.table?.rows.length;
  return (
    <Panel title={section.title} description={section.description ?? undefined} bodyClassName="space-y-3">
      {empty ? <p className="text-sm text-fg-muted">Nothing collected for this yet.</p> : null}
      {section.facts.length ? <dl>{section.facts.map((fact, index) => <FactRow key={`${fact.label}-${index}`} fact={fact} />)}</dl> : null}
      {section.table?.rows.length ? (
        <div className="max-h-[32rem] overflow-auto rounded-md border border-line">
          <Table>
            <THead>
              <TR>
                {section.table.columns.map((column) => (
                  <TH key={column.key}>{column.label}</TH>
                ))}
                <TH>Source</TH>
              </TR>
            </THead>
            <TBody>
              {section.table.rows.map((row, index) => (
                <TR key={index}>
                  {section.table!.columns.map((column) => (
                    <TD key={column.key} className="align-top text-sm">
                      <Value value={row.cells[column.key]} compact />
                    </TD>
                  ))}
                  <TD className="align-top">
                    <Sources ids={row.evidence_ids} />
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      ) : null}
      {section.note ? <p className="text-xs text-fg-muted">{section.note}</p> : null}
    </Panel>
  );
}

function RequestProgress({ requestId, onSettled }: { requestId: string; onSettled: () => void }) {
  const request = useCollectionRequest(requestId);
  const jobs = request.data?.jobs ?? [];
  const settled = request.data && !jobs.some((job) => UNSETTLED.has(job.status));
  useEffect(() => {
    if (settled) onSettled();
  }, [settled, onSettled]);
  if (!request.data) return null;
  const status = statusOf(REQUEST_STATUS, request.data.request.status);
  return (
    <Panel
      title={
        <span className="flex items-center gap-2">
          Collection <Badge tone={status.tone}>{status.label}</Badge>
        </span>
      }
      actions={
        <Link className="text-xs text-accent hover:underline" to={`/search/requests/${requestId}`}>
          Jobs and history
        </Link>
      }
      className="mb-5"
    >
      <ul className="grid gap-1 text-sm sm:grid-cols-2">
        {jobs.map((job) => {
          const jobStatus = statusOf(JOB_STATUS, job.status);
          return (
            <li key={job.id} className="flex items-center gap-2">
              <Badge tone={jobStatus.tone}>{jobStatus.label}</Badge>
              <span className="text-fg">{job.capability}</span>
              {job.error ? <span className="truncate text-xs text-danger" title={String((job.error as { message?: string }).message ?? "")}>{String((job.error as { message?: string }).message ?? "")}</span> : null}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

export function ProfilePage({ section, module }: { section: IntelligenceSection; module?: string }) {
  const { features } = useShell();
  const { entityId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const requestId = params.get("request");
  const profile = useProfile(entityId, module);
  const client = useQueryClient();

  if (profile.isPending) return <Skeleton className="h-64" />;
  if (profile.isError) return <ErrorState error={profile.error} onRetry={() => void profile.refetch()} />;
  const data = profile.data;
  if (data.module.section !== section) {
    return (
      <Notice tone="info" title="This profile belongs to another section">
        <Link className="text-accent hover:underline" to={sectionProfilePath(data.module.section as IntelligenceSection, data.entity.id)}>
          Open it there
        </Link>
      </Notice>
    );
  }

  return (
    <>
      <PageHeader
        meta={
          <Link className="hover:underline" to={SECTION_PATH[section]}>
            {features.get(section)?.title ?? section} · {data.entity.label}
          </Link>
        }
        title={
          <span className="break-all">
            {data.entity.display_name}
            {data.entity.is_simulated ? (
              <Badge tone="warn" className="ml-2 align-middle">
                Simulated test data
              </Badge>
            ) : null}
          </span>
        }
        description={`Built ${formatDateTime(data.generated_at)} from the evidence you may see.`}
        actions={
          <>
            <Link
              className="inline-flex h-9 items-center rounded-md px-3 text-sm text-accent hover:bg-surface-3"
              to={`/historical/${data.entity.id}`}
            >
              History
            </Link>
            <Link
              className="inline-flex h-9 items-center rounded-md px-3 text-sm text-accent hover:bg-surface-3"
              to={`/graph?entity=${data.entity.id}`}
            >
              Relationship graph
            </Link>
            <CollectAgain profile={data} section={section} />
          </>
        }
      />
      {requestId ? (
        <RequestProgress
          requestId={requestId}
          onSettled={() => {
            void client.invalidateQueries({ queryKey: intelligenceKeys.profile(entityId, module) });
            void client.invalidateQueries({ queryKey: ["intelligence", "recent"] });
          }}
        />
      ) : null}
      {data.caveats.length ? (
        <Notice tone="info" className="mb-5" title="Read with care">
          <ul className="list-disc space-y-0.5 pl-4">
            {data.caveats.map((caveat) => (
              <li key={caveat}>{caveat}</li>
            ))}
          </ul>
        </Notice>
      ) : null}
      {data.simulated_left_out ? (
        <Notice tone="warn" className="mb-5" title="Simulated evidence left out">
          {data.simulated_left_out} simulated observation{data.simulated_left_out === 1 ? " is" : "s are"} about this entity.
          Simulated data is test data and is never used in a profile.
        </Notice>
      ) : null}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,3fr)_minmax(0,1fr)]">
        <div className="space-y-5">
          {data.sections.map((item) => (
            <ProfileSection key={item.key} section={item} />
          ))}
        </div>
        <aside className="space-y-5">
          <Panel title="Sources" description="What this module can collect, and when it last did." bodyClassName="p-0">
            <ul className="divide-y divide-line text-sm">
              {data.coverage.map((item) => {
                const status = COVERAGE_STATUS[item.status] ?? { label: item.status, tone: "neutral" as const };
                return (
                  <li key={item.capability_id} className="space-y-0.5 px-4 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-fg">{item.capability_name}</span>
                      <Badge tone={status.tone}>{status.label}</Badge>
                    </div>
                    <p className="text-xs text-fg-subtle">
                      {item.provider_name}
                      {item.last_collected_at ? ` · ${formatDateTime(item.last_collected_at)}` : ""}
                      {item.status === "unavailable" ? ` · ${item.message}` : ""}
                    </p>
                  </li>
                );
              })}
            </ul>
          </Panel>
          {requestId ? (
            <Button size="sm" onClick={() => setParams({}, { replace: true })}>
              Hide collection progress
            </Button>
          ) : null}
        </aside>
      </div>
    </>
  );
}

function CollectAgain({ profile, section }: { profile: ProfileOut; section: IntelligenceSection }) {
  const can = useCan();
  const navigate = useNavigate();
  const modules = useModules();
  const submit = useSubmitCollection();
  const module = modules.data?.items.find((item) => item.key === profile.module.key);
  const runnable = (module?.providers ?? []).filter((provider) => provider.status === "available");
  const entity = profile.entity;
  const type: IndicatorType | undefined =
    entity.type === "ip_address" ? (entity.canonical_key.includes(":") ? "ipv6" : "ipv4") : COLLECT_AS[entity.type];
  if (!can("collection:run") || !runnable.length || !type) return null;
  return (
    <div className="flex flex-col items-end gap-1">
      <Button
        size="sm"
        icon={<RefreshCw className="size-4" />}
        loading={submit.isPending}
        onClick={() =>
          submit.mutate(
            {
              input: entity.canonical_key,
              type,
              mode: "passive",
              strategy: "free_first",
              force_refresh: true,
              providers: runnable.map((provider) => provider.provider_id),
            },
            { onSuccess: (created) => void navigate(`${sectionProfilePath(section, entity.id)}?request=${created.id}`) },
          )
        }
      >
        Collect again
      </Button>
      <FormError error={submit.error} />
    </div>
  );
}
