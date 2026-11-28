/** The read-only tabs of an investigation: entities, timeline, tasks, activity,
 * and the tabs whose engines arrive in later phases. */
import { CircleDashed } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { useCaseActivity, useCaseEntities, useCaseRequests, useCaseTimeline } from "@/api/cases";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState } from "@/components/ui/feedback";
import { Badge, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { JOB_STATUS, REQUEST_STATUS, statusOf, useTypeLabel } from "@/lib/collection";
import { PLANNED_LABEL } from "@/lib/status";
import { cn, formatDateTime, humanizeAction } from "@/lib/format";
import { profilePath } from "@/lib/intelligence";
import { useCaseContext } from "@/pages/cases/CaseLayout";
import { resultText } from "@/pages/search/RequestPage";

export function EntitiesTab() {
  const { caseId } = useCaseContext();
  const can = useCan();
  const entities = useCaseEntities(caseId);
  if (entities.isPending) return <Skeleton className="h-48" />;
  if (entities.isError) return <ErrorState error={entities.error} onRetry={() => void entities.refetch()} />;
  if (!entities.data.items.length) {
    return <EmptyState title="No entities yet">Entities appear as indicators are added and evidence is collected or attached.</EmptyState>;
  }
  return (
    <Panel
      title="Entities"
      description="Every entity the indicators and the evidence refer to. Relationships between them arrive with the graph engine (Phase 7)."
      bodyClassName="p-0"
    >
      <div className="overflow-x-auto">
        <Table>
          <THead>
            <TR>
              <TH>Type</TH>
              <TH>Entity</TH>
              <TH>Evidence</TH>
              <TH>First seen</TH>
              <TH>Last seen</TH>
            </TR>
          </THead>
          <TBody>
            {entities.data.items.map((item) => (
              <TR key={item.entity.id}>
                <TD className="whitespace-nowrap text-fg-muted">{item.entity.label}</TD>
                <TD className="break-all">
                  {can("evidence:read") && profilePath(item.entity) ? (
                    <Link className="text-accent hover:underline" to={profilePath(item.entity)!} title="Open the profile">
                      {item.entity.display_name}
                    </Link>
                  ) : (
                    item.entity.display_name
                  )}
                  {item.from_indicator ? <Badge tone="accent" className="ml-2">Indicator</Badge> : null}
                  {item.only_simulated ? <Badge tone="warn" className="ml-2">Simulated</Badge> : null}
                </TD>
                <TD>
                  {item.evidence ? (
                    <Link
                      className="text-accent hover:underline"
                      to={`/investigations/${caseId}/results?q=${encodeURIComponent(item.entity.display_name)}`}
                    >
                      {item.evidence}
                    </Link>
                  ) : (
                    <span className="text-fg-subtle">0</span>
                  )}
                </TD>
                <TD className="whitespace-nowrap text-fg-muted">{item.first_seen ? formatDateTime(item.first_seen) : "-"}</TD>
                <TD className="whitespace-nowrap text-fg-muted">{item.last_seen ? formatDateTime(item.last_seen) : "-"}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
    </Panel>
  );
}

const KIND_TONE = { observation: "accent", collection: "neutral", finding: "ok", status: "warn" } as const;
const KIND_LABEL = { observation: "Observation", collection: "Collection", finding: "Finding", status: "Case" } as const;

export function TimelineTab() {
  const { caseId } = useCaseContext();
  const timeline = useCaseTimeline(caseId);
  const [kinds, setKinds] = useState<string[]>([]);
  if (timeline.isPending) return <Skeleton className="h-48" />;
  if (timeline.isError) return <ErrorState error={timeline.error} onRetry={() => void timeline.refetch()} />;
  const items = timeline.data.items.filter((item) => !kinds.length || kinds.includes(item.kind));
  return (
    <Panel
      title="Timeline"
      description="Observations by the time the source says they were true (or when collected), collection runs, findings and status changes."
      bodyClassName="space-y-3"
    >
      <div className="flex flex-wrap gap-1.5" role="group" aria-label="Show">
        {Object.entries(KIND_LABEL).map(([kind, label]) => {
          const active = kinds.includes(kind);
          return (
            <button
              key={kind}
              type="button"
              aria-pressed={active}
              onClick={() => setKinds(active ? kinds.filter((item) => item !== kind) : [...kinds, kind])}
              className={cn(
                "rounded-full border px-2.5 py-0.5 text-xs",
                active ? "border-accent bg-accent-soft/60 text-fg" : "border-line text-fg-muted hover:text-fg",
              )}
            >
              {label}
            </button>
          );
        })}
      </div>
      {!items.length ? (
        <p className="text-sm text-fg-muted">Nothing to show yet.</p>
      ) : (
        <ol className="relative space-y-3 border-l border-line pl-5">
          {items.map((item, index) => (
            <li key={`${item.at}-${index}`} className="relative">
              <span className="absolute -left-[1.6rem] top-1.5 size-2.5 rounded-full border border-line-strong bg-surface-3" />
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="w-44 shrink-0 text-xs text-fg-subtle">{formatDateTime(item.at)}</span>
                <Badge tone={KIND_TONE[item.kind]}>{KIND_LABEL[item.kind]}</Badge>
                {item.ref_type === "evidence" && item.ref_id ? (
                  <Link className="text-accent hover:underline" to={`/investigations/${caseId}/evidence/${item.ref_id}`}>
                    {item.title}
                  </Link>
                ) : (
                  <span className="text-fg">{item.title}</span>
                )}
                {item.simulated ? <Badge tone="warn">Simulated</Badge> : null}
              </div>
              <p className="ml-0 mt-0.5 text-xs text-fg-muted sm:ml-46">{item.detail}</p>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}

export function TasksTab() {
  const { caseId } = useCaseContext();
  const can = useCan();
  const typeLabel = useTypeLabel();
  const requests = useCaseRequests(caseId);
  if (requests.isPending) return <Skeleton className="h-48" />;
  if (requests.isError) return <ErrorState error={requests.error} onRetry={() => void requests.refetch()} />;
  if (!requests.data.items.length) {
    return (
      <EmptyState title="No collection has run for this investigation">
        Use Collect on an indicator in the Overview, or choose this investigation in Universal Search.
      </EmptyState>
    );
  }
  return (
    <div className="space-y-4">
      {requests.data.items.map(({ request, jobs }) => {
        const status = statusOf(REQUEST_STATUS, request.status);
        return (
          <Panel
            key={request.id}
            title={
              <span className="flex flex-wrap items-center gap-2">
                <span className="break-all">{request.indicator_value}</span>
                <Badge tone={status.tone}>{status.label}</Badge>
                {request.is_simulated ? <Badge tone="warn">Simulated</Badge> : null}
              </span>
            }
            description={`${typeLabel(request.indicator_type)} · ${request.mode} mode · ${formatDateTime(request.created_at)}`}
            actions={
              can("collection:read") ? (
                <Link className="text-xs text-accent hover:underline" to={`/search/requests/${request.id}`}>
                  Jobs, history and approval
                </Link>
              ) : null
            }
            bodyClassName="p-0"
          >
            <Table>
              <THead>
                <TR>
                  <TH>Provider</TH>
                  <TH>Capability</TH>
                  <TH>Status</TH>
                  <TH>Attempt</TH>
                  <TH>Result</TH>
                </TR>
              </THead>
              <TBody>
                {jobs.map((job) => {
                  const jobStatus = statusOf(JOB_STATUS, job.status);
                  return (
                    <TR key={job.id}>
                      <TD className="whitespace-nowrap">
                        {job.provider_id}
                        {job.is_active ? <Badge tone="danger" className="ml-2">Active</Badge> : null}
                      </TD>
                      <TD className="text-fg-muted">{job.capability}</TD>
                      <TD>
                        <Badge tone={jobStatus.tone}>{jobStatus.label}</Badge>
                      </TD>
                      <TD className="text-fg-muted">
                        {job.attempt}/{job.max_attempts}
                      </TD>
                      <TD className={cn("text-xs", job.error ? "text-danger" : "text-fg-muted")}>{resultText(job)}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          </Panel>
        );
      })}
    </div>
  );
}

export function ActivityTab() {
  const { caseId } = useCaseContext();
  const [cursors, setCursors] = useState<Array<string | null>>([null]);
  const activity = useCaseActivity(caseId, cursors[cursors.length - 1] ?? null);
  if (activity.isPending) return <Skeleton className="h-48" />;
  if (activity.isError) return <ErrorState error={activity.error} onRetry={() => void activity.refetch()} />;
  return (
    <Panel title="Activity" description="Everything done in this investigation, from the audit trail." bodyClassName="p-0">
      <div className="overflow-x-auto">
        <Table>
          <THead>
            <TR>
              <TH>When</TH>
              <TH>Action</TH>
              <TH>By</TH>
              <TH>Details</TH>
            </TR>
          </THead>
          <TBody>
            {activity.data.items.map((item) => (
              <TR key={item.id}>
                <TD className="whitespace-nowrap text-fg-muted">{formatDateTime(item.occurred_at)}</TD>
                <TD>
                  <span className="text-fg">{humanizeAction(item.action)}</span>
                  <span className="ml-2 font-mono text-xs text-fg-subtle">{item.action}</span>
                </TD>
                <TD className="text-fg-muted">{item.actor_label}</TD>
                <TD className="max-w-96 truncate text-xs text-fg-subtle">
                  {Object.entries(item.details)
                    .filter(([key]) => key !== "case")
                    .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`)
                    .join(" · ")}
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
      <div className="flex justify-end gap-2 border-t border-line px-4 py-2">
        <Button size="sm" disabled={cursors.length < 2} onClick={() => setCursors(cursors.slice(0, -1))}>
          Newer
        </Button>
        <Button
          size="sm"
          disabled={!activity.data.next_cursor}
          onClick={() => setCursors([...cursors, activity.data.next_cursor])}
        >
          Older
        </Button>
      </div>
    </Panel>
  );
}

export function PlannedTab({ title, phase, text }: { title: string; phase: number; text: string }) {
  return (
    <Panel>
      <div className="flex items-start gap-3">
        <CircleDashed className="mt-0.5 size-5 text-fg-subtle" aria-hidden />
        <div>
          <p className="text-sm font-medium text-fg">
            {title}: {PLANNED_LABEL}
          </p>
          <p className="mt-1 text-sm text-fg-muted">
            Delivered in Phase {phase}. {text}
          </p>
        </div>
      </div>
    </Panel>
  );
}
