/** One watch: its settings, its runs, and its alerts. */
import { Pause, Play, RefreshCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { useAlerts, useDeleteWatch, useRunWatch, useUpdateWatch, useWatch, useWatchRuns } from "@/api/monitoring";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Dialog } from "@/components/ui/overlay";
import { Badge, DefinitionList, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { statusOf } from "@/lib/ai";
import { formatDateTime, formatRelative } from "@/lib/format";
import { ALERT_STATUS, RUN_STATUS, SEVERITY, WATCH_KINDS, intervalLabel } from "@/lib/monitoring";

export function WatchPage() {
  const { watchId = "" } = useParams();
  const can = useCan();
  const navigate = useNavigate();
  const watch = useWatch(watchId);
  const runs = useWatchRuns(watchId);
  const alerts = useAlerts({ watch_id: watchId, status: ["open", "acknowledged", "suppressed"] });
  const update = useUpdateWatch(watchId);
  const run = useRunWatch(watchId);
  const remove = useDeleteWatch();
  const [confirm, setConfirm] = useState(false);

  if (watch.isError) return <ErrorState error={watch.error} onRetry={() => void watch.refetch()} />;
  if (watch.isPending) return <Skeleton className="h-64" />;
  const data = watch.data;
  const manage = can("collection:run");

  return (
    <>
      <PageHeader
        meta={
          <Link className="hover:underline" to="/monitoring">
            Monitoring and Alerts
          </Link>
        }
        title={data.name}
        description={WATCH_KINDS.find((kind) => kind.id === data.kind)?.hint}
        actions={
          manage ? (
            <>
              <Button
                icon={<RefreshCw className="size-4" aria-hidden />}
                loading={run.isPending}
                disabled={!data.enabled}
                onClick={() => run.mutate()}
              >
                Run now
              </Button>
              <Button
                icon={data.enabled ? <Pause className="size-4" aria-hidden /> : <Play className="size-4" aria-hidden />}
                loading={update.isPending}
                onClick={() => update.mutate({ enabled: !data.enabled, clear_providers: false })}
              >
                {data.enabled ? "Pause" : "Resume"}
              </Button>
              <Button variant="danger" icon={<Trash2 className="size-4" aria-hidden />} onClick={() => setConfirm(true)}>
                Delete
              </Button>
            </>
          ) : null
        }
      />
      <div className="space-y-4">
        <FormError error={run.error ?? update.error} />
        {data.paused_reason ? (
          <Notice tone="warn" title="Paused by the scheduler">
            {data.paused_reason} Resuming makes you the user it runs as.
          </Notice>
        ) : null}
        <Panel title="Settings">
          <DefinitionList
            items={[
              ["Watching", <span className="break-all font-mono text-xs">{data.indicator_value}</span>],
              ["Type", data.indicator_type],
              ["Sources", data.providers?.length ? data.providers.join(", ") : "The free passive sources the plan picks"],
              ...(data.keywords.length ? [["Keywords", data.keywords.join(", ")] as [string, string]] : []),
              ["Schedule", data.enabled ? intervalLabel(data.interval_minutes) : "Paused"],
              ["Next run", data.enabled && data.next_run_at ? formatDateTime(data.next_run_at) : "—"],
              [
                "Notify",
                data.notify.length
                  ? `${data.notify.join(", ")}, ${data.notify_min_severity} severity and above`
                  : "No notifications",
              ],
              ["Runs so far", data.runs],
              ["Created", formatDateTime(data.created_at)],
            ]}
          />
        </Panel>
        <Panel title="Alerts" bodyClassName="p-0">
          {alerts.isPending ? (
            <Skeleton className="m-4 h-16" />
          ) : alerts.isError ? (
            <div className="p-4">
              <ErrorState error={alerts.error} />
            </div>
          ) : alerts.data.items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No alerts from this watch">The first run is the baseline; later runs are compared with it.</EmptyState>
            </div>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Severity</TH>
                  <TH>Alert</TH>
                  <TH>Status</TH>
                  <TH>Raised</TH>
                </TR>
              </THead>
              <TBody>
                {alerts.data.items.map((item) => {
                  const level = statusOf(SEVERITY, item.severity);
                  const state = statusOf(ALERT_STATUS, item.status);
                  return (
                    <TR key={item.id}>
                      <TD>
                        <Badge tone={level.tone}>{level.label}</Badge>
                      </TD>
                      <TD>
                        <Link className="text-accent hover:underline" to={`/monitoring/alerts/${item.id}`}>
                          {item.title}
                        </Link>
                      </TD>
                      <TD>
                        <Badge tone={state.tone}>{state.label}</Badge>
                      </TD>
                      <TD className="text-fg-muted">{formatRelative(item.created_at)}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </Panel>
        <Panel title="Runs" bodyClassName="p-0">
          {runs.isPending ? (
            <Skeleton className="m-4 h-16" />
          ) : runs.isError ? (
            <div className="p-4">
              <ErrorState error={runs.error} />
            </div>
          ) : runs.data.items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="Not run yet">It runs at the next scheduled time, or now with Run now.</EmptyState>
            </div>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Started</TH>
                  <TH>Status</TH>
                  <TH>Sources compared</TH>
                  <TH>Changes</TH>
                  <TH>Alerts</TH>
                  <TH>Collection</TH>
                </TR>
              </THead>
              <TBody>
                {runs.data.items.map((item) => {
                  const state = statusOf(RUN_STATUS, item.status);
                  return (
                    <TR key={item.id}>
                      <TD className="text-fg-muted">{formatDateTime(item.started_at)}</TD>
                      <TD>
                        <Badge tone={state.tone}>{state.label}</Badge>
                        {item.message ? <div className="max-w-sm text-xs text-fg-subtle">{item.message}</div> : null}
                      </TD>
                      <TD>{item.series}</TD>
                      <TD>{item.changes}</TD>
                      <TD>{item.alerts}</TD>
                      <TD>
                        {item.request_id ? (
                          <Link className="text-accent hover:underline" to={`/search/requests/${item.request_id}`}>
                            Open
                          </Link>
                        ) : (
                          "—"
                        )}
                      </TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </Panel>
      </div>
      <Dialog
        open={confirm}
        onOpenChange={setConfirm}
        title="Delete this watch?"
        description="Its runs and alerts are deleted with it. The evidence it collected stays in the investigation, and the deletion is recorded in the activity log."
        footer={
          <>
            <Button onClick={() => setConfirm(false)}>Keep it</Button>
            <Button
              variant="danger"
              loading={remove.isPending}
              onClick={() => remove.mutate(watchId, { onSuccess: () => void navigate("/monitoring") })}
            >
              Delete
            </Button>
          </>
        }
      >
        <FormError error={remove.error} />
      </Dialog>
    </>
  );
}
