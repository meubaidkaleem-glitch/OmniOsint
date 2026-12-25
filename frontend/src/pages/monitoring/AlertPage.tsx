/** One alert: the two observations it compares, what differs, and the
 * analyst's decision (acknowledge or suppress, with a note). */
import { BellOff, Check, RotateCcw } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";

import { useCase } from "@/api/cases";
import { useAlert, useSetAlertStatus } from "@/api/monitoring";
import type { AlertSideOut } from "@/api/types";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Field, Input } from "@/components/ui/form";
import { Badge, DefinitionList, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { statusOf } from "@/lib/ai";
import { formatDateTime } from "@/lib/format";
import { ALERT_STATUS, SEVERITY } from "@/lib/monitoring";

import { Changes, type ComparisonLike } from "./Changes";

function inDays(days: number): string {
  const date = new Date(Date.now() + days * 86_400_000);
  return date.toISOString().slice(0, 10);
}

function Side({ title, side }: { title: string; side: AlertSideOut }) {
  return (
    <Panel title={title}>
      {side.evidence_id && side.available ? (
        <DefinitionList
          items={[
            ["Collected", formatDateTime(side.collected_at)],
            ["Source", `${side.provider ?? "—"} (${side.source_id ?? "—"})`],
            ["Kind", side.kind ?? "—"],
            [
              "Evidence",
              <Link className="text-accent hover:underline" to={`/search/evidence/${side.evidence_id}`}>
                Open the record{side.is_simulated ? " (simulated)" : ""}
              </Link>,
            ],
          ]}
        />
      ) : (
        <p className="text-sm text-fg-muted">
          {side.collected_at
            ? `Collected ${formatDateTime(side.collected_at)}; the evidence record has since been deleted.`
            : "No earlier observation."}
        </p>
      )}
    </Panel>
  );
}

export function AlertPage() {
  const { alertId = "" } = useParams();
  const detail = useAlert(alertId);
  const decide = useSetAlertStatus(alertId);
  const [note, setNote] = useState("");
  const [until, setUntil] = useState(inDays(30));
  const caseInfo = useCase(detail.data?.alert.investigation_id ?? "");

  if (detail.isError) return <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />;
  if (detail.isPending) return <Skeleton className="h-64" />;
  const { alert, earlier, later, changes, watch_name: watchName } = detail.data;
  const level = statusOf(SEVERITY, alert.severity);
  const state = statusOf(ALERT_STATUS, alert.status);
  // Deciding needs a role in the case that may change it; the API checks again.
  const manage = caseInfo.data?.can_edit === true;

  return (
    <>
      <PageHeader
        meta={
          <>
            <Link className="hover:underline" to="/monitoring">
              Monitoring and Alerts
            </Link>{" "}
            ·{" "}
            <Link className="hover:underline" to={`/monitoring/watches/${alert.watch_id}`}>
              {watchName || "Watch"}
            </Link>
          </>
        }
        title={alert.title}
        description={`Raised ${formatDateTime(alert.created_at)} from ${alert.provider}.`}
        actions={
          <>
            <Badge tone={level.tone}>{level.label}</Badge>
            <Badge tone={state.tone}>{state.label}</Badge>
            {alert.is_simulated ? <Badge tone="warn">Simulated test data</Badge> : null}
          </>
        }
      />
      <div className="space-y-4">
        <Notice tone="info">{detail.data.note}</Notice>
        <Panel title="What differs">
          <p className="mb-3 text-sm text-fg-muted">{alert.explanation}</p>
          <Changes comparison={changes as ComparisonLike} />
        </Panel>
        <div className="grid gap-4 md:grid-cols-2">
          <Side title="Earlier observation" side={earlier} />
          <Side title="Later observation" side={later} />
        </div>
        {alert.entity_id ? (
          <p className="text-sm">
            <Link className="text-accent hover:underline" to={`/historical/${alert.entity_id}`}>
              Full history of this entity
            </Link>
          </p>
        ) : null}
        <Panel title="Decision">
          {alert.status !== "open" ? (
            <p className="mb-3 text-sm text-fg-muted">
              {state.label} {alert.status_at ? formatDateTime(alert.status_at) : ""}
              {alert.suppressed_until ? `, until ${formatDateTime(alert.suppressed_until)}` : ""}
              {alert.status_note ? `: ${alert.status_note}` : "."}
            </p>
          ) : null}
          {manage ? (
            <div className="space-y-3">
              <Field label="Note" optional hint="Recorded with the decision in the investigation's activity log.">
                {(props) => <Input {...props} maxLength={2000} value={note} onChange={(event) => setNote(event.target.value)} />}
              </Field>
              <div className="flex flex-wrap items-end gap-3">
                {alert.status !== "acknowledged" ? (
                  <Button
                    icon={<Check className="size-4" aria-hidden />}
                    loading={decide.isPending && decide.variables?.status === "acknowledged"}
                    onClick={() => decide.mutate({ status: "acknowledged", note: note || null })}
                  >
                    Acknowledge
                  </Button>
                ) : null}
                <Field label="Suppress until" hint="New alerts for the same source and entity are recorded as suppressed until then.">
                  {(props) => (
                    <Input {...props} type="date" value={until} min={inDays(1)} max={inDays(365)} onChange={(event) => setUntil(event.target.value)} />
                  )}
                </Field>
                <Button
                  icon={<BellOff className="size-4" aria-hidden />}
                  disabled={!until}
                  loading={decide.isPending && decide.variables?.status === "suppressed"}
                  onClick={() =>
                    decide.mutate({
                      status: "suppressed",
                      note: note || null,
                      suppressed_until: new Date(`${until}T23:59:59Z`).toISOString(),
                    })
                  }
                >
                  Suppress
                </Button>
                {alert.status !== "open" ? (
                  <Button
                    variant="ghost"
                    icon={<RotateCcw className="size-4" aria-hidden />}
                    loading={decide.isPending && decide.variables?.status === "open"}
                    onClick={() => decide.mutate({ status: "open", note: note || null })}
                  >
                    Reopen
                  </Button>
                ) : null}
              </div>
              <FormError error={decide.error} fields={["note", "suppressed_until"]} />
            </div>
          ) : null}
        </Panel>
        {alert.notifications.length ? (
          <Panel title="Notifications">
            <ul className="space-y-1 text-sm">
              {alert.notifications.map((item, index) => (
                <li key={index}>
                  <Badge tone={item.status === "sent" ? "ok" : item.status === "failed" ? "danger" : "neutral"}>{item.status}</Badge>{" "}
                  {item.channel}
                  {item.detail ? <span className="text-fg-muted"> — {item.detail}</span> : null}
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}
      </div>
    </>
  );
}
