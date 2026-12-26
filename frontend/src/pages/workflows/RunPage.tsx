/** One workflow run (/workflows/runs/:runId): every stage attempt with its input, output and error. */
import { RotateCcw, Square } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useParams } from "react-router";

import type { StepOut } from "@/api/types";
import { useCancelRun, useRetryRun, useRun, useStageCatalogue } from "@/api/workflows";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Badge, DefinitionList, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { statusOf } from "@/lib/ai";
import { formatDateTime } from "@/lib/format";
import { RUN_STATUS, STEP_STATUS } from "@/lib/workflows";

import { PipelineDiagram } from "./Diagram";

interface Indicator {
  type?: string;
  value?: string;
  from?: string[];
}

function indicatorsOf(value: unknown): Indicator[] {
  return Array.isArray(value) ? (value as Indicator[]) : [];
}

export function RunPage() {
  const { runId = "" } = useParams();
  const run = useRun(runId);
  const catalogue = useStageCatalogue();
  const cancel = useCancelRun(runId);
  const retry = useRetryRun(runId);

  const latest = useMemo(() => {
    const result: Record<string, { status: string; attempt: number }> = {};
    for (const step of run.data?.steps ?? []) {
      const seen = result[step.stage_key];
      if (!seen || step.attempt >= seen.attempt) result[step.stage_key] = { status: step.status, attempt: step.attempt };
    }
    return result;
  }, [run.data]);

  if (run.isError) return <ErrorState error={run.error} onRetry={() => void run.refetch()} />;
  if (run.isPending) return <Skeleton className="h-64" />;
  const data = run.data;
  const state = statusOf(RUN_STATUS, data.status);
  const active = data.status === "queued" || data.status === "running";
  const typeLabels = Object.fromEntries((catalogue.data?.stages ?? []).map((stage) => [stage.type, stage.label]));

  return (
    <>
      <PageHeader
        meta={
          <>
            <Link className="hover:underline" to="/workflows">
              Workflows
            </Link>
            {" / "}
            <Link className="hover:underline" to={`/workflows/${data.workflow_id}`}>
              {data.workflow_name ?? "Workflow"}
            </Link>
          </>
        }
        title={
          <span className="flex items-center gap-2">
            Run of version {data.version} <Badge tone={state.tone}>{state.label}</Badge>
          </span>
        }
        description={data.message ?? undefined}
        actions={
          data.can_edit ? (
            <>
              {active ? (
                <Button
                  icon={<Square className="size-4" aria-hidden />}
                  loading={cancel.isPending}
                  disabled={data.cancel_requested}
                  onClick={() => cancel.mutate()}
                >
                  {data.cancel_requested ? "Stopping…" : "Cancel"}
                </Button>
              ) : null}
              {data.status === "failed" ? (
                <Button icon={<RotateCcw className="size-4" aria-hidden />} loading={retry.isPending} onClick={() => retry.mutate()}>
                  Retry the failed stage
                </Button>
              ) : null}
            </>
          ) : null
        }
      />
      <div className="space-y-4">
        <FormError error={cancel.error ?? retry.error} />
        {active ? (
          <Notice title="The worker is carrying out this run">
            This page refreshes on its own. A stage that waits for collection shows Waiting; failures that may pass are tried again after a growing wait.
          </Notice>
        ) : null}
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Panel title="Pipeline">
            {data.definition ? (
              <PipelineDiagram stages={data.definition.stages} typeLabels={typeLabels} status={latest} />
            ) : (
              <p className="text-sm text-fg-muted">The version this run used is no longer available.</p>
            )}
          </Panel>
          <Panel title="Run">
            <DefinitionList
              items={[
                [
                  "Investigation",
                  <Link className="text-accent hover:underline" to={`/investigations/${data.investigation_id}`}>
                    {data.investigation_title ?? data.investigation_id}
                  </Link>,
                ],
                ["Started by", data.created_by ?? "—"],
                [
                  "Input",
                  <span className="font-mono text-xs">
                    {indicatorsOf(data.indicators)
                      .map((item) => `${item.value ?? ""} (${item.type ?? ""})`)
                      .join(", ")}
                  </span>,
                ],
                ["Queued", formatDateTime(data.created_at)],
                ["Started", data.started_at ? formatDateTime(data.started_at) : "—"],
                ["Finished", data.finished_at ? formatDateTime(data.finished_at) : "—"],
              ]}
            />
          </Panel>
        </div>
        <Panel
          title="Stages"
          description="Every attempt of every stage, in order. A new attempt continues from what the previous one recorded, so work already started is not repeated."
          bodyClassName="p-0"
        >
          {data.steps.length === 0 ? (
            <p className="p-4 text-sm text-fg-muted">No stage has started yet.</p>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Stage</TH>
                  <TH>Attempt</TH>
                  <TH>Status</TH>
                  <TH>Started</TH>
                  <TH>Finished</TH>
                  <TH>
                    <span className="sr-only">Details</span>
                  </TH>
                </TR>
              </THead>
              <TBody>
                {data.steps.map((step) => (
                  <StepRow key={step.id} step={step} caseId={data.investigation_id} typeLabels={typeLabels} />
                ))}
              </TBody>
            </Table>
          )}
        </Panel>
      </div>
    </>
  );
}

function StepRow({ step, caseId, typeLabels }: { step: StepOut; caseId: string; typeLabels: Record<string, string> }) {
  const [open, setOpen] = useState(false);
  const state = statusOf(STEP_STATUS, step.status);
  const output = step.output ?? {};
  const indicators = indicatorsOf(output.indicators);
  const evidence = Array.isArray(output.evidence_ids) ? (output.evidence_ids as string[]) : [];
  return (
    <>
      <TR>
        <TD>
          <span className="font-medium">{step.stage_key}</span>{" "}
          <span className="text-xs text-fg-subtle">{typeLabels[step.stage_type] ?? step.stage_type}</span>
        </TD>
        <TD>{step.attempt}</TD>
        <TD>
          <Badge tone={state.tone}>{state.label}</Badge>
          {step.message ? <div className="max-w-md text-xs text-fg-subtle">{step.message}</div> : null}
          {step.next_attempt_at ? (
            <div className="text-xs text-fg-subtle">Next attempt {formatDateTime(step.next_attempt_at)}</div>
          ) : null}
        </TD>
        <TD className="text-fg-muted">{formatDateTime(step.started_at)}</TD>
        <TD className="text-fg-muted">{step.finished_at ? formatDateTime(step.finished_at) : "—"}</TD>
        <TD>
          <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Hide" : "Details"}
          </Button>
        </TD>
      </TR>
      {open ? (
        <TR>
          <TD colSpan={6} className="bg-surface-2">
            <div className="space-y-3 py-1">
              {indicators.length ? (
                <div>
                  <div className="mb-1 text-xs font-medium text-fg-muted">Indicators out ({indicators.length})</div>
                  <div className="flex flex-wrap gap-1">
                    {indicators.map((item, index) => (
                      <Badge key={index}>
                        <span className="font-mono">{item.value}</span>
                        <span className="text-fg-subtle">{item.type}</span>
                      </Badge>
                    ))}
                  </div>
                </div>
              ) : null}
              {evidence.length ? (
                <div>
                  <div className="mb-1 text-xs font-medium text-fg-muted">Evidence ({evidence.length})</div>
                  <div className="flex flex-wrap gap-2 text-xs">
                    {evidence.slice(0, 20).map((id) => (
                      <Link key={id} className="font-mono text-accent hover:underline" to={`/investigations/${caseId}/evidence/${id}`}>
                        {id.slice(0, 8)}
                      </Link>
                    ))}
                    {evidence.length > 20 ? <span className="text-fg-subtle">and {evidence.length - 20} more</span> : null}
                  </div>
                </div>
              ) : null}
              <JsonBlock title="Input" value={step.input} />
              {step.output ? <JsonBlock title="Output" value={step.output} /> : null}
              {step.error ? <JsonBlock title="Error" value={step.error} /> : null}
              {Object.keys(step.state).length ? <JsonBlock title="Recorded progress" value={step.state} /> : null}
            </div>
          </TD>
        </TR>
      ) : null}
    </>
  );
}

function JsonBlock({ title, value }: { title: string; value: unknown }) {
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-fg-muted">{title}</div>
      <pre className="max-h-64 overflow-auto rounded border border-line bg-surface p-2 font-mono text-[11px] text-fg">
        {JSON.stringify(value, null, 2)}
      </pre>
    </div>
  );
}
