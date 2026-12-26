/** Workflows (/workflows): saved pipelines and their recent runs. */
import { Plus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import type { RunOut } from "@/api/types";
import { useRuns, useWorkflows } from "@/api/workflows";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState } from "@/components/ui/feedback";
import { Checkbox } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { statusOf } from "@/lib/ai";
import { formatRelative } from "@/lib/format";
import { RUN_STATUS } from "@/lib/workflows";

export function WorkflowsPage() {
  const can = useCan();
  const [archived, setArchived] = useState(false);
  const workflows = useWorkflows(archived);
  const runs = useRuns({});

  return (
    <>
      <PageHeader
        title="Workflows"
        description="Saved pipelines of collection, extraction, filtering, watches and notes. A run carries out one version in an investigation, as the user who starts it, and records every stage."
        actions={
          can("workflows:manage") ? (
            <Link to="/workflows/new">
              <Button variant="primary" icon={<Plus className="size-4" aria-hidden />} tabIndex={-1}>
                New workflow
              </Button>
            </Link>
          ) : null
        }
      />
      <div className="space-y-4">
        <Panel
          title="Saved workflows"
          bodyClassName="p-0"
          actions={<Checkbox checked={archived} onChange={(event) => setArchived(event.target.checked)} label="Show archived" />}
        >
          {workflows.isPending ? (
            <Skeleton className="m-4 h-16" />
          ) : workflows.isError ? (
            <div className="p-4">
              <ErrorState error={workflows.error} onRetry={() => void workflows.refetch()} />
            </div>
          ) : workflows.data.items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No saved workflows">
                {can("workflows:manage") ? "Start with New workflow; it opens with an example to change." : "An analyst saves workflows here."}
              </EmptyState>
            </div>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Name</TH>
                  <TH>Stages</TH>
                  <TH>Version</TH>
                  <TH>Saved by</TH>
                  <TH>Changed</TH>
                </TR>
              </THead>
              <TBody>
                {workflows.data.items.map((item) => (
                  <TR key={item.id}>
                    <TD>
                      <Link className="text-accent hover:underline" to={`/workflows/${item.id}`}>
                        {item.name}
                      </Link>
                      {item.archived_at ? <Badge className="ml-2">Archived</Badge> : null}
                      {item.description ? <div className="max-w-md truncate text-xs text-fg-subtle">{item.description}</div> : null}
                    </TD>
                    <TD>{item.stages}</TD>
                    <TD>{item.current_version}</TD>
                    <TD className="text-fg-muted">{item.created_by ?? "—"}</TD>
                    <TD className="text-fg-muted">{formatRelative(item.updated_at)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </Panel>
        <Panel title="Recent runs" bodyClassName="p-0">
          {runs.isPending ? (
            <Skeleton className="m-4 h-16" />
          ) : runs.isError ? (
            <div className="p-4">
              <ErrorState error={runs.error} />
            </div>
          ) : runs.data.items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No runs yet">Open a workflow and start a run in an investigation.</EmptyState>
            </div>
          ) : (
            <RunTable runs={runs.data.items} showWorkflow />
          )}
        </Panel>
      </div>
    </>
  );
}

export function RunTable({ runs, showWorkflow = false }: { runs: RunOut[]; showWorkflow?: boolean }) {
  return (
    <Table>
      <THead>
        <TR>
          <TH>Run</TH>
          {showWorkflow ? <TH>Workflow</TH> : null}
          <TH>Investigation</TH>
          <TH>Status</TH>
          <TH>Started by</TH>
          <TH>Created</TH>
        </TR>
      </THead>
      <TBody>
        {runs.map((run) => {
          const state = statusOf(RUN_STATUS, run.status);
          return (
            <TR key={run.id}>
              <TD>
                <Link className="text-accent hover:underline" to={`/workflows/runs/${run.id}`}>
                  {run.inputs.map((item) => String(item.value ?? item.input ?? "")).join(", ") || "Open"}
                </Link>
              </TD>
              {showWorkflow ? (
                <TD>
                  {run.workflow_name ?? "—"} <span className="text-fg-subtle">v{run.version}</span>
                </TD>
              ) : null}
              <TD>
                <Link className="hover:underline" to={`/investigations/${run.investigation_id}`}>
                  {run.investigation_title ?? "Investigation"}
                </Link>
              </TD>
              <TD>
                <Badge tone={state.tone}>{state.label}</Badge>
                {run.message ? <div className="max-w-sm text-xs text-fg-subtle">{run.message}</div> : null}
              </TD>
              <TD className="text-fg-muted">{run.created_by ?? "—"}</TD>
              <TD className="text-fg-muted">{formatRelative(run.created_at)}</TD>
            </TR>
          );
        })}
      </TBody>
    </Table>
  );
}
