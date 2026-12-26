/** Analytics (/analytics): counts over what was collected, and a case graph's structure. */
import { useState } from "react";
import { Link } from "react-router";

import { useGraphMeasures, useOverview, useSharedEntities } from "@/api/analytics";
import { useCases } from "@/api/cases";
import type { CountOut, NodeMeasureOut, OverviewOut } from "@/api/types";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, Notice } from "@/components/ui/feedback";
import { Select } from "@/components/ui/form";
import { PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";

import { Legend, RankedBars, type StackSeries, StackedBars } from "./charts";

const RANGES = [7, 30, 90];

const LOOKUP_SERIES: StackSeries[] = [
  { key: "succeeded", label: "Lookups succeeded", color: "var(--c-series-1)" },
  { key: "failed", label: "Lookups failed", color: "var(--c-series-2)" },
];

function percent(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : `${Math.round(value * 100)}%`;
}

function counts(items: CountOut[], labels?: Record<string, string>) {
  return items.map((item) => ({ key: item.key, label: labels?.[item.key] ?? item.key.replace(/_/g, " "), count: item.count }));
}

export function AnalyticsPage() {
  const [days, setDays] = useState(30);
  const overview = useOverview(days);

  return (
    <>
      <PageHeader
        title="Analytics"
        description="Counts over the collection, evidence, alerts and workflow runs you may see. Nothing here is estimated or forecast."
        actions={
          <Select aria-label="Period" className="w-40" value={days} onChange={(event) => setDays(Number(event.target.value))}>
            {RANGES.map((range) => (
              <option key={range} value={range}>
                Last {range} days
              </option>
            ))}
          </Select>
        }
      />
      {overview.isError ? (
        <ErrorState error={overview.error} onRetry={() => void overview.refetch()} />
      ) : overview.isPending ? (
        <Skeleton className="h-64" />
      ) : (
        <Overview data={overview.data} days={days} />
      )}
      <div className="mt-4 space-y-4">
        <GraphMeasures />
        <SharedEntities />
      </div>
    </>
  );
}

function Tile({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3">
      <div className="text-xs text-fg-muted">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums text-fg">{value}</div>
      {hint ? <div className="text-xs text-fg-subtle">{hint}</div> : null}
    </div>
  );
}

function Overview({ data, days }: { data: OverviewOut; days: number }) {
  const [table, setTable] = useState(false);
  const succeeded = data.days.reduce((sum, day) => sum + day.lookups_completed, 0);
  const failed = data.days.reduce((sum, day) => sum + day.lookups_failed, 0);
  const evidence = data.days.reduce((sum, day) => sum + day.evidence, 0);
  const alerts = data.days.reduce((sum, day) => sum + day.alerts, 0);
  const runs = data.days.reduce((sum, day) => sum + day.workflow_runs, 0);
  const finished = succeeded + failed;
  const rows = data.days.map((day) => ({
    label: new Date(`${day.day}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" }),
    extra: `${day.evidence} evidence · ${day.alerts} alerts · ${day.workflow_runs} workflow runs`,
    values: { succeeded: day.lookups_completed, failed: day.lookups_failed },
  }));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Tile label="Lookups finished" value={finished} hint={`in ${days} days`} />
        <Tile label="Failed" value={finished ? percent(failed / finished) : "—"} hint={`${failed} lookup${failed === 1 ? "" : "s"}`} />
        <Tile label="Evidence collected" value={evidence} hint={data.simulated_evidence ? `${data.simulated_evidence} simulated` : undefined} />
        <Tile label="Alerts raised" value={alerts} />
        <Tile label="Workflow runs" value={runs} />
      </div>
      {data.notes.map((note) => (
        <Notice key={note}>{note}</Notice>
      ))}
      <Panel
        title="Lookups per day"
        description="Finished lookups by the day they finished. Hover a day for its figures."
        actions={
          <Button size="sm" variant="ghost" aria-pressed={table} onClick={() => setTable(!table)}>
            {table ? "Show chart" : "Show as table"}
          </Button>
        }
      >
        {table ? (
          <div className="max-h-80 overflow-auto">
            <Table>
              <THead>
                <TR>
                  <TH>Day</TH>
                  <TH className="text-right">Succeeded</TH>
                  <TH className="text-right">Failed</TH>
                  <TH className="text-right">Evidence</TH>
                  <TH className="text-right">Alerts</TH>
                  <TH className="text-right">Workflow runs</TH>
                </TR>
              </THead>
              <TBody>
                {data.days.map((day) => (
                  <TR key={day.day}>
                    <TD>{day.day}</TD>
                    <TD className="text-right tabular-nums">{day.lookups_completed}</TD>
                    <TD className="text-right tabular-nums">{day.lookups_failed}</TD>
                    <TD className="text-right tabular-nums">{day.evidence}</TD>
                    <TD className="text-right tabular-nums">{day.alerts}</TD>
                    <TD className="text-right tabular-nums">{day.workflow_runs}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </div>
        ) : (
          <div className="space-y-2">
            <Legend series={LOOKUP_SERIES} />
            <StackedBars rows={rows} series={LOOKUP_SERIES} ariaLabel="Lookups succeeded and failed per day; the table view lists the figures." />
          </div>
        )}
      </Panel>
      <Panel title="Providers" description="Each source's lookups in the period. Duration runs from the start of a lookup to its end." bodyClassName="p-0">
        {data.providers.length === 0 ? (
          <div className="p-4">
            <EmptyState title="No lookups in this period" />
          </div>
        ) : (
          <Table>
            <THead>
              <TR>
                <TH>Provider</TH>
                <TH className="text-right">Lookups</TH>
                <TH className="text-right">Succeeded</TH>
                <TH className="text-right">Failed</TH>
                <TH className="text-right">Other</TH>
                <TH className="text-right">Failure rate</TH>
                <TH className="text-right">Median duration</TH>
                <TH className="text-right">Evidence</TH>
              </TR>
            </THead>
            <TBody>
              {data.providers.map((row) => (
                <TR key={row.provider_id}>
                  <TD className="font-mono text-xs">{row.provider_id}</TD>
                  <TD className="text-right tabular-nums">{row.lookups}</TD>
                  <TD className="text-right tabular-nums">{row.completed}</TD>
                  <TD className="text-right tabular-nums">{row.failed}</TD>
                  <TD className="text-right tabular-nums">{row.other}</TD>
                  <TD className="text-right tabular-nums">{percent(row.failure_rate)}</TD>
                  <TD className="text-right tabular-nums">{row.median_seconds === null ? "—" : `${row.median_seconds.toFixed(2)} s`}</TD>
                  <TD className="text-right tabular-nums">{row.evidence}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Panel>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Evidence by entity type">
          <RankedBars items={counts(data.entity_types)} empty="No evidence in this period." />
        </Panel>
        <Panel title="Evidence by kind of observation">
          <RankedBars items={counts(data.observation_kinds)} empty="No evidence in this period." />
        </Panel>
        <Panel title="Investigations by status" description="All the investigations you may see, whenever created.">
          <RankedBars items={counts(data.case_statuses)} empty="No investigations." />
        </Panel>
        <Panel title="Alerts and workflow runs" description="Raised and started in this period.">
          <div className="space-y-4">
            <RankedBars items={counts(data.alert_severities)} empty="No alerts in this period." />
            <RankedBars items={counts(data.workflow_statuses)} empty="No workflow runs in this period." />
          </div>
        </Panel>
      </div>
    </div>
  );
}

function MeasureTable({ title, rows, measure }: { title: string; rows: NodeMeasureOut[]; measure: "degree" | "betweenness" }) {
  return (
    <div>
      <h3 className="mb-2 text-xs font-medium text-fg-muted">{title}</h3>
      {rows.length === 0 ? (
        <p className="text-sm text-fg-muted">Nothing to rank.</p>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Entity</TH>
              <TH>Type</TH>
              <TH className="text-right">{measure === "degree" ? "Connections" : "Betweenness"}</TH>
            </TR>
          </THead>
          <TBody>
            {rows.map((row) => (
              <TR key={row.entity_id}>
                <TD className="max-w-xs truncate">{row.label}</TD>
                <TD className="text-fg-muted">{row.type.replace(/_/g, " ")}</TD>
                <TD className="text-right tabular-nums">
                  {measure === "degree" ? row.degree : row.betweenness === null ? "—" : row.betweenness.toFixed(3)}
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </div>
  );
}

function GraphMeasures() {
  const cases = useCases({ sort: "updated", limit: 100 });
  const [caseId, setCaseId] = useState("");
  const [depth, setDepth] = useState(2);
  const measures = useGraphMeasures(caseId, depth);
  const data = measures.data;

  return (
    <Panel
      title="Case graph"
      description="The structure of an investigation's relationship graph. Centrality describes the collected data: an entity with many connections is well documented, not necessarily important."
      actions={
        <>
          <Select aria-label="Investigation" className="w-64" value={caseId} onChange={(event) => setCaseId(event.target.value)}>
            <option value="">Choose an investigation</option>
            {(cases.data?.items ?? []).map((item) => (
              <option key={item.id} value={item.id}>
                {item.case_ref} {item.title}
              </option>
            ))}
          </Select>
          <Select aria-label="Depth" className="w-32" value={depth} onChange={(event) => setDepth(Number(event.target.value))}>
            {[1, 2, 3].map((value) => (
              <option key={value} value={value}>
                Depth {value}
              </option>
            ))}
          </Select>
        </>
      }
    >
      {!caseId ? (
        <p className="text-sm text-fg-muted">Choose an investigation to measure its graph.</p>
      ) : measures.isError ? (
        <ErrorState error={measures.error} />
      ) : !data ? (
        <Skeleton className="h-32" />
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
            <Tile label="Entities" value={data.nodes} />
            <Tile label="Relationships" value={data.edges} />
            <Tile label="Separate groups" value={data.components} />
            <Tile label="Largest group" value={data.largest_component} />
            <Tile label="Unconnected" value={data.isolated} />
            <Tile label="Density" value={data.density.toFixed(3)} hint="Share of possible links present" />
          </div>
          {data.notes.map((note) => (
            <Notice key={note}>{note}</Notice>
          ))}
          <div className="grid gap-4 lg:grid-cols-2">
            <MeasureTable title="Most connected" rows={data.top_degree} measure="degree" />
            <MeasureTable title="Most often on the shortest path between others" rows={data.top_betweenness} measure="betweenness" />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-medium text-fg-muted">Relationships by status</h3>
              <RankedBars items={counts(data.edge_status)} empty="No relationships." />
            </div>
            <div>
              <h3 className="mb-2 text-xs font-medium text-fg-muted">Relationships by type</h3>
              <RankedBars items={counts(data.relation_types)} empty="No relationships." />
            </div>
          </div>
          <Link className="text-sm text-accent hover:underline" to={`/investigations/${caseId}/graph`}>
            Open the graph
          </Link>
        </div>
      )}
    </Panel>
  );
}

function SharedEntities() {
  const shared = useSharedEntities();
  return (
    <Panel title="Entities in more than one investigation" description={shared.data?.note} bodyClassName="p-0">
      {shared.isPending ? (
        <Skeleton className="m-4 h-16" />
      ) : shared.isError ? (
        <div className="p-4">
          <ErrorState error={shared.error} />
        </div>
      ) : shared.data.items.length === 0 ? (
        <div className="p-4">
          <EmptyState title="No entity appears in two of your investigations" />
        </div>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Entity</TH>
              <TH>Type</TH>
              <TH>Investigations</TH>
            </TR>
          </THead>
          <TBody>
            {shared.data.items.map((item) => (
              <TR key={item.entity_id}>
                <TD className="max-w-xs truncate">{item.label}</TD>
                <TD className="text-fg-muted">{item.type.replace(/_/g, " ")}</TD>
                <TD>
                  <div className="flex flex-wrap gap-x-3 gap-y-1">
                    {item.cases.map((ref) => (
                      <Link key={ref.id} className="text-accent hover:underline" to={`/investigations/${ref.id}`}>
                        {ref.title}
                      </Link>
                    ))}
                  </div>
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </Panel>
  );
}
