/** The relationship graph of an investigation or around one entity. */
import { Download, Maximize2, Plus, RefreshCw, Table2, Waypoints, X } from "lucide-react";
import { useMemo, useRef, useState } from "react";

import { downloadFile } from "@/api/client";
import {
  DEFAULT_GRAPH_PARAMS,
  graphQuery,
  useCaseGraph,
  useEntityGraph,
  usePaths,
  useSaveSnapshot,
  useSnapshot,
  type GraphParams,
} from "@/api/graph";
import type { GraphOut } from "@/api/types";
import { useCan } from "@/app/context";
import { GraphCanvas, type GraphCanvasHandle } from "@/components/graph/GraphCanvas";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Select } from "@/components/ui/form";
import { Dialog, MenuContent, MenuItem, MenuLabel, MenuRoot, MenuTrigger } from "@/components/ui/overlay";
import { Badge, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { plural } from "@/lib/collection";
import { formatDateTime } from "@/lib/format";
import { EDGE_STATUS, STATUS_ORDER, pathParts, readPalette, saveDataUrl, saveText, toSvg } from "@/lib/graph";

import {
  AssertForm,
  CandidatesPanel,
  EdgePanel,
  LineSample,
  NodePanel,
  SnapshotsPanel,
  StatusBadge,
} from "./GraphPanels";

export type GraphSource = { kind: "case"; caseId: string; canEdit: boolean; title: string } | { kind: "entity"; entityId: string; title: string };

type Selection = { kind: "node" | "edge"; id: string } | null;

const SERVER_EXPORTS = [
  { format: "json", label: "JSON" },
  { format: "graphml", label: "GraphML" },
  { format: "nodes.csv", label: "Entities (CSV)" },
  { format: "edges.csv", label: "Relationships (CSV)" },
] as const;

function fileStem(source: GraphSource): string {
  return source.kind === "case" ? `graph-${source.caseId}` : `graph-entity-${source.entityId}`;
}

export function GraphView({ source }: { source: GraphSource }) {
  const can = useCan();
  const [params, setParams] = useState<GraphParams>(
    source.kind === "case" ? DEFAULT_GRAPH_PARAMS : { ...DEFAULT_GRAPH_PARAMS, scope: "visible" },
  );
  const caseId = source.kind === "case" ? source.caseId : null;
  const caseGraph = useCaseGraph(caseId ?? "", params);
  const entityGraph = useEntityGraph(source.kind === "entity" ? source.entityId : "", params);
  const live = source.kind === "case" ? caseGraph : entityGraph;
  const [snapshotId, setSnapshotId] = useState<string | null>(null);
  const snapshot = useSnapshot(snapshotId);
  const [view, setView] = useState<"graph" | "table">("graph");
  const [selection, setSelection] = useState<Selection>(null);
  const [pathFrom, setPathFrom] = useState<string | null>(null);
  const [pathTo, setPathTo] = useState<string | null>(null);
  const [pathDepth, setPathDepth] = useState(4);
  const [pathIndex, setPathIndex] = useState(0);
  const [asserting, setAsserting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);
  const canvas = useRef<GraphCanvasHandle>(null);
  const save = useSaveSnapshot(caseId ?? "");
  const paths = usePaths(pathFrom, pathTo, caseId, pathDepth, params);

  const snapshotContent = snapshot.data?.content as
    | { graph: GraphOut; positions: Record<string, { x: number; y: number }> }
    | undefined;
  const graph: GraphOut | undefined = snapshotId ? snapshotContent?.graph : live.data;
  const positions = snapshotId ? snapshotContent?.positions : undefined;
  const nodes = useMemo(() => new Map((graph?.nodes ?? []).map((node) => [node.id, node])), [graph]);
  const edges = useMemo(() => new Map((graph?.edges ?? []).map((edge) => [edge.id, edge])), [graph]);
  const canEdit = source.kind === "case" && source.canEdit && !snapshotId;
  const canResolve = canEdit && can("entities:resolve");

  const update = (patch: Partial<GraphParams>) => {
    setParams((current) => ({ ...current, ...patch }));
    setSelection(null);
  };

  const showPath = (index: number) => {
    setPathIndex(index);
    const path = paths.data?.paths[index];
    if (!path) return;
    const parts = pathParts(path);
    canvas.current?.highlight(parts.nodes, parts.edges);
  };

  const clearPath = () => {
    setPathFrom(null);
    setPathTo(null);
    canvas.current?.highlight([], []);
  };

  const exportImage = (kind: "png" | "svg") => {
    if (!graph) return;
    if (kind === "png") {
      const data = canvas.current?.png();
      if (data) saveDataUrl(data, `${fileStem(source)}.png`);
      return;
    }
    const svg = toSvg(graph, canvas.current?.positions() ?? {}, readPalette(), source.title);
    saveText(svg, `${fileStem(source)}.svg`, "image/svg+xml");
  };

  const exportData = async (format: string) => {
    setExportError(null);
    if (source.kind === "case") {
      try {
        await downloadFile(`/graph/investigations/${source.caseId}/export`, { ...graphQuery(params), format }, `${fileStem(source)}.${format}`);
      } catch (error) {
        setExportError(error);
      }
    } else if (graph) {
      saveText(JSON.stringify({ format: "omniosint.graph/1", ...graph }, null, 2), `${fileStem(source)}.json`, "application/json");
    }
  };

  const loading = snapshotId ? snapshot.isPending : live.isPending;
  const error = snapshotId ? snapshot.error : live.error;
  const nodeTypes = Object.entries(live.data?.stats.node_types ?? {}).sort();

  return (
    <div className="space-y-4">
      <Panel bodyClassName="flex flex-wrap items-end gap-4">
        {source.kind === "case" ? (
          <label className="space-y-1 text-xs text-fg-muted">
            <span className="block">Evidence</span>
            <Select className="w-56" value={params.scope} onChange={(event) => update({ scope: event.target.value as GraphParams["scope"] })} disabled={Boolean(snapshotId)}>
              <option value="case">Attached to this investigation</option>
              <option value="visible">Everything I may see</option>
            </Select>
          </label>
        ) : null}
        <label className="space-y-1 text-xs text-fg-muted">
          <span className="block">Depth</span>
          <Select className="w-32" value={params.depth} onChange={(event) => update({ depth: Number(event.target.value) })} disabled={Boolean(snapshotId)}>
            {[0, 1, 2, 3].map((depth) => (
              <option key={depth} value={depth}>
                {depth === 0 ? "Only the entities" : plural(depth, "step")}
              </option>
            ))}
          </Select>
        </label>
        <label className="space-y-1 text-xs text-fg-muted">
          <span className="block">Status</span>
          <Select
            className="w-48"
            value={params.statuses.join(",")}
            onChange={(event) => update({ statuses: event.target.value ? event.target.value.split(",") : [] })}
            disabled={Boolean(snapshotId)}
          >
            <option value="">Every status but rejected</option>
            <option value="verified">Verified only</option>
            <option value="verified,supported">Verified or supported</option>
            <option value="verified,supported,observed">Observed or better</option>
            <option value="candidate">Candidates only</option>
            <option value="needs_review,conflicting">Needing attention</option>
          </Select>
        </label>
        {nodeTypes.length > 1 ? (
          <label className="space-y-1 text-xs text-fg-muted">
            <span className="block">Entity type</span>
            <Select
              className="w-44"
              value={params.entityTypes[0] ?? ""}
              onChange={(event) => update({ entityTypes: event.target.value ? [event.target.value] : [] })}
              disabled={Boolean(snapshotId)}
            >
              <option value="">Every type</option>
              {nodeTypes.map(([type, count]) => (
                <option key={type} value={type}>
                  {type} ({count})
                </option>
              ))}
            </Select>
          </label>
        ) : null}
        <div className="space-y-1">
          <Checkbox label="Derived edges" checked={params.includeDerived} onChange={(event) => update({ includeDerived: event.target.checked })} disabled={Boolean(snapshotId)} />
          <Checkbox label="Simulated evidence" checked={params.includeSimulated} onChange={(event) => update({ includeSimulated: event.target.checked })} disabled={Boolean(snapshotId)} />
          <Checkbox label="Rejected" checked={params.includeRejected} onChange={(event) => update({ includeRejected: event.target.checked })} disabled={Boolean(snapshotId)} />
        </div>
        <div className="ml-auto flex flex-wrap gap-2">
          <Button
            size="sm"
            icon={view === "graph" ? <Table2 className="size-3.5" /> : <Waypoints className="size-3.5" />}
            onClick={() => setView(view === "graph" ? "table" : "graph")}
          >
            {view === "graph" ? "Table view" : "Graph view"}
          </Button>
          {view === "graph" ? (
            <>
              <Button size="sm" variant="ghost" icon={<Maximize2 className="size-3.5" />} onClick={() => canvas.current?.fit()}>
                Fit
              </Button>
              <Button size="sm" variant="ghost" icon={<RefreshCw className="size-3.5" />} onClick={() => canvas.current?.relayout()}>
                Lay out
              </Button>
            </>
          ) : null}
          {canEdit && graph && graph.nodes.length >= 2 ? (
            <Button size="sm" icon={<Plus className="size-3.5" />} onClick={() => setAsserting(true)}>
              Assert relationship
            </Button>
          ) : null}
          <MenuRoot>
            <MenuTrigger asChild>
              <Button size="sm" icon={<Download className="size-3.5" />} disabled={!graph}>
                Export graph
              </Button>
            </MenuTrigger>
            <MenuContent>
              <MenuLabel>Image of what is drawn</MenuLabel>
              <MenuItem onSelect={() => exportImage("png")} disabled={view !== "graph"}>
                PNG
              </MenuItem>
              <MenuItem onSelect={() => exportImage("svg")} disabled={view !== "graph"}>
                SVG
              </MenuItem>
              <MenuLabel>Data with provenance</MenuLabel>
              {source.kind === "case" ? (
                SERVER_EXPORTS.map((item) => (
                  <MenuItem key={item.format} onSelect={() => void exportData(item.format)}>
                    {item.label}
                  </MenuItem>
                ))
              ) : (
                <MenuItem onSelect={() => void exportData("json")}>JSON</MenuItem>
              )}
            </MenuContent>
          </MenuRoot>
        </div>
      </Panel>

      <FormError error={exportError} />
      {snapshotId && snapshot.data ? (
        <Notice title={`Snapshot: ${snapshot.data.label}`}>
          Saved by {snapshot.data.created_by_label} on {formatDateTime(snapshot.data.created_at)}. This is the graph as it was then; close the snapshot to see it as it is now.
        </Notice>
      ) : null}

      {loading ? (
        <Skeleton className="h-[60vh]" />
      ) : error ? (
        <ErrorState error={error} onRetry={() => void (snapshotId ? snapshot.refetch() : live.refetch())} />
      ) : graph ? (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="min-w-0 space-y-3">
            <Summary graph={graph} />
            {graph.truncated ? (
              <Notice tone="warn">Only the first {graph.nodes.length} entities are drawn. Narrow the filters or lower the depth to see the rest.</Notice>
            ) : null}
            {graph.notes.map((note) => (
              <Notice key={note}>{note}</Notice>
            ))}
            {!graph.nodes.length ? (
              <Panel>
                <p className="text-sm text-fg-muted">
                  {source.kind === "case"
                    ? "No entities yet. Add indicators to the investigation, or attach evidence, and their relationships appear here."
                    : "Nothing to draw."}
                </p>
              </Panel>
            ) : view === "graph" ? (
              <GraphCanvas
                ref={canvas}
                graph={graph}
                positions={positions}
                label={`Relationship graph: ${graph.nodes.length} entities and ${graph.edges.length} relationships. The table view lists them.`}
                onSelectNode={(id) => setSelection({ kind: "node", id })}
                onSelectEdge={(id) => setSelection({ kind: "edge", id })}
                onClear={() => setSelection(null)}
              />
            ) : (
              <GraphTable graph={graph} onSelect={setSelection} />
            )}
            <Legend graph={graph} />
          </div>
          <aside className="space-y-4">
            {pathFrom ? (
              <Panel
                title="Paths"
                description={`From ${nodes.get(pathFrom)?.label ?? "?"}${pathTo ? ` to ${nodes.get(pathTo)?.label ?? "?"}` : ": choose another entity and Paths to here"}`}
                actions={
                  <Button size="sm" variant="ghost" icon={<X className="size-3.5" />} onClick={clearPath}>
                    Clear
                  </Button>
                }
                bodyClassName="space-y-2"
              >
                <label className="flex items-center gap-2 text-xs text-fg-muted">
                  At most
                  <Select className="w-24" value={pathDepth} onChange={(event) => setPathDepth(Number(event.target.value))}>
                    {[2, 3, 4, 5, 6].map((depth) => (
                      <option key={depth} value={depth}>
                        {depth} steps
                      </option>
                    ))}
                  </Select>
                </label>
                {pathTo ? (
                  paths.isPending ? (
                    <Skeleton className="h-16" />
                  ) : paths.isError ? (
                    <ErrorState error={paths.error} />
                  ) : paths.data.paths.length ? (
                    <ul className="space-y-1 text-sm">
                      {paths.data.paths.map((path, index) => (
                        <li key={path.join()}>
                          <Button size="sm" variant={pathIndex === index ? "primary" : "ghost"} onClick={() => showPath(index)}>
                            Path {index + 1}: {plural((path.length - 1) / 2, "step")}
                          </Button>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-sm text-fg-muted">
                      No path within {plural(pathDepth, "step")}
                      {paths.data.limited ? " (the search stopped after exploring its limit of entities)" : ""}.
                    </p>
                  )
                ) : null}
              </Panel>
            ) : null}
            {selection?.kind === "node" && nodes.get(selection.id) ? (
              <NodePanel
                node={nodes.get(selection.id)!}
                caseId={caseId}
                canResolve={canResolve}
                pathFrom={pathFrom}
                onPathFrom={() => {
                  setPathFrom(selection.id);
                  setPathTo(null);
                  canvas.current?.highlight([], []);
                }}
                onPathTo={() => {
                  setPathTo(selection.id);
                  setPathIndex(0);
                }}
              />
            ) : null}
            {selection?.kind === "edge" && edges.get(selection.id) ? (
              <EdgePanel
                edge={edges.get(selection.id)!}
                ends={{ source: nodes.get(edges.get(selection.id)!.source), target: nodes.get(edges.get(selection.id)!.target) }}
                caseId={snapshotId ? null : caseId}
                canEdit={canEdit}
              />
            ) : null}
            {!selection ? (
              <Panel>
                <p className="text-sm text-fg-muted">Select an entity or a relationship to see where it comes from.</p>
              </Panel>
            ) : null}
            {source.kind === "case" ? (
              <>
                <CandidatesPanel caseId={source.caseId} nodes={live.data?.nodes ?? []} canEdit={source.canEdit} />
                <SnapshotsPanel
                  caseId={source.caseId}
                  saving={save.isPending}
                  saveError={save.error}
                  openId={snapshotId}
                  onOpen={(id) => {
                    setSnapshotId(id);
                    setSelection(null);
                  }}
                  onSave={(label) =>
                    save.mutate({
                      label,
                      depth: params.depth,
                      case_only: params.scope === "case",
                      include_simulated: params.includeSimulated,
                      include_rejected: params.includeRejected,
                      include_derived: params.includeDerived,
                      entity_types: params.entityTypes,
                      relation_types: params.relationTypes,
                      statuses: params.statuses,
                      positions: view === "graph" ? (canvas.current?.positions() ?? {}) : {},
                    })
                  }
                />
              </>
            ) : null}
          </aside>
        </div>
      ) : null}

      {source.kind === "case" && graph ? (
        <Dialog open={asserting} onOpenChange={setAsserting} title="Assert a relationship">
          <AssertForm caseId={source.caseId} nodes={graph.nodes} onDone={() => setAsserting(false)} />
        </Dialog>
      ) : null}
    </div>
  );
}

function Summary({ graph }: { graph: GraphOut }) {
  const statuses = STATUS_ORDER.filter((status) => graph.stats.edge_statuses[status]);
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-fg-muted">
      <span>
        {plural(graph.stats.nodes, "entity", "entities")}, {plural(graph.stats.edges, "relationship")},{" "}
        {plural(graph.stats.components, "group")}
      </span>
      {graph.stats.simulated_nodes ? <Badge tone="warn">{graph.stats.simulated_nodes} simulated</Badge> : null}
      {statuses.map((status) => (
        <StatusBadge key={status} status={status} label={`${EDGE_STATUS[status]!.label}: ${graph.stats.edge_statuses[status]}`} />
      ))}
    </div>
  );
}

function Legend({ graph }: { graph: GraphOut }) {
  const present = new Set(graph.edges.map((edge) => edge.status));
  return (
    <details className="rounded-md border border-line bg-surface px-3 py-2 text-xs" open>
      <summary className="cursor-pointer font-medium text-fg-muted">Legend</summary>
      <ul className="mt-2 grid gap-1.5 sm:grid-cols-2">
        {STATUS_ORDER.map((status) => (
          <li key={status} className={present.has(status) ? "" : "opacity-50"}>
            <span className="inline-flex items-center gap-2 font-medium text-fg">
              <LineSample status={status} />
              {EDGE_STATUS[status]!.label}
            </span>{" "}
            <span className="text-fg-muted">{EDGE_STATUS[status]!.meaning}</span>
          </li>
        ))}
        <li>
          <span className="font-medium text-fg">Thick blue outline</span> <span className="text-fg-muted">an entity of the investigation (or the one asked about).</span>
        </li>
        <li>
          <span className="font-medium text-fg">[SIM], dashed outline</span> <span className="text-fg-muted">simulated: describes nothing real.</span>
        </li>
      </ul>
    </details>
  );
}

function GraphTable({ graph, onSelect }: { graph: GraphOut; onSelect: (selection: Selection) => void }) {
  const nodes = new Map(graph.nodes.map((node) => [node.id, node]));
  return (
    <Panel title="Relationships" bodyClassName="p-0">
      <div className="overflow-x-auto">
        <Table>
          <THead>
            <TR>
              <TH>From</TH>
              <TH>Relationship</TH>
              <TH>To</TH>
              <TH>Status</TH>
              <TH>Sources</TH>
              <TH>Evidence</TH>
            </TR>
          </THead>
          <TBody>
            {graph.edges.map((edge) => (
              <TR key={edge.id}>
                <TD className="break-all">
                  <button type="button" className="text-left text-accent hover:underline" onClick={() => onSelect({ kind: "node", id: edge.source })}>
                    {nodes.get(edge.source)?.simulated ? "[SIM] " : ""}
                    {nodes.get(edge.source)?.label ?? edge.source}
                  </button>
                </TD>
                <TD>
                  <button type="button" className="text-left text-accent hover:underline" onClick={() => onSelect({ kind: "edge", id: edge.id })}>
                    {edge.label}
                  </button>
                </TD>
                <TD className="break-all">
                  <button type="button" className="text-left text-accent hover:underline" onClick={() => onSelect({ kind: "node", id: edge.target })}>
                    {nodes.get(edge.target)?.simulated ? "[SIM] " : ""}
                    {nodes.get(edge.target)?.label ?? edge.target}
                  </button>
                </TD>
                <TD>
                  <span className="flex flex-wrap gap-1">
                    <StatusBadge status={edge.status} label={edge.status_label} />
                    {edge.simulated ? <Badge tone="warn">Simulated</Badge> : null}
                  </span>
                </TD>
                <TD className="text-fg-muted">{edge.sources.join(", ") || (edge.simulated ? "simulated provider" : "-")}</TD>
                <TD className="text-fg-muted">{edge.evidence_count}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </div>
      {graph.nodes.some((node) => node.degree === 0) ? (
        <p className="border-t border-line px-4 py-2 text-xs text-fg-muted">
          Without relationships shown:{" "}
          {graph.nodes
            .filter((node) => node.degree === 0)
            .map((node) => node.label)
            .join(", ")}
        </p>
      ) : null}
    </Panel>
  );
}
