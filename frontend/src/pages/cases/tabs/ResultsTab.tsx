import { Download, LayoutGrid, Rows3, SlidersHorizontal } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";

import { useCaseResults, type ResultFilters } from "@/api/cases";
import { downloadFile } from "@/api/client";
import type { ResultRowOut } from "@/api/types";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError } from "@/components/ui/feedback";
import { Checkbox, Input, Select } from "@/components/ui/form";
import { MenuContent, MenuLabel, MenuRoot, MenuTrigger } from "@/components/ui/overlay";
import { Badge, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { REVIEW_STATUS } from "@/lib/cases";
import { statusOf, useDebouncedValue } from "@/lib/collection";
import { cn, formatDateTime } from "@/lib/format";
import { useCaseContext } from "@/pages/cases/CaseLayout";

const PAGE = 25;
const COLUMNS = {
  entity: "Entity",
  observation: "Observation",
  attributes: "Attributes",
  source: "Source",
  observed: "Observed",
  collected: "Collected",
  verification: "Verification",
} as const;
type Column = keyof typeof COLUMNS;

function attributes(row: ResultRowOut): string {
  const values = (row.evidence.normalized.attributes as Record<string, unknown> | undefined) ?? {};
  return Object.entries(values)
    .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`)
    .join(" · ");
}

export function ResultsTab() {
  const { caseId, detail } = useCaseContext();
  const [params] = useSearchParams();
  const [text, setText] = useState(params.get("q") ?? "");
  const [kind, setKind] = useState("");
  const [source, setSource] = useState("");
  const [entityType, setEntityType] = useState("");
  const [verification, setVerification] = useState("");
  const [hideSimulated, setHideSimulated] = useState(false);
  const [sort, setSort] = useState("collected");
  const [order, setOrder] = useState<"asc" | "desc">("desc");
  const [offset, setOffset] = useState(0);
  const [view, setView] = useState<"table" | "cards">("table");
  const [columns, setColumns] = useState<Set<Column>>(
    new Set<Column>(["entity", "observation", "attributes", "source", "collected", "verification"]),
  );
  const [exportError, setExportError] = useState<unknown>(null);
  const query = useDebouncedValue(text.trim(), 250);
  const filters: ResultFilters = {
    q: query || undefined,
    kind: kind || undefined,
    source: source || undefined,
    entity_type: entityType || undefined,
    verification: verification || undefined,
    simulated: hideSimulated ? "false" : undefined,
    sort,
    order,
    offset,
    limit: PAGE,
  };
  const results = useCaseResults(caseId, filters);
  const facets = results.data?.facets;

  function change<T>(setter: (value: T) => void) {
    return (value: T) => {
      setter(value);
      setOffset(0);
    };
  }

  async function exportCsv() {
    setExportError(null);
    try {
      const query: Record<string, string | undefined> = {
        q: filters.q,
        kind: filters.kind,
        source: filters.source,
        entity_type: filters.entity_type,
        verification: filters.verification,
        simulated: filters.simulated,
        sort: filters.sort,
        order: filters.order,
        format: "csv",
      };
      await downloadFile(
        `/investigations/${caseId}/evidence`,
        query,
        `${detail.investigation.case_ref}-results.csv`,
      );
    } catch (error) {
      setExportError(error);
    }
  }

  function toggleColumn(column: Column) {
    const next = new Set(columns);
    if (next.has(column)) next.delete(column);
    else next.add(column);
    setColumns(next);
  }

  return (
    <Panel
      title="Results"
      description="The evidence attached to this investigation, one row per observation."
      actions={
        <div className="flex gap-1.5">
          <Button
            size="sm"
            variant={view === "table" ? "primary" : "secondary"}
            icon={<Rows3 className="size-4" />}
            onClick={() => setView("table")}
            aria-pressed={view === "table"}
          >
            Table
          </Button>
          <Button
            size="sm"
            variant={view === "cards" ? "primary" : "secondary"}
            icon={<LayoutGrid className="size-4" />}
            onClick={() => setView("cards")}
            aria-pressed={view === "cards"}
          >
            Cards
          </Button>
          <MenuRoot>
            <MenuTrigger asChild>
              <Button size="sm" icon={<SlidersHorizontal className="size-4" />}>
                Columns
              </Button>
            </MenuTrigger>
            <MenuContent>
              <MenuLabel>Show columns</MenuLabel>
              <div className="space-y-1 px-2.5 py-1">
                {(Object.keys(COLUMNS) as Column[]).map((column) => (
                  <Checkbox
                    key={column}
                    label={COLUMNS[column]}
                    checked={columns.has(column)}
                    onChange={() => toggleColumn(column)}
                  />
                ))}
              </div>
            </MenuContent>
          </MenuRoot>
          <Button size="sm" icon={<Download className="size-4" />} onClick={() => void exportCsv()}>
            CSV
          </Button>
        </div>
      }
      bodyClassName="space-y-3"
    >
      <div className="grid gap-2 md:grid-cols-[minmax(0,2fr)_repeat(4,minmax(0,1fr))_auto]">
        <Input
          aria-label="Search results"
          placeholder="Entity, observation or attribute..."
          value={text}
          onChange={(event) => change(setText)(event.target.value)}
        />
        <Select aria-label="Observation" value={kind} onChange={(event) => change(setKind)(event.target.value)}>
          <option value="">Every observation</option>
          {facets?.kinds?.map((item) => (
            <option key={item} value={item}>
              {item}
            </option>
          ))}
        </Select>
        <Select aria-label="Source" value={source} onChange={(event) => change(setSource)(event.target.value)}>
          <option value="">Every source</option>
          {facets?.sources?.map((item) => (
            <option key={item} value={item}>
              {item}
            </option>
          ))}
        </Select>
        <Select aria-label="Entity type" value={entityType} onChange={(event) => change(setEntityType)(event.target.value)}>
          <option value="">Every entity type</option>
          {facets?.entity_types?.map((item) => (
            <option key={item} value={item}>
              {item.replaceAll("_", " ")}
            </option>
          ))}
        </Select>
        <Select aria-label="Verification" value={verification} onChange={(event) => change(setVerification)(event.target.value)}>
          <option value="">Any verification</option>
          {Object.entries(REVIEW_STATUS).map(([key, value]) => (
            <option key={key} value={key}>
              {value.label}
            </option>
          ))}
        </Select>
        <Select
          aria-label="Sort"
          value={`${sort}:${order}`}
          onChange={(event) => {
            const [nextSort = "collected", nextOrder = "desc"] = event.target.value.split(":");
            setSort(nextSort);
            setOrder(nextOrder as "asc" | "desc");
            setOffset(0);
          }}
        >
          <option value="collected:desc">Newest collected</option>
          <option value="collected:asc">Oldest collected</option>
          <option value="observed:desc">Newest observed</option>
          <option value="entity:asc">Entity A–Z</option>
          <option value="kind:asc">Observation A–Z</option>
          <option value="source:asc">Source A–Z</option>
        </Select>
      </div>
      <Checkbox label="Hide simulated evidence" checked={hideSimulated} onChange={(event) => change(setHideSimulated)(event.target.checked)} />
      <FormError error={exportError} />
      {results.isPending ? (
        <Skeleton className="h-48" />
      ) : results.isError ? (
        <ErrorState error={results.error} onRetry={() => void results.refetch()} />
      ) : !results.data.items.length ? (
        <EmptyState title={results.data.total || query || kind || source ? "No result matches" : "No evidence yet"}>
          Evidence appears here when collection runs for this investigation or an analyst attaches some.
        </EmptyState>
      ) : view === "table" ? (
        <div className="overflow-x-auto rounded-md border border-line">
          <Table>
            <THead>
              <TR>
                {(Object.keys(COLUMNS) as Column[])
                  .filter((column) => columns.has(column))
                  .map((column) => (
                    <TH key={column}>{COLUMNS[column]}</TH>
                  ))}
              </TR>
            </THead>
            <TBody>
              {results.data.items.map((row) => (
                <ResultTableRow key={row.evidence.id} row={row} caseId={caseId} columns={columns} />
              ))}
            </TBody>
          </Table>
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {results.data.items.map((row) => {
            const review = statusOf(REVIEW_STATUS, row.verification);
            return (
              <Link
                key={row.evidence.id}
                to={`/investigations/${caseId}/evidence/${row.evidence.id}`}
                className="block rounded-md border border-line p-3 hover:border-line-strong"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-fg-subtle">{row.entity.label}</span>
                  <Badge tone={review.tone}>{review.label}</Badge>
                  {row.evidence.is_simulated ? <Badge tone="warn">Simulated</Badge> : null}
                </div>
                <p className="mt-1 break-all font-medium text-fg">{row.entity.display_name}</p>
                <p className="text-sm text-accent">{row.evidence.observation_kind}</p>
                <p className="mt-1 line-clamp-3 text-xs text-fg-muted">{attributes(row)}</p>
                <p className="mt-2 text-xs text-fg-subtle">
                  {row.evidence.source_id} · {formatDateTime(row.evidence.collected_at)}
                </p>
              </Link>
            );
          })}
        </div>
      )}
      {results.data && results.data.total > 0 ? (
        <div className="flex items-center justify-between text-xs text-fg-muted">
          <span>
            {offset + 1}–{offset + results.data.items.length} of {results.data.total}
          </span>
          <span className="flex gap-2">
            <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              Previous
            </Button>
            <Button size="sm" disabled={offset + PAGE >= results.data.total} onClick={() => setOffset(offset + PAGE)}>
              Next
            </Button>
          </span>
        </div>
      ) : null}
    </Panel>
  );
}

function ResultTableRow({ row, caseId, columns }: { row: ResultRowOut; caseId: string; columns: Set<Column> }) {
  const review = statusOf(REVIEW_STATUS, row.verification);
  const cells: Record<Column, React.ReactNode> = {
    entity: (
      <span className="break-all">
        <span className="mr-1.5 text-xs text-fg-subtle">{row.entity.label}</span>
        {row.entity.display_name}
      </span>
    ),
    observation: (
      <Link className="text-accent hover:underline" to={`/investigations/${caseId}/evidence/${row.evidence.id}`}>
        {row.evidence.observation_kind}
      </Link>
    ),
    attributes: <span className="line-clamp-2 text-xs text-fg-muted">{attributes(row)}</span>,
    source: (
      <span className="whitespace-nowrap text-fg-muted">
        {row.evidence.source_id}
        {row.evidence.is_simulated ? <Badge tone="warn" className="ml-1.5">Simulated</Badge> : null}
      </span>
    ),
    observed: <span className="whitespace-nowrap text-fg-muted">{row.evidence.observed_at ? formatDateTime(row.evidence.observed_at) : "-"}</span>,
    collected: <span className="whitespace-nowrap text-fg-muted">{formatDateTime(row.evidence.collected_at)}</span>,
    verification: <Badge tone={review.tone}>{review.label}</Badge>,
  };
  return (
    <TR className={cn(row.evidence.is_simulated && "opacity-90")}>
      {(Object.keys(COLUMNS) as Column[])
        .filter((column) => columns.has(column))
        .map((column) => (
          <TD key={column}>{cells[column]}</TD>
        ))}
    </TR>
  );
}
