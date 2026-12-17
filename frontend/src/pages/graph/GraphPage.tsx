/** The Relationship Graph page (/graph) and the Graph tab of an investigation. */
import { Link, useSearchParams } from "react-router";

import { useCase, useCases } from "@/api/cases";
import { useCan } from "@/app/context";
import { EmptyState, ErrorState } from "@/components/ui/feedback";
import { PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { formatDateTime } from "@/lib/format";
import { useCaseContext } from "@/pages/cases/CaseLayout";

import { GraphView } from "./GraphView";

export function CaseGraphTab() {
  const { caseId, detail } = useCaseContext();
  return (
    <GraphView
      key={caseId}
      source={{ kind: "case", caseId, canEdit: detail.can_edit, title: `${detail.investigation.case_ref} ${detail.investigation.title}` }}
    />
  );
}

export function GraphPage() {
  const [search] = useSearchParams();
  const entityId = search.get("entity");
  const caseId = search.get("case");
  return (
    <>
      <PageHeader
        title="Relationship Graph"
        description="Entities and the relationships between them, each relationship linked to the evidence behind it. Candidates are dashed; only analyst-verified relationships are drawn solid green."
      />
      {entityId ? (
        <GraphView key={entityId} source={{ kind: "entity", entityId, title: "Entity neighbourhood" }} />
      ) : caseId ? (
        <CaseGraph caseId={caseId} />
      ) : (
        <Chooser />
      )}
    </>
  );
}

function CaseGraph({ caseId }: { caseId: string }) {
  const detail = useCase(caseId);
  if (detail.isPending) return <Skeleton className="h-64" />;
  if (detail.isError) return <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />;
  const item = detail.data.investigation;
  return (
    <div className="space-y-3">
      <p className="text-sm text-fg-muted">
        Investigation{" "}
        <Link className="text-accent hover:underline" to={`/investigations/${item.id}`}>
          {item.case_ref} {item.title}
        </Link>
      </p>
      <GraphView key={caseId} source={{ kind: "case", caseId, canEdit: detail.data.can_edit, title: `${item.case_ref} ${item.title}` }} />
    </div>
  );
}

function Chooser() {
  const can = useCan();
  const cases = useCases({ sort: "updated", limit: 20 }, can("cases:read"));
  return (
    <Panel title="Open a graph" description="Choose an investigation, or open an entity's neighbourhood from its profile or from a graph.">
      {!can("cases:read") ? (
        <p className="text-sm text-fg-muted">Your role cannot read investigations.</p>
      ) : cases.isPending ? (
        <Skeleton className="h-32" />
      ) : cases.isError ? (
        <ErrorState error={cases.error} onRetry={() => void cases.refetch()} />
      ) : cases.data.items.length ? (
        <ul className="divide-y divide-line">
          {cases.data.items.map((item) => (
            <li key={item.id} className="flex items-center justify-between gap-3 py-2 text-sm">
              <Link className="min-w-0 truncate text-accent hover:underline" to={`/graph?case=${item.id}`}>
                <span className="font-mono text-xs text-fg-subtle">{item.case_ref}</span> {item.title}
              </Link>
              <span className="shrink-0 text-xs text-fg-subtle">updated {formatDateTime(item.updated_at)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState title="No investigations yet">Create an investigation and add indicators; its graph appears here.</EmptyState>
      )}
    </Panel>
  );
}
