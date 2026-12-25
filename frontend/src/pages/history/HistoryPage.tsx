/** Historical Intelligence: how an entity's observations changed between
 * collections, and a side-by-side comparison of any two of them. */
import { History } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { useComparison, useTimeline } from "@/api/monitoring";
import type { HistorySeriesOut } from "@/api/types";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { formatDateTime } from "@/lib/format";
import { Changes } from "@/pages/monitoring/Changes";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Without an entity: how to open one. */
export function HistoryIndexPage() {
  const navigate = useNavigate();
  const [value, setValue] = useState("");
  function submit(event: FormEvent) {
    event.preventDefault();
    void navigate(`/historical/${value.trim()}`);
  }
  return (
    <>
      <PageHeader
        title="Historical Intelligence"
        description="Every observation OmniOSINT collected for an entity, by source, with what changed between collections."
      />
      <Panel bodyClassName="space-y-3">
        <p className="text-sm text-fg-muted">
          Open an entity's history from its profile (History), from an alert, or by its identifier. History starts with
          the first collection: OmniOSINT does not buy historical DNS or WHOIS data.
        </p>
        <form className="flex flex-wrap items-end gap-3" onSubmit={submit}>
          <div className="min-w-80">
            <Field label="Entity identifier">
              {(props) => (
                <Input {...props} value={value} placeholder="00000000-0000-0000-0000-000000000000" onChange={(event) => setValue(event.target.value)} />
              )}
            </Field>
          </div>
          <Button type="submit" icon={<History className="size-4" aria-hidden />} disabled={!UUID.test(value.trim())}>
            Show history
          </Button>
        </form>
      </Panel>
    </>
  );
}

function SeriesPanel({
  series,
  picked,
  onPick,
}: {
  series: HistorySeriesOut;
  picked: string[];
  onPick: (evidenceId: string) => void;
}) {
  return (
    <Panel
      title={`${series.provider} · ${series.kind}`}
      description={`${series.observations} observation(s), ${series.changes} change(s)${series.source_id !== series.provider ? `; source ${series.source_id}` : ""}.`}
    >
      <ol className="space-y-1" aria-label={`Observations from ${series.provider}`}>
        {[...series.points].reverse().map((point) => (
          <li key={point.evidence_id} className="flex flex-wrap items-center gap-2 text-sm">
            <Checkbox
              label={formatDateTime(point.collected_at)}
              checked={picked.includes(point.evidence_id)}
              onChange={() => onPick(point.evidence_id)}
            />
            {point.changed ? <Badge tone="warn">changed</Badge> : <Badge>same as before</Badge>}
            {point.is_simulated ? <Badge tone="warn">simulated</Badge> : null}
            <Link className="text-xs text-accent hover:underline" to={`/search/evidence/${point.evidence_id}`}>
              Evidence
            </Link>
          </li>
        ))}
      </ol>
    </Panel>
  );
}

export function HistoryPage() {
  const { entityId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const [includeSimulated, setIncludeSimulated] = useState(true);
  const timeline = useTimeline(entityId, includeSimulated);
  const picked = [params.get("earlier") ?? "", params.get("later") ?? ""].filter(Boolean);

  function pick(evidenceId: string) {
    const next = picked.includes(evidenceId)
      ? picked.filter((item) => item !== evidenceId)
      : [...picked, evidenceId].slice(-2);
    const [first, second] = next;
    setParams({ ...(first ? { earlier: first } : {}), ...(second ? { later: second } : {}) }, { replace: true });
  }

  if (timeline.isError) return <ErrorState error={timeline.error} onRetry={() => void timeline.refetch()} />;
  if (timeline.isPending) return <Skeleton className="h-64" />;
  const data = timeline.data;

  return (
    <>
      <PageHeader
        meta={
          <Link className="hover:underline" to="/historical">
            Historical Intelligence · {data.entity.type}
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
        description={
          data.first_seen
            ? `First collected ${formatDateTime(data.first_seen)}, last ${formatDateTime(data.last_seen)}.`
            : "Not collected yet."
        }
        actions={
          <Link
            className="inline-flex h-9 items-center rounded-md px-3 text-sm text-accent hover:bg-surface-3"
            to={`/graph?entity=${data.entity.id}`}
          >
            Relationship graph
          </Link>
        }
      />
      <div className="space-y-4">
        <Notice tone="info">{data.note}</Notice>
        {data.truncated ? <Notice tone="warn">Only the newest 1000 observations are shown.</Notice> : null}
        <Checkbox
          label="Include simulated test data"
          checked={includeSimulated}
          onChange={(event) => setIncludeSimulated(event.target.checked)}
        />
        <Comparison earlier={picked[0] ?? ""} later={picked[1] ?? ""} />
        {data.series.length === 0 ? (
          <EmptyState title="No observations you may see">Collect this entity from a search or a watch.</EmptyState>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {data.series.map((series) => (
              <SeriesPanel key={`${series.provider}|${series.source_id}|${series.kind}`} series={series} picked={picked} onPick={pick} />
            ))}
          </div>
        )}
      </div>
    </>
  );
}

function Comparison({ earlier, later }: { earlier: string; later: string }) {
  const comparison = useComparison(earlier, later);
  if (!earlier || !later) {
    return (
      <Panel title="Compare two observations">
        <p className="text-sm text-fg-muted">Tick two observations below to compare them. The earlier one is always shown first.</p>
      </Panel>
    );
  }
  return (
    <Panel title="Comparison">
      {comparison.isError ? (
        <ErrorState error={comparison.error} />
      ) : comparison.isPending ? (
        <Skeleton className="h-16" />
      ) : (
        <div className="space-y-3">
          <p className="text-sm text-fg-muted">
            {comparison.data.earlier.provider} on {formatDateTime(comparison.data.earlier.collected_at)} compared with{" "}
            {comparison.data.later.provider} on {formatDateTime(comparison.data.later.collected_at)}.
          </p>
          {comparison.data.notes.map((note) => (
            <Notice key={note} tone="warn">
              {note}
            </Notice>
          ))}
          <Changes comparison={comparison.data} />
          <p className="text-xs text-fg-subtle">{comparison.data.note}</p>
        </div>
      )}
    </Panel>
  );
}
