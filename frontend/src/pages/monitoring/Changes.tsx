/** A comparison of two observations: what was added, removed or changed. */
import { Badge } from "@/components/ui/surface";
import { valueText } from "@/lib/monitoring";

interface ChangeItem {
  path: string;
  change: "added" | "removed" | "changed";
  before?: unknown;
  after?: unknown;
}

interface RelatedItem {
  type: string;
  value: string;
  relation: string;
}

export interface ComparisonLike {
  summary?: string;
  changes?: ChangeItem[];
  context?: ChangeItem[];
  related_added?: RelatedItem[];
  related_removed?: RelatedItem[];
}

const TONE = { added: "ok", removed: "danger", changed: "warn" } as const;

function ChangeRow({ item }: { item: ChangeItem }) {
  return (
    <li className="flex flex-wrap items-baseline gap-2 text-sm">
      <Badge tone={TONE[item.change]}>{item.change}</Badge>
      <span className="font-mono text-xs text-fg-muted">{item.path}</span>
      {item.change === "changed" ? (
        <span className="break-all">
          <span className="text-fg-muted line-through">{valueText(item.before)}</span> → {valueText(item.after)}
        </span>
      ) : (
        <span className="break-all">{valueText(item.change === "added" ? item.after : item.before)}</span>
      )}
    </li>
  );
}

export function Changes({ comparison }: { comparison: ComparisonLike }) {
  const changes = comparison.changes ?? [];
  const context = comparison.context ?? [];
  const added = comparison.related_added ?? [];
  const removed = comparison.related_removed ?? [];
  return (
    <div className="space-y-3">
      {comparison.summary ? <p className="text-sm text-fg">{comparison.summary}</p> : null}
      {changes.length ? (
        <ul className="space-y-1" aria-label="Changes">
          {changes.map((item, index) => (
            <ChangeRow key={`${item.path}-${index}`} item={item} />
          ))}
        </ul>
      ) : null}
      {added.length || removed.length ? (
        <div>
          <p className="mb-1 text-xs font-medium uppercase tracking-wide text-fg-subtle">Related entities</p>
          <ul className="space-y-1 text-sm" aria-label="Related entities">
            {added.map((item) => (
              <li key={`+${item.type}${item.value}${item.relation}`}>
                <Badge tone="ok">added</Badge> <span className="break-all font-mono text-xs">{item.value}</span>{" "}
                <span className="text-fg-subtle">({item.relation.replaceAll("_", " ")})</span>
              </li>
            ))}
            {removed.map((item) => (
              <li key={`-${item.type}${item.value}${item.relation}`}>
                <Badge tone="danger">removed</Badge> <span className="break-all font-mono text-xs">{item.value}</span>{" "}
                <span className="text-fg-subtle">({item.relation.replaceAll("_", " ")})</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {context.length ? (
        <details className="text-sm">
          <summary className="cursor-pointer text-fg-muted">
            {context.length} value(s) that vary between lookups (not counted as changes)
          </summary>
          <ul className="mt-1 space-y-1">
            {context.map((item, index) => (
              <ChangeRow key={`${item.path}-${index}`} item={item} />
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}
