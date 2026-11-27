import { useState } from "react";
import { Link, useSearchParams } from "react-router";

import { useCases, useCompare } from "@/api/cases";
import { EmptyState, ErrorState } from "@/components/ui/feedback";
import { Field, Select } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { CASE_STATUS } from "@/lib/cases";
import { plural, statusOf } from "@/lib/collection";

function Column({ title, items }: { title: string; items: ReadonlyArray<string | Record<string, string>> }) {
  return (
    <div className="min-w-0">
      <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-fg-subtle">
        {title} <span className="font-normal">({items.length})</span>
      </h3>
      {items.length ? (
        <ul className="space-y-0.5 text-sm">
          {items.map((item) =>
            typeof item === "string" ? (
              <li key={item} className="break-all">
                {item}
              </li>
            ) : (
              <li key={`${item.type ?? ""}:${item.value ?? ""}`} className="break-all">
                <span className="mr-1.5 text-xs text-fg-subtle">{(item.type ?? "").replaceAll("_", " ")}</span>
                {item.value}
              </li>
            ),
          )}
        </ul>
      ) : (
        <p className="text-sm text-fg-subtle">None</p>
      )}
    </div>
  );
}

export function ComparePage() {
  const [params, setParams] = useSearchParams();
  const [a, setA] = useState(params.get("a") ?? "");
  const [b, setB] = useState(params.get("b") ?? "");
  const cases = useCases({ sort: "updated", limit: 200 });
  const compared = useCompare(a, b);

  function choose(which: "a" | "b", value: string) {
    if (which === "a") setA(value);
    else setB(value);
    const next = new URLSearchParams(params);
    if (value) next.set(which, value);
    else next.delete(which);
    setParams(next, { replace: true });
  }

  const options = cases.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Compare investigations"
        description="Indicators, entities and sources that two investigations share, and those only one of them has."
        meta={
          <Link to="/investigations" className="hover:underline">
            ← Investigations
          </Link>
        }
      />
      <Panel bodyClassName="grid gap-3 md:grid-cols-2">
        {(["a", "b"] as const).map((which) => (
          <Field key={which} label={which === "a" ? "Investigation A" : "Investigation B"}>
            {(props) => (
              <Select {...props} value={which === "a" ? a : b} onChange={(event) => choose(which, event.target.value)}>
                <option value="">Choose...</option>
                {options.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.case_ref} · {item.title}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        ))}
      </Panel>
      <div className="mt-5">
        {!a || !b ? (
          <EmptyState title="Choose two investigations" />
        ) : a === b ? (
          <EmptyState title="Choose two different investigations" />
        ) : compared.isPending ? (
          <Skeleton className="h-48" />
        ) : compared.isError ? (
          <ErrorState error={compared.error} />
        ) : (
          <div className="space-y-5">
            <div className="grid gap-5 md:grid-cols-2">
              {(["a", "b"] as const).map((which) => {
                const summary = compared.data[which] as {
                  id: string;
                  case_ref: string;
                  title: string;
                  status: string;
                  counts: Record<string, number>;
                };
                const status = statusOf(CASE_STATUS, summary.status);
                return (
                  <Panel
                    key={which}
                    title={
                      <span className="flex flex-wrap items-center gap-2">
                        <Link className="text-accent hover:underline" to={`/investigations/${summary.id}`}>
                          {summary.case_ref}
                        </Link>
                        <Badge tone={status.tone}>{status.label}</Badge>
                      </span>
                    }
                    description={summary.title}
                  >
                    <p className="text-sm text-fg-muted">
                      {[
                        plural(summary.counts.indicators ?? 0, "indicator"),
                        plural(summary.counts.evidence ?? 0, "piece of evidence", "pieces of evidence"),
                        plural(summary.counts.findings ?? 0, "finding"),
                        plural(summary.counts.requests ?? 0, "collection run"),
                      ].join(", ")}
                    </p>
                  </Panel>
                );
              })}
            </div>
            {(["indicators", "entities", "sources"] as const).map((section) => (
              <Panel key={section} title={section[0]!.toUpperCase() + section.slice(1)} bodyClassName="grid gap-4 md:grid-cols-3">
                <Column title="In both" items={compared.data[section].both ?? []} />
                <Column title="Only in A" items={compared.data[section].only_a ?? []} />
                <Column title="Only in B" items={compared.data[section].only_b ?? []} />
              </Panel>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
