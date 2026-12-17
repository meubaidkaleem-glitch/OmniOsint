/** Side panels of the relationship graph: a node, an edge (with its review and
 * confidence), analyst assertions, merge candidates and snapshots. */
import { GitMerge, Route } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";

import {
  useAssertRelationship,
  useAssessRelationship,
  useDecideMerge,
  useMergeCandidates,
  useProposeMerge,
  useRelationshipDetail,
  useRelationTypes,
  useReviewRelationship,
  useSnapshots,
  useUnmerge,
} from "@/api/graph";
import type { AssessIn, GraphEdgeOut, GraphNodeOut, MergeCandidateOut, RelationshipReviewIn } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Field, Input, Select } from "@/components/ui/form";
import { Badge, DefinitionList, Panel, Skeleton } from "@/components/ui/surface";
import { cn, formatDateTime } from "@/lib/format";
import { statusStyle } from "@/lib/graph";
import { profilePath } from "@/lib/intelligence";

export const TEXTAREA = "w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg";

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const style = statusStyle(status);
  return (
    <Badge tone={style.tone}>
      <LineSample status={status} />
      {label ?? style.label}
    </Badge>
  );
}

/** A short line in the status's style, for legends and badges. */
export function LineSample({ status, className }: { status: string; className?: string }) {
  const style = statusStyle(status);
  return (
    <span
      aria-hidden
      className={cn("inline-block w-6", className)}
      style={{
        borderTopWidth: style.line === "double" ? 4 : Math.max(1, Math.round(style.width)),
        borderTopStyle: style.line,
        borderTopColor: `var(--c-${style.color})`,
        opacity: style.opacity,
      }}
    />
  );
}

function evidencePath(caseId: string | null, evidenceId: string): string {
  return caseId ? `/investigations/${caseId}/evidence/${evidenceId}` : `/search/evidence/${evidenceId}`;
}

// --------------------------------------------------------------------------- node
export function NodePanel({
  node,
  caseId,
  canResolve,
  onPathFrom,
  onPathTo,
  pathFrom,
}: {
  node: GraphNodeOut;
  caseId: string | null;
  canResolve: boolean;
  onPathFrom: () => void;
  onPathTo: () => void;
  pathFrom: string | null;
}) {
  const can = useCan();
  const profile = profilePath({ id: node.id, type: node.type });
  return (
    <Panel title={node.label} description={node.type_label} bodyClassName="space-y-3">
      <div className="flex flex-wrap gap-1.5">
        {node.seed ? <Badge tone="accent">In the investigation</Badge> : null}
        {node.simulated ? <Badge tone="warn">Simulated: describes nothing real</Badge> : null}
        {node.aliases.length ? <Badge>Merged ({node.aliases.length + 1} records)</Badge> : null}
      </div>
      <DefinitionList
        items={[
          ["Identifier", <span className="break-all font-mono text-xs">{node.key}</span>],
          ["Relationships shown", node.degree],
          ["First seen", node.first_seen ? formatDateTime(node.first_seen) : "-"],
          ["Last seen", node.last_seen ? formatDateTime(node.last_seen) : "-"],
        ]}
      />
      <div className="flex flex-wrap gap-2">
        <Button size="sm" icon={<Route className="size-3.5" />} onClick={onPathFrom}>
          Paths from here
        </Button>
        {pathFrom && pathFrom !== node.id ? (
          <Button size="sm" variant="primary" icon={<Route className="size-3.5" />} onClick={onPathTo}>
            Paths to here
          </Button>
        ) : null}
        {can("evidence:read") ? (
          <Link className="inline-flex h-7 items-center text-xs text-accent hover:underline" to={`/graph?entity=${node.id}`}>
            Neighbourhood
          </Link>
        ) : null}
        {profile && can("evidence:read") ? (
          <Link className="inline-flex h-7 items-center text-xs text-accent hover:underline" to={profile}>
            Profile
          </Link>
        ) : null}
      </div>
      {node.aliases.length ? (
        <div className="space-y-2">
          <p className="text-xs font-medium text-fg-muted">Merged records</p>
          {node.aliases.map((alias) => (
            <AliasRow key={alias.id} alias={alias} caseId={caseId} canResolve={canResolve} />
          ))}
        </div>
      ) : null}
    </Panel>
  );
}

function AliasRow({
  alias,
  caseId,
  canResolve,
}: {
  alias: { id: string; label: string; type: string };
  caseId: string | null;
  canResolve: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [rationale, setRationale] = useState("");
  const unmerge = useUnmerge(caseId ?? "");
  return (
    <div className="rounded-md border border-line p-2 text-sm">
      <div className="flex items-center justify-between gap-2">
        <span className="break-all">{alias.label}</span>
        {caseId && canResolve ? (
          <Button size="sm" variant="ghost" onClick={() => setOpen(!open)}>
            Undo merge
          </Button>
        ) : null}
      </div>
      {open ? (
        <form
          className="mt-2 space-y-2"
          onSubmit={(event) => {
            event.preventDefault();
            unmerge.mutate({ entityId: alias.id, rationale }, { onSuccess: () => setOpen(false) });
          }}
        >
          <textarea
            aria-label="Why undo this merge"
            className={TEXTAREA}
            rows={2}
            value={rationale}
            onChange={(event) => setRationale(event.target.value)}
          />
          <FormError error={unmerge.error} fields={["rationale"]} />
          <Button size="sm" type="submit" loading={unmerge.isPending} disabled={rationale.trim().length < 3}>
            Undo merge
          </Button>
        </form>
      ) : null}
    </div>
  );
}

// --------------------------------------------------------------------------- edge
const DECISIONS: Array<{ value: RelationshipReviewIn["decision"]; label: string }> = [
  { value: "verified", label: "Verified (cite evidence reviewed as verified)" },
  { value: "needs_review", label: "Needs review" },
  { value: "conflicting", label: "Conflicting" },
  { value: "rejected", label: "Rejected" },
  { value: "cleared", label: "Clear my decision" },
];

const DIMENSIONS: Array<{ value: AssessIn["dimension"]; label: string }> = [
  { value: "source_reliability", label: "Source reliability" },
  { value: "identity_match", label: "Identity match" },
  { value: "relationship", label: "Relationship" },
  { value: "factual_verification", label: "Factual verification" },
  { value: "freshness", label: "Freshness" },
  { value: "completeness", label: "Completeness" },
];

export function EdgePanel({
  edge,
  ends,
  caseId,
  canEdit,
}: {
  edge: GraphEdgeOut;
  ends: { source?: GraphNodeOut; target?: GraphNodeOut };
  caseId: string | null;
  canEdit: boolean;
}) {
  const stored = edge.basis !== "identifier";
  const relationshipId = stored ? (edge.relationship_ids[0] ?? null) : null;
  const detail = useRelationshipDetail(caseId ?? "", caseId ? relationshipId : null);
  return (
    <Panel
      title={`${ends.source?.label ?? "?"} ${edge.label} ${ends.target?.label ?? "?"}`}
      description={edge.description ?? undefined}
      bodyClassName="space-y-3"
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <StatusBadge status={edge.status} label={edge.status_label} />
        {edge.confirmed ? <Badge tone="ok">Confirmed</Badge> : <Badge>Not confirmed</Badge>}
        {edge.inferred ? <Badge tone="warn">Inference</Badge> : null}
        {edge.simulated ? <Badge tone="warn">Simulated</Badge> : null}
      </div>
      <p className="text-sm text-fg-muted">{edge.reason}</p>
      <DefinitionList
        items={[
          ["Basis", { evidence: "Collected evidence", analyst: "Analyst assertion", identifier: "The identifiers" }[edge.basis]],
          ["Sources", edge.sources.length ? edge.sources.join(", ") : "-"],
          ["Independent sources", edge.independent_sources],
          ["Evidence", edge.evidence_count],
          ["First seen", edge.first_seen ? formatDateTime(edge.first_seen) : "-"],
          ["Last seen", edge.last_seen ? formatDateTime(edge.last_seen) : "-"],
        ]}
      />
      {!caseId && edge.evidence_ids.length ? (
        <ul className="space-y-1 text-xs">
          {edge.evidence_ids.map((id) => (
            <li key={id}>
              <Link className="font-mono text-accent hover:underline" to={evidencePath(null, id)}>
                {id}
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
      {caseId && relationshipId ? (
        detail.isPending ? (
          <Skeleton className="h-24" />
        ) : detail.isError ? (
          <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />
        ) : (
          <>
            <Section title="Evidence behind it">
              {detail.data.evidence.length ? (
                <ul className="space-y-1.5 text-xs">
                  {detail.data.evidence.map((item) => (
                    <li key={item.id} className="flex flex-wrap items-center gap-1.5">
                      <Link className="font-mono text-accent hover:underline" to={evidencePath(caseId, item.id)}>
                        {item.source_id} · {item.kind}
                      </Link>
                      <Badge tone={item.verification === "verified" ? "ok" : item.verification === "disputed" ? "danger" : "neutral"}>
                        {item.verification}
                      </Badge>
                      {item.simulated ? <Badge tone="warn">Simulated</Badge> : null}
                      <span className="text-fg-subtle">{formatDateTime(item.observed_at ?? item.collected_at)}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-fg-muted">No evidence in scope is linked to this relationship.</p>
              )}
            </Section>
            {detail.data.assertions.length ? (
              <Section title="Analyst assertions">
                {detail.data.assertions.map((item) => (
                  <p key={item.id} className="text-xs text-fg-muted">
                    {item.note} <span className="text-fg-subtle">({item.created_by ?? "unknown"}, {formatDateTime(item.created_at)})</span>
                  </p>
                ))}
              </Section>
            ) : null}
            <Section title="Confidence">
              <p className="text-xs text-fg-subtle">Six dimensions, each with its reason. There is no blended score.</p>
              <ul className="space-y-1.5 text-xs">
                {[...detail.data.confidence.computed, ...detail.data.confidence.analyst].map((item, index) => (
                  <li key={`${item.dimension}-${index}`}>
                    <span className="font-medium text-fg">{item.label}</span>{" "}
                    <Badge tone={item.value === "high" ? "ok" : item.value === "low" ? "warn" : "neutral"}>{item.value}</Badge>{" "}
                    <span className="text-fg-subtle">{item.method === "analyst" ? `analyst ${item.assessed_by ?? ""}` : "computed"}</span>
                    <p className="text-fg-muted">{item.rationale}</p>
                  </li>
                ))}
              </ul>
            </Section>
            {detail.data.reviews.length ? (
              <Section title="Review history">
                {detail.data.reviews.map((review) => (
                  <p key={review.id} className="text-xs text-fg-muted">
                    <StatusBadge status={review.decision === "cleared" ? "observed" : review.decision} label={review.decision} />{" "}
                    {review.rationale} <span className="text-fg-subtle">({review.reviewer}, {formatDateTime(review.reviewed_at)})</span>
                  </p>
                ))}
              </Section>
            ) : null}
            {canEdit ? (
              <>
                <ReviewForm
                  caseId={caseId}
                  relationshipId={relationshipId}
                  evidence={detail.data.evidence.map((item) => ({ id: item.id, label: `${item.source_id} · ${item.kind} (${item.verification})` }))}
                />
                <AssessForm caseId={caseId} relationshipId={relationshipId} />
              </>
            ) : null}
          </>
        )
      ) : null}
      {edge.basis === "identifier" ? (
        <Notice>Drawn from the identifiers for orientation: nothing was observed, so it cannot be reviewed.</Notice>
      ) : null}
    </Panel>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5 border-t border-line pt-3">
      <p className="text-xs font-medium text-fg-muted">{title}</p>
      {children}
    </div>
  );
}

function ReviewForm({
  caseId,
  relationshipId,
  evidence,
}: {
  caseId: string;
  relationshipId: string;
  evidence: Array<{ id: string; label: string }>;
}) {
  const can = useCan();
  const review = useReviewRelationship(caseId, relationshipId);
  const [decision, setDecision] = useState<RelationshipReviewIn["decision"]>("needs_review");
  const [rationale, setRationale] = useState("");
  const [cited, setCited] = useState<string[]>([]);
  if (!can("evidence:review")) return null;
  return (
    <Section title="Record a decision">
      <form
        className="space-y-2"
        onSubmit={(event) => {
          event.preventDefault();
          review.mutate(
            { decision, rationale, evidence_ids: cited },
            {
              onSuccess: () => {
                setRationale("");
                setCited([]);
              },
            },
          );
        }}
      >
        <Field label="Decision">
          {(props) => (
            <Select {...props} value={decision} onChange={(event) => setDecision(event.target.value as RelationshipReviewIn["decision"])}>
              {DECISIONS.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {evidence.length ? (
          <fieldset className="space-y-1">
            <legend className="text-xs text-fg-muted">Evidence cited</legend>
            {evidence.map((item) => (
              <label key={item.id} className="flex items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={cited.includes(item.id)}
                  onChange={(event) =>
                    setCited(event.target.checked ? [...cited, item.id] : cited.filter((id) => id !== item.id))
                  }
                />
                {item.label}
              </label>
            ))}
          </fieldset>
        ) : null}
        <Field label="Rationale">
          {(props) => (
            <textarea {...props} rows={2} className={TEXTAREA} value={rationale} onChange={(event) => setRationale(event.target.value)} />
          )}
        </Field>
        <FormError error={review.error} fields={["decision", "rationale", "evidence_ids"]} />
        <Button size="sm" type="submit" loading={review.isPending} disabled={rationale.trim().length < 3}>
          Record decision
        </Button>
      </form>
    </Section>
  );
}

function AssessForm({ caseId, relationshipId }: { caseId: string; relationshipId: string }) {
  const assess = useAssessRelationship(caseId, relationshipId);
  const [dimension, setDimension] = useState<AssessIn["dimension"]>("relationship");
  const [value, setValue] = useState<AssessIn["value"]>("medium");
  const [rationale, setRationale] = useState("");
  return (
    <Section title="Assess confidence">
      <form
        className="space-y-2"
        onSubmit={(event) => {
          event.preventDefault();
          assess.mutate({ dimension, value, rationale }, { onSuccess: () => setRationale("") });
        }}
      >
        <div className="grid grid-cols-2 gap-2">
          <Field label="Dimension">
            {(props) => (
              <Select {...props} value={dimension} onChange={(event) => setDimension(event.target.value as AssessIn["dimension"])}>
                {DIMENSIONS.map((item) => (
                  <option key={item.value} value={item.value}>
                    {item.label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Assessment">
            {(props) => (
              <Select {...props} value={value} onChange={(event) => setValue(event.target.value as AssessIn["value"])}>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="unknown">Unknown</option>
              </Select>
            )}
          </Field>
        </div>
        <Field label="Reason">
          {(props) => (
            <textarea {...props} rows={2} className={TEXTAREA} value={rationale} onChange={(event) => setRationale(event.target.value)} />
          )}
        </Field>
        <FormError error={assess.error} fields={["dimension", "value", "rationale"]} />
        <Button size="sm" type="submit" loading={assess.isPending} disabled={rationale.trim().length < 3}>
          Record assessment
        </Button>
      </form>
    </Section>
  );
}

// --------------------------------------------------------------------------- assert
export function AssertForm({
  caseId,
  nodes,
  onDone,
}: {
  caseId: string;
  nodes: GraphNodeOut[];
  onDone: () => void;
}) {
  const types = useRelationTypes();
  const assert = useAssertRelationship(caseId);
  const [source, setSource] = useState(nodes[0]?.id ?? "");
  const [target, setTarget] = useState(nodes[1]?.id ?? "");
  const [type, setType] = useState("associated_with");
  const [note, setNote] = useState("");
  const analyst = (types.data?.items ?? []).filter((item) => item.analyst);
  const sorted = [...nodes].sort((a, b) => a.label.localeCompare(b.label));
  return (
    <form
      className="space-y-3"
      onSubmit={(event) => {
        event.preventDefault();
        assert.mutate({ source_entity_id: source, target_entity_id: target, type, note }, { onSuccess: onDone });
      }}
    >
      <Notice>An assertion is a hypothesis: it is drawn as a candidate until evidence supports it and an analyst verifies it.</Notice>
      <Field label="From">
        {(props) => (
          <Select {...props} value={source} onChange={(event) => setSource(event.target.value)}>
            {sorted.map((node) => (
              <option key={node.id} value={node.id}>
                {node.type_label}: {node.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label="Relationship">
        {(props) => (
          <Select {...props} value={type} onChange={(event) => setType(event.target.value)}>
            {analyst.map((item) => (
              <option key={item.name} value={item.name}>
                {item.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label="To">
        {(props) => (
          <Select {...props} value={target} onChange={(event) => setTarget(event.target.value)}>
            {sorted.map((node) => (
              <option key={node.id} value={node.id}>
                {node.type_label}: {node.label}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label="Why you think so" hint="Kept with the relationship and shown to everyone who can see it.">
        {(props) => <textarea {...props} rows={3} className={TEXTAREA} value={note} onChange={(event) => setNote(event.target.value)} />}
      </Field>
      <FormError error={assert.error} fields={["source_entity_id", "target_entity_id", "type", "note"]} />
      <Button type="submit" variant="primary" loading={assert.isPending} disabled={!source || !target || source === target || note.trim().length < 3}>
        Add assertion
      </Button>
    </form>
  );
}

// --------------------------------------------------------------------------- candidates
export function CandidatesPanel({ caseId, nodes, canEdit }: { caseId: string; nodes: GraphNodeOut[]; canEdit: boolean }) {
  const candidates = useMergeCandidates(caseId);
  const [proposing, setProposing] = useState(false);
  if (candidates.isPending) return <Skeleton className="h-24" />;
  if (candidates.isError) return <ErrorState error={candidates.error} onRetry={() => void candidates.refetch()} />;
  const open = candidates.data.items.filter((item) => item.status === "pending");
  const closed = candidates.data.items.filter((item) => item.status !== "pending");
  const canResolve = candidates.data.can_resolve && canEdit;
  return (
    <Panel
      title="Entity resolution"
      description="Records that may describe the same thing. Nothing is merged without an analyst's decision, and never on a name, username, avatar or location alone."
      actions={
        canResolve ? (
          <Button size="sm" icon={<GitMerge className="size-3.5" />} onClick={() => setProposing(!proposing)}>
            Propose
          </Button>
        ) : null
      }
      bodyClassName="space-y-3"
    >
      {proposing ? <ProposeForm caseId={caseId} nodes={nodes} onDone={() => setProposing(false)} /> : null}
      {!open.length && !closed.length ? <p className="text-sm text-fg-muted">No merge candidates in this investigation.</p> : null}
      {open.map((item) => (
        <CandidateRow key={item.id} caseId={caseId} item={item} canResolve={canResolve} />
      ))}
      {closed.length ? (
        <details className="text-sm">
          <summary className="cursor-pointer text-fg-muted">Decided ({closed.length})</summary>
          <ul className="mt-2 space-y-1 text-xs text-fg-muted">
            {closed.map((item) => (
              <li key={item.id}>
                {item.a.label} / {item.b.label}: <span className="font-medium">{item.status}</span>
                {item.rationale ? ` (${item.rationale})` : ""}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </Panel>
  );
}

function CandidateRow({ caseId, item, canResolve }: { caseId: string; item: MergeCandidateOut; canResolve: boolean }) {
  const decide = useDecideMerge(caseId);
  const [decision, setDecision] = useState<"merge" | "reject" | null>(null);
  const [survivor, setSurvivor] = useState(item.a.id);
  const [rationale, setRationale] = useState("");
  const [evidence, setEvidence] = useState("");
  return (
    <div className="space-y-2 rounded-md border border-line p-3 text-sm">
      <p>
        <span className="font-medium">{item.a.label}</span> and <span className="font-medium">{item.b.label}</span>
      </p>
      <p className="text-xs text-fg-muted">
        {item.rule_label} · proposed by {item.proposed_by}, {formatDateTime(item.proposed_at)}
        {item.rationale ? ` · ${item.rationale}` : ""}
      </p>
      {canResolve && !decision ? (
        <div className="flex gap-2">
          <Button size="sm" onClick={() => setDecision("merge")}>
            Merge
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setDecision("reject")}>
            Not the same
          </Button>
        </div>
      ) : null}
      {decision ? (
        <form
          className="space-y-2"
          onSubmit={(event) => {
            event.preventDefault();
            decide.mutate(
              {
                candidateId: item.id,
                decision,
                rationale,
                survivor_id: decision === "merge" ? survivor : null,
                evidence_ids: evidence.split(/[\s,]+/).filter(Boolean),
              },
              { onSuccess: () => setDecision(null) },
            );
          }}
        >
          {decision === "merge" ? (
            <Field label="Keep as the main record">
              {(props) => (
                <Select {...props} value={survivor} onChange={(event) => setSurvivor(event.target.value)}>
                  <option value={item.a.id}>{item.a.label}</option>
                  <option value={item.b.id}>{item.b.label}</option>
                </Select>
              )}
            </Field>
          ) : null}
          <Field label="Rationale">
            {(props) => (
              <textarea {...props} rows={2} className={TEXTAREA} value={rationale} onChange={(event) => setRationale(event.target.value)} />
            )}
          </Field>
          {decision === "merge" ? (
            <Field
              label="Evidence ids"
              optional
              hint="The evidence that shows they are the same, from the Evidence tab. Required unless an identifier rule found the pair; people and organisations need evidence reviewed as verified."
            >
              {(props) => <Input {...props} value={evidence} onChange={(event) => setEvidence(event.target.value)} />}
            </Field>
          ) : null}
          <FormError error={decide.error} fields={["rationale", "survivor_id", "evidence_ids"]} />
          <div className="flex gap-2">
            <Button size="sm" type="submit" variant="primary" loading={decide.isPending} disabled={rationale.trim().length < 3}>
              {decision === "merge" ? "Merge" : "Record: not the same"}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setDecision(null)}>
              Cancel
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}

function ProposeForm({ caseId, nodes, onDone }: { caseId: string; nodes: GraphNodeOut[]; onDone: () => void }) {
  const propose = useProposeMerge(caseId);
  const sorted = [...nodes].sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
  const [a, setA] = useState(sorted[0]?.id ?? "");
  const [b, setB] = useState(sorted[1]?.id ?? "");
  const [rationale, setRationale] = useState("");
  return (
    <form
      className="space-y-2 rounded-md border border-line p-3"
      onSubmit={(event) => {
        event.preventDefault();
        propose.mutate({ entity_a_id: a, entity_b_id: b, rationale }, { onSuccess: onDone });
      }}
    >
      {[
        ["First record", a, setA],
        ["Second record", b, setB],
      ].map(([label, value, set]) => (
        <Field key={label as string} label={label as string}>
          {(props) => (
            <Select {...props} value={value as string} onChange={(event) => (set as (v: string) => void)(event.target.value)}>
              {sorted.map((node) => (
                <option key={node.id} value={node.id}>
                  {node.type_label}: {node.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
      ))}
      <Field label="Why they may be the same">
        {(props) => <textarea {...props} rows={2} className={TEXTAREA} value={rationale} onChange={(event) => setRationale(event.target.value)} />}
      </Field>
      <FormError error={propose.error} fields={["entity_a_id", "entity_b_id", "rationale"]} />
      <Button size="sm" type="submit" loading={propose.isPending} disabled={!a || !b || a === b || rationale.trim().length < 3}>
        Propose merge
      </Button>
    </form>
  );
}

// --------------------------------------------------------------------------- snapshots
export function SnapshotsPanel({
  caseId,
  onSave,
  saving,
  saveError,
  onOpen,
  openId,
}: {
  caseId: string;
  onSave: (label: string) => void;
  saving: boolean;
  saveError: unknown;
  onOpen: (id: string | null) => void;
  openId: string | null;
}) {
  const snapshots = useSnapshots(caseId);
  const [label, setLabel] = useState("");
  return (
    <Panel title="Snapshots" description="The graph as it is drawn now, kept with the case." bodyClassName="space-y-3">
      <form
        className="flex gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          onSave(label);
          setLabel("");
        }}
      >
        <Input aria-label="Snapshot label" placeholder="Label" value={label} onChange={(event) => setLabel(event.target.value)} />
        <Button type="submit" size="md" loading={saving} disabled={!label.trim()}>
          Save
        </Button>
      </form>
      <FormError error={saveError} fields={["label"]} />
      {snapshots.data?.items.length ? (
        <ul className="space-y-1 text-sm">
          {snapshots.data.items.map((item) => (
            <li key={item.id} className="flex items-center justify-between gap-2">
              <span className="min-w-0 truncate">
                {item.label}{" "}
                <span className="text-xs text-fg-subtle">
                  {formatDateTime(item.created_at)} · {String(item.stats.nodes ?? "?")} entities
                </span>
              </span>
              <Button size="sm" variant={openId === item.id ? "primary" : "ghost"} onClick={() => onOpen(openId === item.id ? null : item.id)}>
                {openId === item.id ? "Close" : "Open"}
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-fg-muted">No snapshots yet.</p>
      )}
    </Panel>
  );
}
