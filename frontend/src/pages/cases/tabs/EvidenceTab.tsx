import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";

import {
  useAttachEvidence,
  useCaseEvidence,
  useCaseRaw,
  useCaseResults,
  useDetachEvidence,
  useFindingEvidence,
  useFindings,
  useReviewEvidence,
  useSaveNote,
} from "@/api/cases";
import type { CaseEvidenceDetailOut, ReviewIn } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Badge, DefinitionList, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { ATTACHMENT, FINDING_STATUS, REVIEW_STATUS } from "@/lib/cases";
import { plural, statusOf } from "@/lib/collection";
import { formatDateTime } from "@/lib/format";
import { useCaseContext } from "@/pages/cases/CaseLayout";

const TEXTAREA = "w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg";

export function EvidenceListTab() {
  const { caseId, detail } = useCaseContext();
  const can = useCan();
  const results = useCaseResults(caseId, { limit: 100, sort: "collected", order: "desc" });
  const attach = useAttachEvidence(caseId);
  const [evidenceId, setEvidenceId] = useState("");

  return (
    <div className="space-y-5">
      {detail.can_edit && can("evidence:read") ? (
        <Panel title="Attach evidence" description="Evidence collected elsewhere, by its id (shown on every evidence page).">
          <form
            className="flex gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              attach.mutate({ evidence_id: evidenceId.trim() }, { onSuccess: () => setEvidenceId("") });
            }}
          >
            <Input aria-label="Evidence id" placeholder="Evidence id" value={evidenceId} onChange={(event) => setEvidenceId(event.target.value)} />
            <Button type="submit" disabled={!evidenceId.trim()} loading={attach.isPending}>
              Attach
            </Button>
          </form>
          <FormError error={attach.error} fields={["evidence_id"]} />
        </Panel>
      ) : null}
      {results.isPending ? (
        <Skeleton className="h-48" />
      ) : results.isError ? (
        <ErrorState error={results.error} onRetry={() => void results.refetch()} />
      ) : !results.data.items.length ? (
        <EmptyState title="No evidence attached">Collect for an indicator, or attach evidence by its id.</EmptyState>
      ) : (
        <Panel title="Evidence" description={`${plural(results.data.total, "piece", "pieces")}, newest first. Open one for its provenance, integrity and review.`} bodyClassName="p-0">
          <div className="overflow-x-auto">
            <Table>
              <THead>
                <TR>
                  <TH>Observation</TH>
                  <TH>Entity</TH>
                  <TH>Source</TH>
                  <TH>How it got here</TH>
                  <TH>Verification</TH>
                  <TH>Collected</TH>
                </TR>
              </THead>
              <TBody>
                {results.data.items.map((row) => {
                  const review = statusOf(REVIEW_STATUS, row.verification);
                  return (
                    <TR key={row.evidence.id}>
                      <TD>
                        <Link className="text-accent hover:underline" to={`/investigations/${caseId}/evidence/${row.evidence.id}`}>
                          {row.evidence.observation_kind}
                        </Link>
                      </TD>
                      <TD className="break-all">{row.entity.display_name}</TD>
                      <TD className="whitespace-nowrap text-fg-muted">
                        {row.evidence.source_id}
                        {row.evidence.is_simulated ? <Badge tone="warn" className="ml-1.5">Simulated</Badge> : null}
                      </TD>
                      <TD className="text-xs text-fg-muted">{ATTACHMENT[row.attached] ?? row.attached}</TD>
                      <TD>
                        <Badge tone={review.tone}>{review.label}</Badge>
                      </TD>
                      <TD className="whitespace-nowrap text-fg-muted">{formatDateTime(row.evidence.collected_at)}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          </div>
        </Panel>
      )}
    </div>
  );
}

export function CaseEvidencePage() {
  const { caseId, detail: caseDetail } = useCaseContext();
  const { evidenceId = "" } = useParams();
  const detail = useCaseEvidence(caseId, evidenceId);
  if (detail.isPending) return <Skeleton className="h-64" />;
  if (detail.isError) return <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />;
  return <EvidenceView caseId={caseId} data={detail.data} canEdit={caseDetail.can_edit} />;
}

function EvidenceView({ caseId, data, canEdit }: { caseId: string; data: CaseEvidenceDetailOut; canEdit: boolean }) {
  const { evidence, entity, source, integrity } = data;
  const navigate = useNavigate();
  const detach = useDetachEvidence(caseId);
  const values = (evidence.normalized.attributes as Record<string, unknown> | undefined) ?? {};
  const related = (evidence.normalized.related as Array<{ type: string; value: string; relation: string }> | undefined) ?? [];
  const review = statusOf(REVIEW_STATUS, data.verification.status);

  return (
    <div className="space-y-5">
      <p className="text-xs">
        <Link to={`/investigations/${caseId}/evidence`} className="text-fg-subtle hover:underline">
          ← Evidence in this investigation
        </Link>
      </p>
      {evidence.is_simulated ? (
        <Notice tone="warn" title="Simulated evidence">
          Generated by the simulated provider for testing. It describes nothing real and cannot be reviewed.
        </Notice>
      ) : null}
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel
          title="Observation"
          description={evidence.observation_kind}
          actions={
            canEdit && data.attached === "attached" ? (
              <Button
                size="sm"
                variant="danger"
                loading={detach.isPending}
                onClick={() => detach.mutate(evidence.id, { onSuccess: () => void navigate(`/investigations/${caseId}/evidence`) })}
              >
                Detach
              </Button>
            ) : null
          }
        >
          <DefinitionList
            items={[
              ["Entity", `${entity.label}: ${entity.display_name}`],
              ...Object.entries(values).map(([key, value]): [string, string] => [
                key.replaceAll("_", " "),
                typeof value === "object" ? JSON.stringify(value) : String(value),
              ]),
            ]}
          />
          {related.length ? (
            <div className="mt-4">
              <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-fg-subtle">
                Mentions (candidate relationships, not confirmed links)
              </h3>
              <ul className="space-y-1 text-sm">
                {related.map((item) => (
                  <li key={`${item.type}:${item.value}`}>
                    <span className="text-fg-muted">{item.relation.replaceAll("_", " ")}</span> {item.type.replaceAll("_", " ")}{" "}
                    <code>{item.value}</code>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <FormError error={detach.error} />
        </Panel>
        <Panel title="Provenance">
          <DefinitionList
            items={[
              ["Source", source ? `${source.name} (${source.kind})` : evidence.source_id],
              ["Here because", ATTACHMENT[data.attached] ?? data.attached],
              ["Collected", formatDateTime(evidence.collected_at)],
              ["Observed", evidence.observed_at ? formatDateTime(evidence.observed_at) : "not stated by the source"],
              ["Provider object", evidence.provider_object_id ?? "-"],
              ["Evidence id", <code key="id" className="break-all text-xs">{evidence.id}</code>],
              ["Transformations", evidence.transformation_history.map((step) => `${String(step.step)} by ${String(step.by)}`).join("; ")],
            ]}
          />
        </Panel>
      </div>
      <Panel title="Integrity" description={integrity.detail}>
        <div className="flex flex-wrap gap-2 text-sm">
          <Badge tone={integrity.content_hash_valid ? "ok" : "danger"}>
            Content {integrity.content_hash_valid ? "matches its hash" : "does not match its hash"}
          </Badge>
          <Badge tone={integrity.raw_available ? (integrity.raw_hash_valid ? "ok" : "danger") : "neutral"}>
            {integrity.raw_available ? (integrity.raw_hash_valid ? "Raw response matches its hash" : "Raw response altered") : "Raw response not stored"}
          </Badge>
        </div>
      </Panel>
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Verification" description={REVIEW_STATUS[data.verification.status]?.description} bodyClassName="space-y-3">
          <div className="flex items-center gap-2 text-sm">
            <Badge tone={review.tone}>{review.label}</Badge>
            {data.verification.reviewer ? (
              <span className="text-fg-muted">
                by {data.verification.reviewer}, {formatDateTime(data.verification.reviewed_at ?? "")}
              </span>
            ) : null}
          </div>
          {evidence.is_simulated ? (
            <p className="text-sm text-fg-muted">Simulated evidence cannot be reviewed: it describes nothing real.</p>
          ) : null}
          <ReviewForm caseId={caseId} evidenceId={evidence.id} disabled={!canEdit || evidence.is_simulated} />
          {data.reviews.length ? (
            <ol className="space-y-2 text-sm">
              {data.reviews.map((item) => (
                <li key={item.id} className="border-l-2 border-line pl-3">
                  <Badge tone={statusOf(REVIEW_STATUS, item.status).tone}>{statusOf(REVIEW_STATUS, item.status).label}</Badge>{" "}
                  <span className="text-xs text-fg-subtle">
                    {item.reviewer_label}, {formatDateTime(item.reviewed_at)}
                  </span>
                  <p className="mt-0.5 text-fg-muted">{item.rationale}</p>
                </li>
              ))}
            </ol>
          ) : null}
        </Panel>
        <FindingsAndNotes caseId={caseId} data={data} canEdit={canEdit} />
      </div>
      <RawPanel caseId={caseId} evidenceId={evidence.id} available={integrity.raw_available} />
    </div>
  );
}

function ReviewForm({ caseId, evidenceId, disabled }: { caseId: string; evidenceId: string; disabled: boolean }) {
  const can = useCan();
  const review = useReviewEvidence(caseId);
  const [status, setStatus] = useState<ReviewIn["status"]>("verified");
  const [rationale, setRationale] = useState("");
  if (disabled || !can("evidence:review")) return null;
  return (
    <form
      className="space-y-2"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        review.mutate({ evidenceId, status, rationale }, { onSuccess: () => setRationale("") });
      }}
    >
      <div className="flex gap-2">
        <Select aria-label="Review" className="h-8 w-40" value={status} onChange={(event) => setStatus(event.target.value as ReviewIn["status"])}>
          {Object.entries(REVIEW_STATUS).map(([key, value]) => (
            <option key={key} value={key}>
              {value.label}
            </option>
          ))}
        </Select>
        <Input aria-label="Why" placeholder="Why (what you checked)" className="h-8" value={rationale} onChange={(event) => setRationale(event.target.value)} />
        <Button size="sm" type="submit" disabled={rationale.trim().length < 3} loading={review.isPending}>
          Record
        </Button>
      </div>
      <FormError error={review.error} fields={["status", "rationale"]} />
    </form>
  );
}

function FindingsAndNotes({ caseId, data, canEdit }: { caseId: string; data: CaseEvidenceDetailOut; canEdit: boolean }) {
  const findings = useFindings(caseId);
  const cite = useFindingEvidence(caseId);
  const saveNote = useSaveNote(caseId);
  const [finding, setFinding] = useState("");
  const [note, setNote] = useState("");
  const cited = new Set(data.findings.map((item) => item.id));
  const others = (findings.data?.items ?? []).filter((item) => !cited.has(item.id));
  return (
    <Panel title="Findings and notes" bodyClassName="space-y-4 text-sm">
      <div>
        <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-fg-subtle">Cited by</h3>
        {data.findings.length ? (
          <ul className="space-y-1">
            {data.findings.map((item) => (
              <li key={item.id} className="flex items-center gap-2">
                <span className="flex-1">{item.title}</span>
                <Badge tone={statusOf(FINDING_STATUS, item.status).tone}>{statusOf(FINDING_STATUS, item.status).label}</Badge>
                {canEdit ? (
                  <Button size="sm" onClick={() => cite.mutate({ findingId: item.id, evidenceId: data.evidence.id, cite: false })}>
                    Remove
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-fg-muted">No finding cites it.</p>
        )}
        {canEdit && others.length ? (
          <form
            className="mt-2 flex gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              cite.mutate({ findingId: finding, evidenceId: data.evidence.id, cite: true }, { onSuccess: () => setFinding("") });
            }}
          >
            <Select aria-label="Finding" className="h-8" value={finding} onChange={(event) => setFinding(event.target.value)}>
              <option value="">Cite in a finding...</option>
              {others.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.title}
                </option>
              ))}
            </Select>
            <Button size="sm" type="submit" disabled={!finding}>
              Cite
            </Button>
          </form>
        ) : null}
        <FormError error={cite.error} />
      </div>
      <div>
        <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-fg-subtle">Notes</h3>
        {data.notes.length ? (
          <ul className="space-y-2">
            {data.notes.map((item) => (
              <li key={item.id} className="border-l-2 border-line pl-3">
                <p className="whitespace-pre-wrap">{item.body}</p>
                <p className="text-xs text-fg-subtle">
                  {item.author_label}, {formatDateTime(item.created_at)}
                </p>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-fg-muted">No notes about it.</p>
        )}
        {canEdit ? (
          <form
            className="mt-2 space-y-2"
            onSubmit={(event) => {
              event.preventDefault();
              saveNote.mutate(
                { body: { body: note, target_type: "evidence", target_id: data.evidence.id } },
                { onSuccess: () => setNote("") },
              );
            }}
          >
            <Field label="Add a note">
              {(props) => <textarea {...props} rows={2} className={TEXTAREA} value={note} onChange={(event) => setNote(event.target.value)} />}
            </Field>
            <Button size="sm" type="submit" disabled={!note.trim()} loading={saveNote.isPending}>
              Add note
            </Button>
            <FormError error={saveNote.error} />
          </form>
        ) : null}
      </div>
    </Panel>
  );
}

function RawPanel({ caseId, evidenceId, available }: { caseId: string; evidenceId: string; available: boolean }) {
  const can = useCan();
  const [show, setShow] = useState(false);
  const [unmasked, setUnmasked] = useState(false);
  const raw = useCaseRaw(caseId, evidenceId, unmasked, show);
  return (
    <Panel
      title="Raw response"
      description="As the provider sent it. Fields that look like credentials are masked unless you choose otherwise."
      actions={
        <Button size="sm" onClick={() => setShow(true)} disabled={show || !available}>
          Show
        </Button>
      }
    >
      {can("evidence:read_raw") ? (
        <Checkbox
          label="Show unmasked"
          description="Recorded in the audit trail and this investigation's activity."
          checked={unmasked}
          onChange={(event) => setUnmasked(event.target.checked)}
        />
      ) : null}
      {show ? (
        raw.isPending ? (
          <Skeleton className="mt-3 h-32" />
        ) : raw.isError ? (
          <div className="mt-3">
            <ErrorState error={raw.error} />
          </div>
        ) : (
          <pre className="mt-3 max-h-[32rem] overflow-auto rounded-md border border-line bg-surface-2 p-3 text-xs">
            {raw.data.format === "json" ? JSON.stringify(raw.data.body, null, 2) : String(raw.data.body)}
          </pre>
        )
      ) : null}
    </Panel>
  );
}
