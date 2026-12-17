import { Pencil, Play, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router";

import {
  useAddIndicator,
  useAttachScope,
  useDeleteFinding,
  useDetachScope,
  useFindings,
  useRemoveIndicator,
  useRemoveMember,
  useSaveFinding,
  useSetMember,
  useUpdateCase,
} from "@/api/cases";
import { useScopes } from "@/api/queries";
import type { CaseDetailOut, FindingOut } from "@/api/types";
import { useCan } from "@/app/context";
import { Button, IconButton } from "@/components/ui/button";
import { EmptyState, FormError, Notice } from "@/components/ui/feedback";
import { Field, Input, Select } from "@/components/ui/form";
import { Dialog } from "@/components/ui/overlay";
import { Badge, DefinitionList, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { CASE_ROLE, FINDING_KIND, FINDING_STATUS, SEVERITY } from "@/lib/cases";
import { plural, SCOPE_STATUS, statusOf } from "@/lib/collection";
import { formatDateTime } from "@/lib/format";
import { useCaseContext } from "@/pages/cases/CaseLayout";

const TEXTAREA = "w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg";

export function OverviewTab() {
  const { detail } = useCaseContext();
  const item = detail.investigation;
  const counts = detail.counts;
  const [editing, setEditing] = useState(false);
  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 space-y-5">
        <Panel
          title="Investigation"
          actions={
            detail.can_manage && detail.writable ? (
              <Button size="sm" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(true)}>
                Edit
              </Button>
            ) : null
          }
        >
          <DefinitionList
            items={[
              ["Reference", <span key="ref" className="font-mono">{item.case_ref}</span>],
              ["Objective", item.objective ?? "-"],
              ["Description", item.description ? <span key="d" className="whitespace-pre-wrap">{item.description}</span> : "-"],
              ["Tags", item.tags.length ? item.tags.join(", ") : "-"],
              ["Assigned analyst", item.assignee ? `${item.assignee.display_name} (${item.assignee.username})` : "-"],
              ["Status changed", formatDateTime(item.status_changed_at)],
              ["Last changed", formatDateTime(item.updated_at)],
            ]}
          />
          {counts.simulated_evidence ? (
            <Notice tone="warn" className="mt-4" title="Simulated evidence">
              {simulatedShare(counts.simulated_evidence, counts.evidence)}
            </Notice>
          ) : null}
        </Panel>
        <IndicatorsPanel detail={detail} />
        <FindingsPanel detail={detail} />
      </div>
      <aside className="space-y-5">
        <Panel title="In this investigation" bodyClassName="text-sm">
          <ul className="space-y-1.5">
            <li>{plural(counts.indicators, "indicator")}</li>
            <li>
              {plural(counts.requests, "collection run")}
              {counts.running_jobs ? (
                <span className="text-fg-muted"> · {plural(counts.running_jobs, "job")} in progress</span>
              ) : null}
              {counts.failed_jobs ? <span className="text-danger"> · {plural(counts.failed_jobs, "failed job")}</span> : null}
            </li>
            <li>{plural(counts.evidence, "piece of evidence", "pieces of evidence")}</li>
            <li>{plural(counts.findings, "finding")}</li>
            <li>{plural(counts.notes, "note")}</li>
          </ul>
        </Panel>
        <MembersPanel detail={detail} />
        <ScopesPanel detail={detail} />
      </aside>
      {editing ? <EditCaseDialog detail={detail} onClose={() => setEditing(false)} /> : null}
    </div>
  );
}

/** "All 3 pieces of evidence came from...", "1 of the 4 pieces...", "The only piece...". */
function simulatedShare(simulated: number, total: number): string {
  const subject =
    simulated === total
      ? total === 1
        ? "The only piece of evidence"
        : `All ${total} pieces of evidence`
      : `${simulated} of the ${total} pieces of evidence`;
  const tail = simulated === 1 ? "It is test data and describes nothing real." : "They are test data and describe nothing real.";
  return `${subject} came from the simulated provider. ${tail}`;
}

function EditCaseDialog({ detail, onClose }: { detail: CaseDetailOut; onClose: () => void }) {
  const item = detail.investigation;
  const update = useUpdateCase(item.id);
  const [title, setTitle] = useState(item.title);
  const [objective, setObjective] = useState(item.objective ?? "");
  const [description, setDescription] = useState(item.description ?? "");
  const [tags, setTags] = useState(item.tags.join(", "));
  const [assignee, setAssignee] = useState(item.assignee?.username ?? "");

  function submit(event: FormEvent) {
    event.preventDefault();
    update.mutate(
      {
        title,
        objective,
        description,
        tags: tags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean),
        assignee: assignee.trim() || null,
        clear_assignee: !assignee.trim() && Boolean(item.assignee),
      },
      { onSuccess: onClose },
    );
  }

  return (
    <Dialog open onOpenChange={(value) => (value ? null : onClose())} title="Edit investigation">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Title">{(props) => <Input {...props} value={title} maxLength={200} onChange={(event) => setTitle(event.target.value)} />}</Field>
        <Field label="Objective" optional>
          {(props) => <Input {...props} value={objective} maxLength={5000} onChange={(event) => setObjective(event.target.value)} />}
        </Field>
        <Field label="Description" optional>
          {(props) => <textarea {...props} rows={4} className={TEXTAREA} value={description} onChange={(event) => setDescription(event.target.value)} />}
        </Field>
        <Field label="Tags" optional hint="Separated by commas.">
          {(props) => <Input {...props} value={tags} onChange={(event) => setTags(event.target.value)} />}
        </Field>
        <Field label="Assigned analyst" optional hint="Username; empty to unassign.">
          {(props) => <Input {...props} value={assignee} onChange={(event) => setAssignee(event.target.value)} />}
        </Field>
        <FormError error={update.error} fields={["title", "tags", "assignee", "objective", "description"]} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={update.isPending}>
            Save
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function IndicatorsPanel({ detail }: { detail: CaseDetailOut }) {
  const caseId = detail.investigation.id;
  const add = useAddIndicator(caseId);
  const remove = useRemoveIndicator(caseId);
  const [value, setValue] = useState("");

  function submit(event: FormEvent) {
    event.preventDefault();
    add.mutate({ input: value.trim() }, { onSuccess: () => setValue("") });
  }

  return (
    <Panel title="Indicators" description="What this investigation starts from. Collect runs Universal Search for the case." bodyClassName="space-y-3">
      {detail.indicators.length ? (
        <div className="overflow-x-auto rounded-md border border-line">
          <Table>
            <THead>
              <TR>
                <TH>Type</TH>
                <TH>Indicator</TH>
                <TH>Added</TH>
                <TH className="w-28" />
              </TR>
            </THead>
            <TBody>
              {detail.indicators.map((row) => (
                <TR key={row.id}>
                  <TD className="whitespace-nowrap text-fg-muted">{row.label}</TD>
                  <TD className="break-all font-mono text-xs">{row.display}</TD>
                  <TD className="whitespace-nowrap text-fg-muted">{formatDateTime(row.created_at)}</TD>
                  <TD className="text-right">
                    <span className="inline-flex gap-1">
                      {detail.collectable && detail.can_edit ? (
                        <Link
                          to={`/search?q=${encodeURIComponent(row.value)}&case=${caseId}`}
                          className="inline-flex items-center gap-1 rounded px-1.5 py-1 text-xs text-accent hover:bg-surface-3"
                        >
                          <Play className="size-3.5" /> Collect
                        </Link>
                      ) : null}
                      {detail.can_edit ? (
                        <IconButton label={`Remove ${row.display}`} onClick={() => remove.mutate(row.id)}>
                          <Trash2 className="size-4" />
                        </IconButton>
                      ) : null}
                    </span>
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </div>
      ) : (
        <p className="text-sm text-fg-muted">No indicators yet.</p>
      )}
      {detail.can_edit ? (
        <form onSubmit={submit} className="flex gap-2">
          <Input aria-label="New indicator" placeholder="Domain, IP, email, hash, CVE..." value={value} onChange={(event) => setValue(event.target.value)} />
          <Button type="submit" icon={<Plus className="size-4" />} disabled={!value.trim()} loading={add.isPending}>
            Add indicator
          </Button>
        </form>
      ) : null}
      <FormError error={add.error ?? remove.error} fields={["input", "type"]} />
    </Panel>
  );
}

function FindingsPanel({ detail }: { detail: CaseDetailOut }) {
  const caseId = detail.investigation.id;
  const findings = useFindings(caseId);
  const remove = useDeleteFinding(caseId);
  const [editing, setEditing] = useState<FindingOut | "new" | null>(null);
  return (
    <Panel
      title="Findings"
      description="Conclusions stated by analysts, each citing the evidence it rests on. Confidence assessment arrives in Phase 7."
      actions={
        detail.can_edit ? (
          <Button size="sm" icon={<Plus className="size-4" />} onClick={() => setEditing("new")}>
            New finding
          </Button>
        ) : null
      }
      bodyClassName="space-y-3"
    >
      {findings.isPending ? (
        <Skeleton className="h-20" />
      ) : !findings.data?.items.length ? (
        <p className="text-sm text-fg-muted">No findings yet.</p>
      ) : (
        <ul className="space-y-3">
          {findings.data.items.map((finding) => {
            const status = statusOf(FINDING_STATUS, finding.status);
            const severity = statusOf(SEVERITY, finding.severity);
            return (
              <li key={finding.id} className="rounded-md border border-line p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-fg">{finding.title}</span>
                  <Badge tone={severity.tone}>{severity.label}</Badge>
                  <Badge tone={status.tone}>{status.label}</Badge>
                  {finding.category ? <span className="text-xs text-fg-subtle">{finding.category}</span> : null}
                  {finding.kind !== "general" ? (
                    <Badge tone={statusOf(FINDING_KIND, finding.kind).tone}>
                      {statusOf(FINDING_KIND, finding.kind).label}
                      {finding.vulnerability ? `: ${finding.vulnerability}` : ""}
                    </Badge>
                  ) : null}
                  {finding.cites_simulated ? <Badge tone="warn">Cites simulated evidence</Badge> : null}
                  {detail.can_edit ? (
                    <span className="ml-auto flex gap-1">
                      <IconButton label={`Edit ${finding.title}`} onClick={() => setEditing(finding)}>
                        <Pencil className="size-4" />
                      </IconButton>
                      <IconButton label={`Delete ${finding.title}`} onClick={() => remove.mutate(finding.id)}>
                        <Trash2 className="size-4" />
                      </IconButton>
                    </span>
                  ) : null}
                </div>
                {finding.kind === "product_observed" ? (
                  <p className="mt-1.5 text-xs text-fg-muted">
                    A product or version affected by {finding.vulnerability} was observed; the vulnerability is not verified.
                  </p>
                ) : null}
                {finding.kind_warning ? (
                  <Notice tone="warn" className="mt-1.5" title="Verification no longer shown">
                    {finding.kind_warning}
                  </Notice>
                ) : null}
                <p className="mt-1.5 whitespace-pre-wrap text-sm text-fg-muted">{finding.summary}</p>
                <p className="mt-1.5 text-xs text-fg-subtle">
                  {finding.evidence_ids.length
                    ? `Cites ${finding.evidence_ids.length} piece${finding.evidence_ids.length === 1 ? "" : "s"} of evidence: `
                    : "Cites no evidence yet."}
                  {finding.evidence_ids.map((id, index) => (
                    <span key={id}>
                      {index ? ", " : ""}
                      <Link className="text-accent hover:underline" to={`/investigations/${caseId}/evidence/${id}`}>
                        {id.slice(-8)}
                      </Link>
                    </span>
                  ))}
                </p>
              </li>
            );
          })}
        </ul>
      )}
      <FormError error={remove.error} />
      {editing ? (
        <FindingDialog caseId={caseId} finding={editing === "new" ? null : editing} onClose={() => setEditing(null)} />
      ) : null}
    </Panel>
  );
}

function FindingDialog({ caseId, finding, onClose }: { caseId: string; finding: FindingOut | null; onClose: () => void }) {
  const save = useSaveFinding(caseId);
  const [title, setTitle] = useState(finding?.title ?? "");
  const [summary, setSummary] = useState(finding?.summary ?? "");
  const [category, setCategory] = useState(finding?.category ?? "");
  const [severity, setSeverity] = useState<FindingOut["severity"]>(finding?.severity ?? "info");
  const [status, setStatus] = useState<FindingOut["status"]>(finding?.status ?? "candidate");
  const [kind, setKind] = useState<FindingOut["kind"]>(finding?.kind ?? "general");
  const [vulnerability, setVulnerability] = useState(finding?.vulnerability ?? "");
  const [evidence, setEvidence] = useState("");

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = {
      title,
      summary,
      category: category || null,
      severity,
      status,
      kind,
      vulnerability: kind === "general" ? null : vulnerability.trim() || null,
    };
    if (finding) {
      save.mutate({ findingId: finding.id, body }, { onSuccess: onClose });
    } else {
      const evidenceIds = evidence
        .split(/[\s,]+/)
        .map((item) => item.trim())
        .filter(Boolean);
      save.mutate({ body: { ...body, evidence_ids: evidenceIds } }, { onSuccess: onClose });
    }
  }

  return (
    <Dialog open onOpenChange={(value) => (value ? null : onClose())} title={finding ? "Edit finding" : "New finding"} width="max-w-xl">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Title">{(props) => <Input {...props} value={title} maxLength={200} onChange={(event) => setTitle(event.target.value)} />}</Field>
        <Field label="Summary" hint="What is concluded, and why the evidence supports it.">
          {(props) => <textarea {...props} rows={5} className={TEXTAREA} value={summary} onChange={(event) => setSummary(event.target.value)} />}
        </Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Severity">
            {(props) => (
              <Select {...props} value={severity} onChange={(event) => setSeverity(event.target.value as FindingOut["severity"])}>
                {Object.entries(SEVERITY).map(([key, value]) => (
                  <option key={key} value={key}>
                    {value.label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Status">
            {(props) => (
              <Select {...props} value={status} onChange={(event) => setStatus(event.target.value as FindingOut["status"])}>
                {Object.entries(FINDING_STATUS).map(([key, value]) => (
                  <option key={key} value={key}>
                    {value.label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label="Category" optional>
            {(props) => <Input {...props} value={category} maxLength={64} onChange={(event) => setCategory(event.target.value)} />}
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Kind" hint={FINDING_KIND[kind]?.hint}>
            {(props) => (
              <Select {...props} value={kind} onChange={(event) => setKind(event.target.value as FindingOut["kind"])}>
                {Object.entries(FINDING_KIND).map(([key, value]) => (
                  <option key={key} value={key}>
                    {value.label}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {kind !== "general" ? (
            <Field label="Vulnerability" hint="Its identifier, for example CVE-2021-44228.">
              {(props) => (
                <Input {...props} value={vulnerability} maxLength={80} onChange={(event) => setVulnerability(event.target.value)} />
              )}
            </Field>
          ) : null}
        </div>
        {finding ? (
          <p className="text-xs text-fg-subtle">Cite or remove evidence from its page in the Evidence tab.</p>
        ) : (
          <Field label="Evidence" optional hint="Ids of evidence attached to this investigation, separated by spaces or commas. A supported finding must cite some.">
            {(props) => <Input {...props} value={evidence} onChange={(event) => setEvidence(event.target.value)} />}
          </Field>
        )}
        <FormError error={save.error} fields={["title", "summary", "status", "severity", "category", "evidence_ids", "kind", "vulnerability"]} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={save.isPending} disabled={!title.trim() || !summary.trim()}>
            Save finding
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function MembersPanel({ detail }: { detail: CaseDetailOut }) {
  const caseId = detail.investigation.id;
  const setMember = useSetMember(caseId);
  const removeMember = useRemoveMember(caseId);
  const [user, setUser] = useState("");
  const [role, setRole] = useState("editor");
  return (
    <Panel title="Members" bodyClassName="space-y-3 text-sm">
      {detail.members.length ? (
        <ul className="space-y-1.5">
          {detail.members.map((member) => (
            <li key={member.user_id} className="flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate">
                {member.display_name} <span className="text-fg-subtle">({member.username})</span>
                {member.is_assignee ? <Badge tone="accent" className="ml-1.5">Assigned</Badge> : null}
              </span>
              {detail.can_manage && detail.writable ? (
                <>
                  <Select
                    aria-label={`Role of ${member.username}`}
                    className="h-7 w-28 text-xs"
                    value={member.role}
                    onChange={(event) => setMember.mutate({ user: member.username, role: event.target.value })}
                  >
                    {Object.entries(CASE_ROLE).map(([key, label]) => (
                      <option key={key} value={key}>
                        {label}
                      </option>
                    ))}
                  </Select>
                  <IconButton label={`Remove ${member.username}`} onClick={() => removeMember.mutate(member.username)}>
                    <Trash2 className="size-4" />
                  </IconButton>
                </>
              ) : (
                <span className="text-fg-muted">{CASE_ROLE[member.role]}</span>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-fg-muted">No members. Administrators and auditors can still open it.</p>
      )}
      {detail.can_manage && detail.writable ? (
        <form
          className="flex gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            setMember.mutate({ user: user.trim(), role }, { onSuccess: () => setUser("") });
          }}
        >
          <Input aria-label="Username to add" placeholder="Username" className="h-8" value={user} onChange={(event) => setUser(event.target.value)} />
          <Select aria-label="Role" className="h-8 w-28" value={role} onChange={(event) => setRole(event.target.value)}>
            {Object.entries(CASE_ROLE).map(([key, label]) => (
              <option key={key} value={key}>
                {label}
              </option>
            ))}
          </Select>
          <Button size="sm" type="submit" disabled={!user.trim()}>
            Add member
          </Button>
        </form>
      ) : null}
      <FormError error={setMember.error ?? removeMember.error} fields={["user", "role"]} />
    </Panel>
  );
}

function ScopesPanel({ detail }: { detail: CaseDetailOut }) {
  const can = useCan();
  const caseId = detail.investigation.id;
  const manage = detail.can_manage && detail.writable && can("scopes:read");
  const scopes = useScopes(manage);
  const attach = useAttachScope(caseId);
  const detach = useDetachScope(caseId);
  const [choice, setChoice] = useState("");
  const attached = new Set(detail.scopes.map((scope) => scope.id));
  const available = (scopes.data?.items ?? []).filter((scope) => scope.status === "active" && !attached.has(scope.id));
  return (
    <Panel title="Scopes" description="Active collection here may use only these." bodyClassName="space-y-3 text-sm">
      {detail.scopes.length ? (
        <ul className="space-y-1.5">
          {detail.scopes.map((scope) => {
            const status = statusOf(SCOPE_STATUS, scope.status);
            return (
              <li key={scope.id} className="flex items-center gap-2">
                <span className="min-w-0 flex-1 truncate">{scope.name}</span>
                <Badge tone={status.tone}>{status.label}</Badge>
                {manage ? (
                  <IconButton label={`Detach ${scope.name}`} onClick={() => detach.mutate(scope.id)}>
                    <Trash2 className="size-4" />
                  </IconButton>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : (
        <EmptyState title="No scope attached">Passive collection needs none. Active work needs a recorded scope here.</EmptyState>
      )}
      {manage ? (
        <form
          className="flex gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            attach.mutate(choice, { onSuccess: () => setChoice("") });
          }}
        >
          <Select aria-label="Scope to attach" className="h-8" value={choice} onChange={(event) => setChoice(event.target.value)}>
            <option value="">Choose a recorded scope</option>
            {available.map((scope) => (
              <option key={scope.id} value={scope.id}>
                {scope.name}
              </option>
            ))}
          </Select>
          <Button size="sm" type="submit" disabled={!choice} loading={attach.isPending}>
            Attach
          </Button>
        </form>
      ) : null}
      <FormError error={attach.error ?? detach.error} fields={["scope_id"]} />
    </Panel>
  );
}
