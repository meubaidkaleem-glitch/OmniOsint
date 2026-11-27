import { GitCompare, Plus, Search } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { useCases, useCreateCase, type CaseFilters } from "@/api/cases";
import type { CaseStatus } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Dialog } from "@/components/ui/overlay";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { CASE_ROLE, CASE_STATUS, CASE_STATUS_ORDER } from "@/lib/cases";
import { statusOf, useDebouncedValue } from "@/lib/collection";
import { formatDateTime } from "@/lib/format";

const PAGE = 25;

export function CasesPage() {
  const can = useCan();
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [statuses, setStatuses] = useState<CaseStatus[]>([]);
  const [tag, setTag] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [sort, setSort] = useState<NonNullable<CaseFilters["sort"]>>("updated");
  const [deleted, setDeleted] = useState(false);
  const [offset, setOffset] = useState(0);
  const [creating, setCreating] = useState(false);
  const query = useDebouncedValue(text.trim(), 250);
  const filters: CaseFilters = {
    q: query || undefined,
    status: statuses.length ? statuses : undefined,
    tag: tag.trim() || undefined,
    created_from: from ? new Date(`${from}T00:00:00Z`).toISOString() : undefined,
    created_to: to ? new Date(`${to}T23:59:59Z`).toISOString() : undefined,
    sort,
    deleted: deleted || undefined,
    offset,
    limit: PAGE,
  };
  const cases = useCases(filters);

  function toggleStatus(status: CaseStatus) {
    setOffset(0);
    setStatuses((current) =>
      current.includes(status) ? current.filter((item) => item !== status) : [...current, status],
    );
  }

  return (
    <>
      <PageHeader
        title="Investigations"
        description="Every investigation is a case with its own members, scopes, indicators, evidence, findings and history."
        actions={
          <div className="flex gap-2">
            <Button size="sm" icon={<GitCompare className="size-4" />} onClick={() => void navigate("/investigations/compare")}>
              Compare
            </Button>
            {can("cases:create") ? (
              <Button size="sm" variant="primary" icon={<Plus className="size-4" />} onClick={() => setCreating(true)}>
                New investigation
              </Button>
            ) : null}
          </div>
        }
      />
      <Panel bodyClassName="space-y-3">
        <div className="grid gap-3 md:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_auto_auto_auto]">
          <div className="relative">
            <Search aria-hidden className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" />
            <Input
              aria-label="Search investigations"
              placeholder="Title, reference, objective, tag or indicator..."
              className="pl-9"
              value={text}
              onChange={(event) => {
                setText(event.target.value);
                setOffset(0);
              }}
            />
          </div>
          <Input
            aria-label="Tag"
            placeholder="Tag"
            value={tag}
            onChange={(event) => {
              setTag(event.target.value);
              setOffset(0);
            }}
          />
          <Input
            aria-label="Created from"
            type="date"
            value={from}
            onChange={(event) => {
              setFrom(event.target.value);
              setOffset(0);
            }}
          />
          <Input
            aria-label="Created until"
            type="date"
            value={to}
            onChange={(event) => {
              setTo(event.target.value);
              setOffset(0);
            }}
          />
          <Select aria-label="Sort by" value={sort} onChange={(event) => setSort(event.target.value as typeof sort)}>
            <option value="updated">Recently changed</option>
            <option value="created">Newest</option>
            <option value="title">Title</option>
            <option value="reference">Reference</option>
          </Select>
        </div>
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Status">
          {CASE_STATUS_ORDER.map((status) => {
            const active = statuses.includes(status);
            return (
              <button
                key={status}
                type="button"
                aria-pressed={active}
                onClick={() => toggleStatus(status)}
                className={
                  active
                    ? "rounded-full border border-accent bg-accent-soft/60 px-2.5 py-0.5 text-xs text-fg"
                    : "rounded-full border border-line px-2.5 py-0.5 text-xs text-fg-muted hover:text-fg"
                }
              >
                {statusOf(CASE_STATUS, status).label}
              </button>
            );
          })}
          {can("cases:delete") ? (
            <span className="ml-auto">
              <Checkbox
                label="Deleted, awaiting purge"
                checked={deleted}
                onChange={(event) => {
                  setDeleted(event.target.checked);
                  setOffset(0);
                }}
              />
            </span>
          ) : null}
        </div>
      </Panel>

      <div className="mt-5">
        {cases.isPending ? (
          <Skeleton className="h-64" />
        ) : cases.isError ? (
          <ErrorState error={cases.error} onRetry={() => void cases.refetch()} />
        ) : !cases.data.items.length ? (
          <EmptyState title={query || statuses.length || tag || from || to ? "No investigation matches" : "No investigations yet"}>
            {can("cases:create")
              ? "Create one with New investigation, or ask to be added to an existing one."
              : "Investigations you are a member of appear here."}
          </EmptyState>
        ) : (
          <Panel bodyClassName="p-0">
            <div className="overflow-x-auto">
              <Table>
                <THead>
                  <TR>
                    <TH>Reference</TH>
                    <TH>Title</TH>
                    <TH>Status</TH>
                    <TH>Tags</TH>
                    <TH>Assigned</TH>
                    <TH>Your role</TH>
                    <TH>{sort === "created" ? "Created" : "Changed"}</TH>
                  </TR>
                </THead>
                <TBody>
                  {cases.data.items.map((item) => {
                    const status = statusOf(CASE_STATUS, item.status);
                    return (
                      <TR key={item.id}>
                        <TD className="whitespace-nowrap font-mono text-xs">
                          <Link className="text-accent hover:underline" to={`/investigations/${item.id}`}>
                            {item.case_ref}
                          </Link>
                        </TD>
                        <TD className="max-w-96">
                          <Link className="text-fg hover:underline" to={`/investigations/${item.id}`}>
                            {item.title}
                          </Link>
                          {item.objective ? <p className="truncate text-xs text-fg-subtle">{item.objective}</p> : null}
                        </TD>
                        <TD>
                          <Badge tone={status.tone}>{status.label}</Badge>
                          {item.deleted_at ? (
                            <Badge tone="danger" className="ml-1.5">
                              Deleted
                            </Badge>
                          ) : null}
                        </TD>
                        <TD className="text-xs text-fg-muted">{item.tags.join(", ")}</TD>
                        <TD className="text-fg-muted">{item.assignee?.display_name ?? "-"}</TD>
                        <TD className="text-fg-muted">{item.role ? CASE_ROLE[item.role] : "-"}</TD>
                        <TD className="whitespace-nowrap text-fg-muted">
                          {formatDateTime(sort === "created" ? item.created_at : item.updated_at)}
                        </TD>
                      </TR>
                    );
                  })}
                </TBody>
              </Table>
            </div>
            <div className="flex items-center justify-between border-t border-line px-4 py-2 text-xs text-fg-muted">
              <span>
                {offset + 1}–{offset + cases.data.items.length} of {cases.data.total}
              </span>
              <span className="flex gap-2">
                <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Previous
                </Button>
                <Button
                  size="sm"
                  disabled={offset + PAGE >= cases.data.total}
                  onClick={() => setOffset(offset + PAGE)}
                >
                  Next
                </Button>
              </span>
            </div>
          </Panel>
        )}
      </div>
      {creating ? <CreateCaseDialog onClose={() => setCreating(false)} /> : null}
    </>
  );
}

function CreateCaseDialog({ onClose }: { onClose: () => void }) {
  const create = useCreateCase();
  const navigate = useNavigate();
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const [description, setDescription] = useState("");
  const [tags, setTags] = useState("");
  const [assignee, setAssignee] = useState("");
  const [planned, setPlanned] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    create.mutate(
      {
        title,
        objective: objective || null,
        description: description || null,
        tags: tags
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean),
        assignee: assignee.trim() || null,
        status: planned ? "planned" : "draft",
      },
      { onSuccess: (detail) => void navigate(`/investigations/${detail.investigation.id}`) },
    );
  }

  return (
    <Dialog open onOpenChange={(value) => (value ? null : onClose())} title="New investigation">
      <form onSubmit={submit} className="space-y-3">
        <Field label="Title">
          {(props) => <Input {...props} required maxLength={200} value={title} onChange={(event) => setTitle(event.target.value)} />}
        </Field>
        <Field label="Objective" optional hint="What the investigation should establish.">
          {(props) => <Input {...props} maxLength={5000} value={objective} onChange={(event) => setObjective(event.target.value)} />}
        </Field>
        <Field label="Description" optional>
          {(props) => (
            <textarea
              {...props}
              rows={3}
              maxLength={20000}
              className="w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          )}
        </Field>
        <Field label="Tags" optional hint="Separated by commas.">
          {(props) => <Input {...props} value={tags} onChange={(event) => setTags(event.target.value)} />}
        </Field>
        <Field label="Assigned analyst" optional hint="Username. They are added as an editor.">
          {(props) => <Input {...props} value={assignee} onChange={(event) => setAssignee(event.target.value)} />}
        </Field>
        <Checkbox label="Start as planned (scope and plan ready) instead of draft" checked={planned} onChange={(event) => setPlanned(event.target.checked)} />
        <FormError error={create.error} fields={["title", "tags", "assignee", "objective", "description"]} />
        <div className="flex justify-end gap-2 pt-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={create.isPending} disabled={!title.trim()}>
            Create investigation
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
