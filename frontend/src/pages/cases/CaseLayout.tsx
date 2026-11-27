import { Archive, ChevronDown, Copy, Download, RotateCcw, Trash2 } from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useNavigate, useOutletContext, useParams } from "react-router";

import { useCase, useCaseAction } from "@/api/cases";
import { downloadFile } from "@/api/client";
import type { CaseDetailOut, CaseStatus } from "@/api/types";
import { useCan, useShell, type ShellContext } from "@/app/context";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox } from "@/components/ui/form";
import { Dialog, MenuContent, MenuItem, MenuLabel, MenuRoot, MenuTrigger } from "@/components/ui/overlay";
import { Badge, PageHeader, Skeleton } from "@/components/ui/surface";
import { CASE_ROLE, CASE_STATUS } from "@/lib/cases";
import { statusOf } from "@/lib/collection";
import { cn, formatDateTime } from "@/lib/format";

const TABS = [
  { path: "", title: "Overview", end: true },
  { path: "entities", title: "Entities" },
  { path: "results", title: "Results" },
  { path: "graph", title: "Graph" },
  { path: "timeline", title: "Timeline" },
  { path: "evidence", title: "Evidence" },
  { path: "notes", title: "Notes" },
  { path: "tasks", title: "Tasks" },
  { path: "reports", title: "Reports" },
  { path: "activity", title: "Activity" },
];

/** The shell context, extended with the open case: nested routes read both. */
export interface CaseContext extends ShellContext {
  detail: CaseDetailOut;
  caseId: string;
}

export function useCaseContext(): CaseContext {
  return useOutletContext<CaseContext>();
}

export function CaseLayout() {
  const { caseId = "" } = useParams();
  const shell = useShell();
  const detail = useCase(caseId);

  if (detail.isPending) return <Skeleton className="h-64" />;
  if (detail.isError) return <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />;
  const data = detail.data;
  const item = data.investigation;
  const status = statusOf(CASE_STATUS, item.status);
  const base = `/investigations/${item.id}`;

  return (
    <>
      <PageHeader
        meta={
          <span className="font-mono">
            {item.case_ref} · created {formatDateTime(item.created_at)}
          </span>
        }
        title={
          <span className="flex flex-wrap items-center gap-2">
            <span>{item.title}</span>
            <Badge tone={status.tone}>{status.label}</Badge>
            {item.role ? <Badge>{CASE_ROLE[item.role]}</Badge> : null}
          </span>
        }
        description={item.objective ?? undefined}
        actions={<CaseActions detail={data} />}
      />
      {!data.writable ? (
        <Notice tone="info" className="mb-4" title={`This investigation is ${status.label.toLowerCase()}`}>
          It is read-only until an owner reopens it. Its history, evidence and findings stay as they are.
        </Notice>
      ) : null}
      <nav aria-label="Investigation" className="mb-5 flex gap-1 overflow-x-auto border-b border-line">
        {TABS.map((tab) => (
          <NavLink
            key={tab.title}
            to={tab.path ? `${base}/${tab.path}` : base}
            end={tab.end}
            className={({ isActive }) =>
              cn(
                "-mb-px whitespace-nowrap border-b-2 px-3 py-2 text-sm transition-colors",
                isActive ? "border-accent text-fg" : "border-transparent text-fg-muted hover:text-fg",
              )
            }
          >
            {tab.title}
          </NavLink>
        ))}
      </nav>
      <Outlet context={{ ...shell, detail: data, caseId: item.id } satisfies CaseContext} />
    </>
  );
}

function CaseActions({ detail }: { detail: CaseDetailOut }) {
  const item = detail.investigation;
  const can = useCan();
  const navigate = useNavigate();
  const action = useCaseAction(item.id);
  const [deleting, setDeleting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);

  async function exportCase(includeRaw: boolean) {
    setExportError(null);
    try {
      await downloadFile(
        `/investigations/${item.id}/export`,
        { include_raw: includeRaw || undefined },
        `${item.case_ref}.json`,
      );
      setExporting(false);
    } catch (error) {
      setExportError(error);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {detail.next_statuses.length && detail.can_edit ? (
        <MenuRoot>
          <MenuTrigger asChild>
            <Button size="sm" icon={<ChevronDown className="size-4" />}>
              Change status
            </Button>
          </MenuTrigger>
          <MenuContent>
            <MenuLabel>Move to</MenuLabel>
            {detail.next_statuses.map((next) => (
              <MenuItem key={next} onSelect={() => action.mutate({ action: "status", status: next as CaseStatus })}>
                {statusOf(CASE_STATUS, next).label}
              </MenuItem>
            ))}
          </MenuContent>
        </MenuRoot>
      ) : null}
      {detail.can_manage && (item.status === "completed" || item.status === "archived") ? (
        <Button size="sm" variant="primary" icon={<RotateCcw className="size-4" />} onClick={() => action.mutate({ action: "reopen" })}>
          Reopen
        </Button>
      ) : null}
      {detail.can_manage && item.status !== "archived" ? (
        <Button size="sm" icon={<Archive className="size-4" />} onClick={() => action.mutate({ action: "archive" })}>
          Archive
        </Button>
      ) : null}
      {can("cases:create") ? (
        <Button
          size="sm"
          icon={<Copy className="size-4" />}
          onClick={() =>
            action.mutate(
              { action: "duplicate" },
              {
                onSuccess: (result) => {
                  if ("investigation" in result) void navigate(`/investigations/${result.investigation.id}`);
                },
              },
            )
          }
        >
          Duplicate
        </Button>
      ) : null}
      <Button size="sm" icon={<Download className="size-4" />} onClick={() => setExporting(true)}>
        Export
      </Button>
      {can("cases:delete") ? (
        <Button size="sm" variant="danger" icon={<Trash2 className="size-4" />} onClick={() => setDeleting(true)}>
          Delete
        </Button>
      ) : null}
      <FormError error={action.error} />
      {exporting ? (
        <ExportDialog
          caseRef={item.case_ref}
          onClose={() => setExporting(false)}
          onExport={(includeRaw) => void exportCase(includeRaw)}
          error={exportError}
        />
      ) : null}
      {deleting ? (
        <Dialog
          open
          onOpenChange={(value) => (value ? null : setDeleting(false))}
          title={`Delete ${item.case_ref}?`}
          description="It disappears from every list. It can be restored until the retention period ends, then it is purged. Its collection history and the evidence are kept."
          footer={
            <>
              <Button onClick={() => setDeleting(false)}>Cancel</Button>
              <Button
                variant="danger"
                loading={action.isPending}
                onClick={() =>
                  action.mutate({ action: "delete" }, { onSuccess: () => void navigate("/investigations") })
                }
              >
                Delete
              </Button>
            </>
          }
        />
      ) : null}
    </div>
  );
}

function ExportDialog({
  caseRef,
  onClose,
  onExport,
  error,
}: {
  caseRef: string;
  onClose: () => void;
  onExport: (includeRaw: boolean) => void;
  error: unknown;
}) {
  const [includeRaw, setIncludeRaw] = useState(false);
  return (
    <Dialog
      open
      onOpenChange={(value) => (value ? null : onClose())}
      title={`Export ${caseRef}`}
      description="One JSON file with the case, its members, scopes, indicators, collection history, evidence (with hashes and reviews), findings and notes. The export is recorded in the activity log."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={() => onExport(includeRaw)}>
            Download
          </Button>
        </>
      }
    >
      <Checkbox
        label="Include raw responses"
        description="Masked, as in the raw response viewer. A response that cannot be masked is left out."
        checked={includeRaw}
        onChange={(event) => setIncludeRaw(event.target.checked)}
      />
      <div className="mt-3">
        <FormError error={error} />
      </div>
    </Dialog>
  );
}
