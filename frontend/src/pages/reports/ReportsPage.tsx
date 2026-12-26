/** Reports (/reports and an investigation's Reports tab, Phase 13). */
import { Download, FileText, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { useCases } from "@/api/cases";
import { downloadReport, useDeleteReport, useGenerateReport, useReportTypes, useReports } from "@/api/reports";
import type { ReportOut } from "@/api/types";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Select } from "@/components/ui/form";
import { Dialog } from "@/components/ui/overlay";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { formatBytes, formatDateTime, formatRelative } from "@/lib/format";

const TLP_LABELS: Record<string, string> = {
  clear: "TLP:CLEAR",
  green: "TLP:GREEN",
  amber: "TLP:AMBER",
  red: "TLP:RED",
};

export function ReportsPage() {
  return (
    <>
      <PageHeader
        title="Reports"
        description="Reports drawn from an investigation: a case summary, the findings, the evidence register, the entities or the collection log, in HTML, PDF, JSON, CSV or STIX 2.1. Every statement cites the evidence it rests on; a report shows only what you can see, and never raw provider responses."
      />
      <div className="space-y-4">
        <GenerateReport />
        <ReportTable />
      </div>
    </>
  );
}

/** The Reports tab of an investigation. */
export function CaseReports({ caseId }: { caseId: string }) {
  return (
    <div className="space-y-4">
      <GenerateReport caseId={caseId} />
      <ReportTable caseId={caseId} />
    </div>
  );
}

function GenerateReport({ caseId }: { caseId?: string }) {
  const types = useReportTypes();
  const cases = useCases({ sort: "updated", limit: 100 }, !caseId);
  const generate = useGenerateReport();
  const [chosenCase, setChosenCase] = useState("");
  const [reportType, setReportType] = useState("summary");
  const [format, setFormat] = useState("html");
  const [tlp, setTlp] = useState("");
  const [redact, setRedact] = useState(true);
  const [details, setDetails] = useState(true);
  const [notes, setNotes] = useState(false);
  const [rejected, setRejected] = useState(false);
  const [made, setMade] = useState<ReportOut | null>(null);

  const kind = types.data?.items.find((item) => item.key === reportType);
  const formats = kind?.formats ?? [];
  // A type without the chosen format (the collection log has no STIX) falls back to its first.
  const chosenFormat = formats.some((item) => item.key === format) ? format : (formats[0]?.key ?? "");

  const target = caseId ?? chosenCase;
  const readable = (cases.data?.items ?? []).filter((item) => !item.deleted_at);

  return (
    <Panel
      title="Generate a report"
      description="Values that look like credentials are masked unless you turn masking off. Simulated evidence is labelled on every page that cites it."
    >
      {types.isPending ? (
        <Skeleton className="h-32" />
      ) : types.isError ? (
        <ErrorState error={types.error} onRetry={() => void types.refetch()} />
      ) : (
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            setMade(null);
            generate.mutate(
              {
                investigation: target,
                report_type: reportType as ReportOut["report_type"],
                format: chosenFormat as ReportOut["format"],
                tlp: (tlp || null) as "clear" | "green" | "amber" | "red" | null,
                redact,
                include_details: details,
                include_notes: notes,
                include_rejected: rejected,
              },
              { onSuccess: (report) => setMade(report) },
            );
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {caseId ? null : (
              <Field label="Investigation">
                {(props) => (
                  <Select {...props} required value={chosenCase} onChange={(event) => setChosenCase(event.target.value)}>
                    <option value="">Choose an investigation</option>
                    {readable.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.case_ref} {item.title}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            )}
            <Field label="Report">
              {(props) => (
                <Select {...props} value={reportType} onChange={(event) => setReportType(event.target.value)}>
                  {types.data.items.map((item) => (
                    <option key={item.key} value={item.key}>
                      {item.title}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label="Format">
              {(props) => (
                <Select {...props} value={chosenFormat} onChange={(event) => setFormat(event.target.value)}>
                  {formats.map((item) => (
                    <option key={item.key} value={item.key}>
                      {item.label}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label="Marking" hint="Traffic Light Protocol, printed on every page.">
              {(props) => (
                <Select {...props} value={tlp} onChange={(event) => setTlp(event.target.value)}>
                  <option value="">None</option>
                  {types.data.tlp_levels.map((level) => (
                    <option key={level} value={level}>
                      {TLP_LABELS[level] ?? level}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          {kind ? <p className="text-sm text-fg-muted">{kind.description}</p> : null}
          <div className="grid gap-2 sm:grid-cols-2">
            <Checkbox
              checked={redact}
              onChange={(event) => setRedact(event.target.checked)}
              label="Mask credentials"
              description="Keys, tokens and passwords in evidence appear as ***."
            />
            <Checkbox
              checked={details}
              onChange={(event) => setDetails(event.target.checked)}
              label="Show what each record says"
              description="Off: only the source, time and hash of each evidence record."
            />
            <Checkbox
              checked={rejected}
              onChange={(event) => setRejected(event.target.checked)}
              label="List rejected findings"
            />
            {reportType === "summary" ? (
              <Checkbox checked={notes} onChange={(event) => setNotes(event.target.checked)} label="Add analyst notes" />
            ) : null}
          </div>
          {!redact ? (
            <Notice tone="warn" title="Masking is off">
              Credentials found in evidence will be readable in this report. The choice is recorded in the audit log.
            </Notice>
          ) : null}
          <FormError error={generate.error} />
          {made ? (
            <Notice title={`Generated: ${made.file_name}`}>
              <span className="font-mono text-xs break-all">SHA-256 {made.sha256}</span>
              <div className="mt-2">
                <Button size="sm" icon={<Download className="size-4" aria-hidden />} onClick={() => void downloadReport(made)}>
                  Download
                </Button>
              </div>
            </Notice>
          ) : null}
          <Button
            type="submit"
            variant="primary"
            icon={<FileText className="size-4" aria-hidden />}
            loading={generate.isPending}
            disabled={!target || !formats.length}
          >
            Generate
          </Button>
        </form>
      )}
    </Panel>
  );
}

function ReportTable({ caseId }: { caseId?: string }) {
  const reports = useReports(caseId);
  const remove = useDeleteReport();
  const [confirm, setConfirm] = useState<ReportOut | null>(null);
  const [downloadError, setDownloadError] = useState<unknown>(null);
  const rows = reports.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <Panel
      title="Generated reports"
      description="Stored encrypted. Each download is recorded in the audit log with the file's SHA-256."
      bodyClassName="p-0"
    >
      {downloadError ? (
        <div className="p-4">
          <FormError error={downloadError} />
        </div>
      ) : null}
      {reports.isPending ? (
        <Skeleton className="m-4 h-16" />
      ) : reports.isError ? (
        <div className="p-4">
          <ErrorState error={reports.error} onRetry={() => void reports.refetch()} />
        </div>
      ) : rows.length === 0 ? (
        <div className="p-4">
          <EmptyState title="No reports yet">Generate one above.</EmptyState>
        </div>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Report</TH>
              {caseId ? null : <TH>Investigation</TH>}
              <TH>Format</TH>
              <TH>Contents</TH>
              <TH>Generated</TH>
              <TH>SHA-256</TH>
              <TH>
                <span className="sr-only">Actions</span>
              </TH>
            </TR>
          </THead>
          <TBody>
            {rows.map((report) => (
              <TR key={report.id}>
                <TD className="text-fg">
                  {report.title}
                  {report.includes_simulated ? (
                    <Badge tone="warn" className="ml-2">
                      Simulated data
                    </Badge>
                  ) : null}
                  {typeof report.parameters.tlp === "string" ? (
                    <Badge className="ml-2">{TLP_LABELS[report.parameters.tlp] ?? report.parameters.tlp}</Badge>
                  ) : null}
                  {report.parameters.redact === false ? (
                    <Badge tone="danger" className="ml-2">
                      Not masked
                    </Badge>
                  ) : null}
                </TD>
                {caseId ? null : (
                  <TD>
                    <Link className="text-accent hover:underline" to={`/investigations/${report.investigation_id}`}>
                      {report.case_ref}
                    </Link>
                  </TD>
                )}
                <TD className="uppercase text-fg-muted">{report.format}</TD>
                <TD className="tabular text-fg-muted">
                  {report.evidence_count} evidence · {report.finding_count} findings · {formatBytes(report.size)}
                </TD>
                <TD className="whitespace-nowrap text-fg-muted" title={formatDateTime(report.generated_at)}>
                  {formatRelative(report.generated_at)} by {report.generated_by}
                </TD>
                <TD className="font-mono text-xs text-fg-subtle" title={report.sha256}>
                  {report.sha256.slice(0, 12)}…
                </TD>
                <TD className="whitespace-nowrap text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Download ${report.file_name}`}
                    icon={<Download className="size-4" aria-hidden />}
                    onClick={() => {
                      setDownloadError(null);
                      downloadReport(report).catch(setDownloadError);
                    }}
                  >
                    Download
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Delete ${report.file_name}`}
                    icon={<Trash2 className="size-4" aria-hidden />}
                    onClick={() => {
                      remove.reset();
                      setConfirm(report);
                    }}
                  />
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
      {reports.hasNextPage ? (
        <div className="border-t border-line p-3 text-center">
          <Button size="sm" onClick={() => void reports.fetchNextPage()} loading={reports.isFetchingNextPage}>
            Older reports
          </Button>
        </div>
      ) : null}
      {confirm ? (
        <Dialog
          open
          onOpenChange={(open) => !open && setConfirm(null)}
          title="Delete this report?"
          description={`${confirm.file_name} will be removed. The investigation and its evidence are not changed; the deletion is recorded in the audit log.`}
          footer={
            <>
              <Button onClick={() => setConfirm(null)}>Keep</Button>
              <Button
                variant="danger"
                loading={remove.isPending}
                onClick={() => remove.mutate(confirm.id, { onSuccess: () => setConfirm(null) })}
              >
                Delete
              </Button>
            </>
          }
        >
          <FormError error={remove.error} />
        </Dialog>
      ) : null}
    </Panel>
  );
}
