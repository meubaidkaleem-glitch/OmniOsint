/** Submit an image or document to be analysed on this computer, and list those
 * already analysed. */
import { Upload } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { useCases } from "@/api/cases";
import { useFileStatus, useFiles, useSubmitFile } from "@/api/files";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Select } from "@/components/ui/form";
import { Badge, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { formatBytes, formatDateTime } from "@/lib/format";

export function fileProfilePath(entityId: string): string {
  return `/image-document/${entityId}`;
}

export function FilePanel() {
  const can = useCan();
  const navigate = useNavigate();
  const status = useFileStatus();
  const cases = useCases({ sort: "updated", limit: 50 }, can("cases:read"));
  const submit = useSubmitFile();
  const [file, setFile] = useState<File | null>(null);
  const [ocr, setOcr] = useState(true);
  const [caseId, setCaseId] = useState("");
  const tooLarge = file && status.data ? file.size > status.data.max_upload_bytes : false;

  function send(event: FormEvent) {
    event.preventDefault();
    if (!file || tooLarge) return;
    submit.mutate(
      { file, ocr, investigationId: caseId },
      { onSuccess: (result) => void navigate(fileProfilePath(result.entity_id)) },
    );
  }

  return (
    <Panel
      title="Analyse an image or document"
      description="The file is read in a separate, restricted process on this computer: nothing in it is run, opened or fetched, and it is kept encrypted as evidence."
      bodyClassName="space-y-3"
    >
      {!can("collection:run") ? (
        <p className="text-sm text-fg-muted">Submitting a file needs the collection:run permission.</p>
      ) : (
        <form onSubmit={send} className="grid gap-3 md:grid-cols-2">
          <label className="block text-sm text-fg md:col-span-2">
            File
            <input
              type="file"
              aria-label="Image or document"
              className="mt-1 block w-full text-sm text-fg-muted file:mr-3 file:rounded file:border file:border-line file:bg-surface-2 file:px-2 file:py-1 file:text-fg"
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </label>
          <Field label="Investigation" optional>
            {(props) => (
              <Select {...props} value={caseId} onChange={(event) => setCaseId(event.target.value)}>
                <option value="">None</option>
                {(cases.data?.items ?? []).map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.case_ref} {item.title}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <div className="self-end">
            <Checkbox
              checked={ocr}
              onChange={(event) => setOcr(event.target.checked)}
              label="Read text in images (OCR)"
              description={status.data && !status.data.ocr_available ? status.data.ocr_message ?? undefined : "With Tesseract, on this computer."}
            />
          </div>
          <div className="md:col-span-2 space-y-2">
            {tooLarge && status.data ? (
              <Notice tone="warn">The file is larger than the {formatBytes(status.data.max_upload_bytes)} limit (server.max_upload_bytes).</Notice>
            ) : null}
            <Button type="submit" variant="primary" icon={<Upload className="size-4" />} loading={submit.isPending} disabled={!file || tooLarge}>
              Analyse
            </Button>
            <FormError error={submit.error} />
          </div>
        </form>
      )}
      {status.data ? (
        <p className="text-xs text-fg-muted">
          Formats: {status.data.formats.join(", ")}. Up to {formatBytes(status.data.max_upload_bytes)}, {status.data.max_pdf_pages} PDF pages,{" "}
          {Math.round(status.data.max_image_pixels / 1_000_000)} megapixels; analysis stops after {status.data.parse_timeout_seconds} seconds.
        </p>
      ) : null}
    </Panel>
  );
}

export function FileList() {
  const can = useCan();
  const [kind, setKind] = useState<"" | "image" | "document">("");
  const files = useFiles(kind, "", can("evidence:read"));

  return (
    <Panel
      title="Analysed files"
      description="Newest first. Only files you may see are listed."
      actions={
        <Select aria-label="Kind of file" className="w-36" value={kind} onChange={(event) => setKind(event.target.value as typeof kind)}>
          <option value="">All</option>
          <option value="image">Images</option>
          <option value="document">Documents</option>
        </Select>
      }
    >
      {files.isPending ? (
        <Skeleton className="h-24" />
      ) : files.isError ? (
        <ErrorState error={files.error} onRetry={() => void files.refetch()} />
      ) : !files.data.items.length ? (
        <p className="text-sm text-fg-muted">No file analysed yet.</p>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>File</TH>
              <TH>Format</TH>
              <TH>Size</TH>
              <TH>Found</TH>
              <TH>Analysed</TH>
            </TR>
          </THead>
          <TBody>
            {files.data.items.map((item) => (
              <TR key={item.evidence_id}>
                <TD>
                  <Link className="break-all text-accent hover:underline" to={fileProfilePath(item.entity_id)}>
                    {item.file_name ?? item.sha256.slice(0, 16)}
                  </Link>
                </TD>
                <TD>{item.format}</TD>
                <TD>{item.size === null || item.size === undefined ? "" : formatBytes(item.size)}</TD>
                <TD className="space-x-1">
                  {item.has_location ? <Badge tone="warn">Location</Badge> : null}
                  {item.mentions ? <Badge>{item.mentions} identifiers</Badge> : null}
                  {item.similar ? <Badge tone="accent">{item.similar} similar</Badge> : null}
                </TD>
                <TD>{formatDateTime(item.analysed_at)}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </Panel>
  );
}
