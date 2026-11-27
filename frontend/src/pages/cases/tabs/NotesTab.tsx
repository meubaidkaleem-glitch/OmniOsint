import { Pencil, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { useDeleteNote, useNotes, useSaveNote } from "@/api/cases";
import type { NoteOut } from "@/api/types";
import { useShell } from "@/app/context";
import { Button, IconButton } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError } from "@/components/ui/feedback";
import { Field } from "@/components/ui/form";
import { Badge, Panel, Skeleton } from "@/components/ui/surface";
import { formatDateTime } from "@/lib/format";
import { useCaseContext } from "@/pages/cases/CaseLayout";

const TEXTAREA = "w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg";
const ABOUT: Record<string, string> = {
  investigation: "Investigation",
  indicator: "Indicator",
  evidence: "Evidence",
  finding: "Finding",
  entity: "Entity",
};

export function NotesTab() {
  const { caseId, detail } = useCaseContext();
  const { me } = useShell();
  const notes = useNotes(caseId);
  const save = useSaveNote(caseId);
  const remove = useDeleteNote(caseId);
  const [body, setBody] = useState("");
  const [editing, setEditing] = useState<NoteOut | null>(null);
  const [editBody, setEditBody] = useState("");

  function mayChange(note: NoteOut): boolean {
    return detail.writable && (detail.can_manage || (detail.can_edit && note.author_id === me.user.id));
  }

  return (
    <div className="space-y-5">
      {detail.can_edit ? (
        <Panel title="New note" description="About the investigation as a whole. Notes about evidence are added on its page.">
          <form
            className="space-y-2"
            onSubmit={(event) => {
              event.preventDefault();
              save.mutate({ body: { body, target_type: "investigation" } }, { onSuccess: () => setBody("") });
            }}
          >
            <Field label="Note">
              {(props) => <textarea {...props} rows={3} className={TEXTAREA} value={body} onChange={(event) => setBody(event.target.value)} />}
            </Field>
            <Button type="submit" variant="primary" disabled={!body.trim()} loading={save.isPending}>
              Add note
            </Button>
            <FormError error={save.error} fields={["body"]} />
          </form>
        </Panel>
      ) : null}
      {notes.isPending ? (
        <Skeleton className="h-32" />
      ) : notes.isError ? (
        <ErrorState error={notes.error} onRetry={() => void notes.refetch()} />
      ) : !notes.data.items.length ? (
        <EmptyState title="No notes yet" />
      ) : (
        <Panel title="Notes" description="Newest first." bodyClassName="space-y-3">
          {notes.data.items.map((note) => (
            <article key={note.id} className="rounded-md border border-line p-3">
              <div className="mb-1.5 flex flex-wrap items-center gap-2 text-xs text-fg-subtle">
                <Badge>{ABOUT[note.target_type] ?? note.target_type}</Badge>
                {note.target_type === "evidence" ? (
                  <Link className="text-accent hover:underline" to={`/investigations/${caseId}/evidence/${note.target_id}`}>
                    open
                  </Link>
                ) : null}
                <span>
                  {note.author_label}, {formatDateTime(note.created_at)}
                  {note.updated_at !== note.created_at ? ` (edited ${formatDateTime(note.updated_at)})` : ""}
                </span>
                {mayChange(note) ? (
                  <span className="ml-auto flex gap-1">
                    <IconButton
                      label="Edit note"
                      onClick={() => {
                        setEditing(note);
                        setEditBody(note.body);
                      }}
                    >
                      <Pencil className="size-4" />
                    </IconButton>
                    <IconButton label="Delete note" onClick={() => remove.mutate(note.id)}>
                      <Trash2 className="size-4" />
                    </IconButton>
                  </span>
                ) : null}
              </div>
              {editing?.id === note.id ? (
                <form
                  className="space-y-2"
                  onSubmit={(event) => {
                    event.preventDefault();
                    save.mutate(
                      { noteId: note.id, body: { body: editBody, target_type: note.target_type } },
                      { onSuccess: () => setEditing(null) },
                    );
                  }}
                >
                  <textarea aria-label="Edit note" rows={3} className={TEXTAREA} value={editBody} onChange={(event) => setEditBody(event.target.value)} />
                  <div className="flex gap-2">
                    <Button size="sm" type="submit" variant="primary" disabled={!editBody.trim()}>
                      Save
                    </Button>
                    <Button size="sm" onClick={() => setEditing(null)}>
                      Cancel
                    </Button>
                  </div>
                </form>
              ) : (
                <p className="whitespace-pre-wrap text-sm text-fg">{note.body}</p>
              )}
            </article>
          ))}
          <FormError error={remove.error} />
        </Panel>
      )}
    </div>
  );
}
