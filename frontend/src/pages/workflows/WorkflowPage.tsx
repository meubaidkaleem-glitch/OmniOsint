/**
 * One workflow (/workflows/:workflowId, /workflows/new): the builder, its
 * versions, starting a run, and its runs.
 */
import { ArrowDown, ArrowUp, Archive, ArchiveRestore, Play, Plus, Save, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { useCases } from "@/api/cases";
import { ApiError } from "@/api/client";
import type { StageCatalogueOut, WorkflowDetailOut } from "@/api/types";
import {
  useCreateWorkflow,
  useRuns,
  useStageCatalogue,
  useStartRun,
  useUpdateWorkflow,
  useWorkflow,
} from "@/api/workflows";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { formatDateTime } from "@/lib/format";
import {
  DEFAULT_PARAMS,
  type DraftStage,
  INPUT,
  STAGE_TYPES,
  type StageType,
  asList,
  fieldLabel,
  newKey,
  relink,
  splitList,
  toDefinition,
  toDraft,
} from "@/lib/workflows";

import { PipelineDiagram } from "./Diagram";
import { RunTable } from "./WorkflowsPage";

export function WorkflowPage() {
  const { workflowId = "" } = useParams();
  const creating = workflowId === "new";
  const catalogue = useStageCatalogue();
  const workflow = useWorkflow(workflowId, !creating);

  if (catalogue.isError) return <ErrorState error={catalogue.error} onRetry={() => void catalogue.refetch()} />;
  if (!creating && workflow.isError) return <ErrorState error={workflow.error} onRetry={() => void workflow.refetch()} />;
  if (catalogue.isPending || (!creating && workflow.isPending)) return <Skeleton className="h-64" />;
  const detail = creating ? null : (workflow.data ?? null);
  return (
    <Editor
      // A new saved version starts the editor again from what was saved.
      key={detail ? `${detail.id}:${detail.current_version}` : "new"}
      catalogue={catalogue.data}
      detail={detail}
    />
  );
}

function Editor({ catalogue, detail }: { catalogue: StageCatalogueOut; detail: WorkflowDetailOut | null }) {
  const can = useCan();
  const navigate = useNavigate();
  const create = useCreateWorkflow();
  const update = useUpdateWorkflow(detail?.id ?? "");
  const archived = Boolean(detail?.archived_at);
  const readOnly = !can("workflows:manage") || archived;
  const typeLabels = useMemo(
    () => Object.fromEntries(catalogue.stages.map((stage) => [stage.type, stage.label])),
    [catalogue.stages],
  );

  const initial = useMemo(() => toDraft(detail ? detail.definition : catalogue.example), [detail, catalogue.example]);
  const [name, setName] = useState(detail?.name ?? "");
  const [description, setDescription] = useState(detail?.description ?? "");
  const [stages, setStages] = useState<DraftStage[]>(initial);
  const [selected, setSelected] = useState<string | null>(initial[0]?.key ?? null);
  const [note, setNote] = useState("");
  const [loadedVersion, setLoadedVersion] = useState<number | null>(null);
  // Bumped when the stages are replaced from outside the form (a version loaded).
  const [revision, setRevision] = useState(0);

  const dirty =
    !detail ||
    name !== detail.name ||
    description !== (detail.description ?? "") ||
    JSON.stringify(toDefinition(stages)) !== JSON.stringify(toDefinition(initial));

  const current = stages.find((stage) => stage.key === selected) ?? null;
  const position = current ? stages.indexOf(current) : -1;
  const error = create.error ?? update.error;

  function change(key: string, next: DraftStage) {
    setStages((all) => {
      let result = all.map((stage) => (stage.key === key ? next : stage));
      if (next.key !== key) result = relink(result, key, next.key);
      return result;
    });
    if (next.key !== key) setSelected(next.key);
  }

  function add(type: StageType) {
    const last = stages[stages.length - 1];
    const lastCollect = [...stages].reverse().find((stage) => stage.type === "collect");
    const source = type === "extract" ? (lastCollect?.key ?? INPUT) : (last?.key ?? INPUT);
    const key = newKey(type, stages);
    setStages([...stages, { key, type, source, label: "", params: { ...DEFAULT_PARAMS[type] } }]);
    setSelected(key);
  }

  function remove(key: string) {
    const gone = stages.find((stage) => stage.key === key);
    const rest = stages.filter((stage) => stage.key !== key);
    setStages(gone ? relink(rest, key, gone.source) : rest);
    setSelected(rest[0]?.key ?? null);
  }

  function move(key: string, by: -1 | 1) {
    setStages((all) => {
      const from = all.findIndex((stage) => stage.key === key);
      const to = from + by;
      if (from < 0 || to < 0 || to >= all.length) return all;
      const result = [...all];
      const [item] = result.splice(from, 1);
      result.splice(to, 0, item!);
      return result;
    });
  }

  function save() {
    const definition = toDefinition(stages);
    if (!detail) {
      create.mutate(
        { name: name.trim(), description: description.trim() || null, definition },
        { onSuccess: (saved) => void navigate(`/workflows/${saved.id}`, { replace: true }) },
      );
    } else {
      update.mutate({
        name: name.trim(),
        description: description.trim() || null,
        definition,
        note: note.trim() || (loadedVersion ? `From version ${loadedVersion}` : null),
      });
    }
  }

  return (
    <>
      <PageHeader
        meta={
          <Link className="hover:underline" to="/workflows">
            Workflows
          </Link>
        }
        title={detail ? detail.name : "New workflow"}
        description={
          detail
            ? `Version ${detail.current_version} · ${detail.versions.length} version${detail.versions.length === 1 ? "" : "s"} · ${detail.runs} run${detail.runs === 1 ? "" : "s"}`
            : "Starts from an example: collect, take the related domains and addresses, collect on those, write a note."
        }
        actions={
          detail && can("workflows:manage") ? (
            <Button
              icon={archived ? <ArchiveRestore className="size-4" aria-hidden /> : <Archive className="size-4" aria-hidden />}
              loading={update.isPending && !dirty}
              onClick={() => update.mutate({ archived: !archived })}
            >
              {archived ? "Restore" : "Archive"}
            </Button>
          ) : null
        }
      />
      <div className="space-y-4">
        {archived ? (
          <Notice tone="warn" title="Archived">
            It cannot be changed or run until it is restored. Its runs are kept.
          </Notice>
        ) : null}
        <WorkflowErrors error={error} stages={stages} />
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Panel title="Pipeline" description="Select a stage to change it. Stages run in this order; each reads the indicators of an earlier one.">
            <PipelineDiagram
              stages={stages}
              typeLabels={typeLabels}
              selected={selected}
              onSelect={setSelected}
              footer={
                readOnly ? null : (
                  <AddStage
                    catalogue={catalogue}
                    disabled={stages.length >= catalogue.max_stages}
                    onAdd={add}
                  />
                )
              }
            />
          </Panel>
          <div className="space-y-4">
            <Panel title="Workflow">
              <fieldset disabled={readOnly} className="space-y-3">
                <Field label="Name">
                  {(props) => <Input {...props} value={name} maxLength={200} onChange={(event) => setName(event.target.value)} />}
                </Field>
                <Field label="Description" optional>
                  {(props) => (
                    <Input {...props} value={description} maxLength={4000} onChange={(event) => setDescription(event.target.value)} />
                  )}
                </Field>
                {detail ? (
                  <Field label="What changed" optional hint="Kept with the new version.">
                    {(props) => <Input {...props} value={note} maxLength={500} onChange={(event) => setNote(event.target.value)} />}
                  </Field>
                ) : null}
              </fieldset>
              {readOnly ? null : (
                <div className="mt-4 flex items-center gap-3">
                  <Button
                    variant="primary"
                    icon={<Save className="size-4" aria-hidden />}
                    loading={create.isPending || (update.isPending && dirty)}
                    disabled={!dirty || !name.trim() || stages.length === 0}
                    onClick={save}
                  >
                    {detail ? "Save as a new version" : "Save workflow"}
                  </Button>
                  {detail && !dirty ? <span className="text-xs text-fg-subtle">No unsaved changes.</span> : null}
                </div>
              )}
            </Panel>
            {current ? (
              <Panel
                title={`Stage ${position + 1}: ${current.key}`}
                description={catalogue.stages.find((stage) => stage.type === current.type)?.description}
                actions={
                  readOnly ? null : (
                    <>
                      <Button size="sm" variant="ghost" aria-label="Move up" disabled={position === 0} onClick={() => move(current.key, -1)}>
                        <ArrowUp className="size-4" aria-hidden />
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label="Move down"
                        disabled={position === stages.length - 1}
                        onClick={() => move(current.key, 1)}
                      >
                        <ArrowDown className="size-4" aria-hidden />
                      </Button>
                      <Button size="sm" variant="ghost" icon={<Trash2 className="size-4" aria-hidden />} onClick={() => remove(current.key)}>
                        Remove
                      </Button>
                    </>
                  )
                }
              >
                <fieldset disabled={readOnly}>
                  <StageForm
                    key={`${revision}:${current.key}:${current.type}`}
                    stage={current}
                    earlier={stages.slice(0, position)}
                    catalogue={catalogue}
                    onChange={(next) => change(current.key, next)}
                  />
                </fieldset>
              </Panel>
            ) : null}
          </div>
        </div>
        {detail ? (
          <>
            {!readOnly || can("collection:run") ? (
              <StartRun detail={detail} disabled={archived || dirty} maxInputs={catalogue.max_inputs} />
            ) : null}
            <Versions
              detail={detail}
              canLoad={!readOnly}
              onLoad={(version) => {
                const draft = toDraft(version.definition);
                setStages(draft);
                setSelected(draft[0]?.key ?? null);
                setLoadedVersion(version.version);
                setRevision((value) => value + 1);
              }}
            />
            <WorkflowRuns workflowId={detail.id} />
          </>
        ) : null}
      </div>
    </>
  );
}

function AddStage({
  catalogue,
  disabled,
  onAdd,
}: {
  catalogue: StageCatalogueOut;
  disabled: boolean;
  onAdd: (type: StageType) => void;
}) {
  const [type, setType] = useState<StageType>("collect");
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select aria-label="Type of stage to add" className="w-48" value={type} onChange={(event) => setType(event.target.value as StageType)}>
        {catalogue.stages.map((stage) => (
          <option key={stage.type} value={stage.type}>
            {stage.label}
          </option>
        ))}
      </Select>
      <Button icon={<Plus className="size-4" aria-hidden />} disabled={disabled} onClick={() => onAdd(type)}>
        Add stage
      </Button>
      {disabled ? <span className="text-xs text-fg-subtle">At most {catalogue.max_stages} stages.</span> : null}
    </div>
  );
}

/**
 * A comma-separated list, kept as typed. The stage form is mounted again
 * whenever the stage changes from outside, which resets the text.
 */
function ListInput({ value, onChange, ...rest }: { value: string[]; onChange: (value: string[]) => void; id?: string; placeholder?: string }) {
  const [text, setText] = useState(value.join(", "));
  return (
    <Input
      {...rest}
      value={text}
      onChange={(event) => {
        setText(event.target.value);
        onChange(splitList(event.target.value));
      }}
    />
  );
}

function NumberInput({
  value,
  min,
  max,
  onChange,
  id,
}: {
  value: unknown;
  min: number;
  max: number;
  onChange: (value: number | undefined) => void;
  id?: string;
}) {
  return (
    <Input
      id={id}
      type="number"
      min={min}
      max={max}
      className="w-36"
      value={value === undefined || value === null ? "" : String(value)}
      onChange={(event) => onChange(event.target.value === "" ? undefined : Number(event.target.value))}
    />
  );
}

function StageForm({
  stage,
  earlier,
  catalogue,
  onChange,
}: {
  stage: DraftStage;
  earlier: DraftStage[];
  catalogue: StageCatalogueOut;
  onChange: (next: DraftStage) => void;
}) {
  const [key, setKey] = useState(stage.key);
  const params = stage.params;
  const set = (name: string, value: unknown) => onChange({ ...stage, params: { ...params, [name]: value } });
  const sources = stage.type === "extract" ? earlier.filter((item) => item.type === "collect") : earlier;

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Key" hint="Lower-case letters, digits and _; other stages refer to it.">
          {(props) => (
            <Input
              {...props}
              value={key}
              maxLength={32}
              onChange={(event) => setKey(event.target.value)}
              onBlur={() => {
                const next = key.trim();
                if (next && next !== stage.key) onChange({ ...stage, key: next });
                else setKey(stage.key);
              }}
            />
          )}
        </Field>
        <Field label="Label" optional>
          {(props) => (
            <Input {...props} value={stage.label} maxLength={120} onChange={(event) => onChange({ ...stage, label: event.target.value })} />
          )}
        </Field>
        <Field label="Type">
          {(props) => (
            <Select
              {...props}
              value={stage.type}
              onChange={(event) => {
                const type = event.target.value as StageType;
                onChange({ ...stage, type, params: { ...DEFAULT_PARAMS[type] } });
              }}
            >
              {STAGE_TYPES.map((type) => (
                <option key={type} value={type}>
                  {catalogue.stages.find((item) => item.type === type)?.label ?? type}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label="Reads" hint={stage.type === "extract" ? "An extract stage reads what a collect stage found." : undefined}>
          {(props) => (
            <Select {...props} value={stage.source} onChange={(event) => onChange({ ...stage, source: event.target.value })}>
              {stage.type === "extract" ? null : <option value={INPUT}>The run's input</option>}
              {stage.type === "extract" && !sources.some((item) => item.key === stage.source) ? (
                <option value={stage.source}>{stage.source === INPUT ? "Choose a collect stage" : stage.source}</option>
              ) : null}
              {sources.map((item) => (
                <option key={item.key} value={item.key}>
                  {item.key}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
      {stage.type === "collect" ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Providers" optional hint="Provider ids, separated by commas. Empty: the plan's free passive sources.">
            {(props) => <ListInput {...props} value={asList(params.providers)} onChange={(value) => set("providers", value)} />}
          </Field>
          <Field label="Indicators at most" hint="1 to 25; the rest are listed as left out.">
            {(props) => <NumberInput {...props} min={1} max={25} value={params.max_indicators} onChange={(value) => set("max_indicators", value)} />}
          </Field>
        </div>
      ) : null}
      {stage.type === "extract" ? (
        <>
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-fg-muted">Entity types to take</legend>
            <div className="grid grid-cols-2 gap-1 sm:grid-cols-3">
              {catalogue.extractable.map((type) => {
                const chosen = asList(params.entity_types);
                return (
                  <Checkbox
                    key={type}
                    label={type.replace(/_/g, " ")}
                    checked={chosen.includes(type)}
                    onChange={(event) =>
                      set("entity_types", event.target.checked ? [...chosen, type] : chosen.filter((item) => item !== type))
                    }
                  />
                );
              })}
            </div>
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Relationships" optional hint="Relationship types, separated by commas. Empty: any.">
              {(props) => <ListInput {...props} value={asList(params.relations)} onChange={(value) => set("relations", value)} />}
            </Field>
            <Field label="Indicators at most" hint="1 to 50.">
              {(props) => <NumberInput {...props} min={1} max={50} value={params.limit} onChange={(value) => set("limit", value)} />}
            </Field>
          </div>
        </>
      ) : null}
      {stage.type === "filter" ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Indicator types" optional hint="For example domain, ipv4, email.">
            {(props) => <ListInput {...props} value={asList(params.indicator_types)} onChange={(value) => set("indicator_types", value)} />}
          </Field>
          <Field label="Contains" optional hint="Keeps values containing any of these.">
            {(props) => <ListInput {...props} value={asList(params.contains)} onChange={(value) => set("contains", value)} />}
          </Field>
          <Field label="Ends with" optional hint="For example .example.com">
            {(props) => <ListInput {...props} value={asList(params.ends_with)} onChange={(value) => set("ends_with", value)} />}
          </Field>
          <Field label="Exclude" optional hint="Exact values to drop.">
            {(props) => <ListInput {...props} value={asList(params.exclude)} onChange={(value) => set("exclude", value)} />}
          </Field>
        </div>
      ) : null}
      {stage.type === "watch" ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Every (minutes)" hint="No shorter than the administrator's minimum.">
            {(props) => (
              <NumberInput {...props} min={1} max={129600} value={params.interval_minutes} onChange={(value) => set("interval_minutes", value)} />
            )}
          </Field>
          <Field label="Watches at most" hint="1 to 10.">
            {(props) => <NumberInput {...props} min={1} max={10} value={params.max_watches} onChange={(value) => set("max_watches", value)} />}
          </Field>
          <fieldset>
            <legend className="mb-1.5 text-xs font-medium text-fg-muted">Notify</legend>
            {(["webhook", "email"] as const).map((channel) => {
              const chosen = asList(params.notify);
              return (
                <Checkbox
                  key={channel}
                  label={channel === "email" ? "E-mail" : "Webhook"}
                  checked={chosen.includes(channel)}
                  onChange={(event) =>
                    set("notify", event.target.checked ? [...chosen, channel] : chosen.filter((item) => item !== channel))
                  }
                />
              );
            })}
          </fieldset>
          <Field label="From severity">
            {(props) => (
              <Select {...props} value={String(params.notify_min_severity ?? "medium")} onChange={(event) => set("notify_min_severity", event.target.value)}>
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
              </Select>
            )}
          </Field>
        </div>
      ) : null}
      {stage.type === "note" ? (
        <Field label="Heading">
          {(props) => (
            <Input {...props} value={String(params.heading ?? "")} maxLength={200} onChange={(event) => set("heading", event.target.value)} />
          )}
        </Field>
      ) : null}
    </div>
  );
}

function WorkflowErrors({ error, stages }: { error: unknown; stages: DraftStage[] }) {
  if (!error) return null;
  if (!(error instanceof ApiError)) return <Notice tone="danger" title="The request failed." />;
  return (
    <Notice tone="danger" title={error.message}>
      {error.details.length ? (
        <ul className="list-disc pl-4">
          {error.details.map((detail, index) => (
            <li key={index}>
              {detail.field ? <span className="font-medium text-fg">{fieldLabel(String(detail.field), stages)}: </span> : null}
              {String(detail.message ?? "")}
            </li>
          ))}
        </ul>
      ) : null}
    </Notice>
  );
}

function StartRun({ detail, disabled, maxInputs }: { detail: WorkflowDetailOut; disabled: boolean; maxInputs: number }) {
  const navigate = useNavigate();
  const cases = useCases({ sort: "updated", limit: 100 });
  const start = useStartRun(detail.id);
  const editable = (cases.data?.items ?? []).filter(
    // Collection runs only in draft, planned and running investigations.
    (item) => item.role !== "viewer" && !item.deleted_at && ["draft", "planned", "running"].includes(item.status),
  );
  const [caseId, setCaseId] = useState("");
  const [text, setText] = useState("");
  const inputs = splitList(text);

  return (
    <Panel
      title="Start a run"
      description="The worker carries it out as you: every collection is passive and inside the investigation, and steps that need approval are left out."
    >
      {disabled ? (
        <p className="text-sm text-fg-muted">Save the changes first; a run uses a saved version.</p>
      ) : (
        <form
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            start.mutate(
              { investigation_id: caseId, inputs: inputs.map((input) => ({ input })) },
              { onSuccess: (run) => void navigate(`/workflows/runs/${run.id}`) },
            );
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Investigation">
              {(props) => (
                <Select {...props} required value={caseId} onChange={(event) => setCaseId(event.target.value)}>
                  <option value="">Choose an investigation you can change</option>
                  {editable.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.case_ref} {item.title}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label="Indicators" hint={`Separated by commas or new lines; at most ${maxInputs}.`}>
              {(props) => (
                <Input {...props} required value={text} placeholder="example.com" onChange={(event) => setText(event.target.value)} />
              )}
            </Field>
          </div>
          <WorkflowErrors error={start.error} stages={[]} />
          <Button
            type="submit"
            variant="primary"
            icon={<Play className="size-4" aria-hidden />}
            loading={start.isPending}
            disabled={!caseId || inputs.length === 0 || inputs.length > maxInputs}
          >
            Run version {detail.current_version}
          </Button>
        </form>
      )}
    </Panel>
  );
}

function Versions({
  detail,
  canLoad,
  onLoad,
}: {
  detail: WorkflowDetailOut;
  canLoad: boolean;
  onLoad: (version: WorkflowDetailOut["versions"][number]) => void;
}) {
  return (
    <Panel title="Versions" description="Saving a change adds a version; runs keep the version they started with." bodyClassName="p-0">
      <Table>
        <THead>
          <TR>
            <TH>Version</TH>
            <TH>Stages</TH>
            <TH>What changed</TH>
            <TH>Saved by</TH>
            <TH>Saved</TH>
            {canLoad ? <TH>
              <span className="sr-only">Actions</span>
            </TH> : null}
          </TR>
        </THead>
        <TBody>
          {detail.versions.map((version) => (
            <TR key={version.version}>
              <TD>
                {version.version}
                {version.version === detail.current_version ? <span className="ml-1 text-xs text-fg-subtle">(current)</span> : null}
              </TD>
              <TD className="font-mono text-xs">{version.definition.stages.map((stage) => stage.key).join(" → ")}</TD>
              <TD className="text-fg-muted">{version.note ?? "—"}</TD>
              <TD className="text-fg-muted">{version.created_by ?? "—"}</TD>
              <TD className="text-fg-muted">{formatDateTime(version.created_at)}</TD>
              {canLoad ? (
                <TD>
                  {version.version === detail.current_version ? null : (
                    <Button size="sm" variant="ghost" onClick={() => onLoad(version)}>
                      Open in the builder
                    </Button>
                  )}
                </TD>
              ) : null}
            </TR>
          ))}
        </TBody>
      </Table>
    </Panel>
  );
}

function WorkflowRuns({ workflowId }: { workflowId: string }) {
  const runs = useRuns({ workflow_id: workflowId });
  return (
    <Panel title="Runs" bodyClassName="p-0">
      {runs.isPending ? (
        <Skeleton className="m-4 h-16" />
      ) : runs.isError ? (
        <div className="p-4">
          <ErrorState error={runs.error} />
        </div>
      ) : runs.data.items.length === 0 ? (
        <div className="p-4">
          <EmptyState title="Not run yet" />
        </div>
      ) : (
        <RunTable runs={runs.data.items} />
      )}
    </Panel>
  );
}
