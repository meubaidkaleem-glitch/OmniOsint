/** The AI Investigation Center: model status, starting a session and the
 * sessions so far. A session's plan runs only once an analyst approves it. */
import { BrainCircuit, Cloud, HardDrive, KeyRound, ShieldCheck } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import {
  useAiSessions,
  useAiStatus,
  useConsent,
  useGrantConsent,
  useRemoveAiCredential,
  useRevokeConsent,
  useSetAiCredential,
  useStartSession,
} from "@/api/ai";
import { useCases } from "@/api/cases";
import type { AiCredentialOut, AiProviderOut } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { SESSION_STATUS, statusOf } from "@/lib/ai";
import { formatRelative } from "@/lib/format";

const PROVIDER_ICONS = { cloud: Cloud, local: HardDrive, simulated: BrainCircuit } as const;

function usable(provider: AiProviderOut): boolean {
  return provider.status === "configured";
}

export function AiPage() {
  const can = useCan();
  const status = useAiStatus();
  const [caseFilter, setCaseFilter] = useState("");
  const sessions = useAiSessions(caseFilter);
  const cases = useCases({ sort: "updated", limit: 100 }, can("cases:read"));
  const caseRefs = useMemo(
    () => new Map((cases.data?.items ?? []).map((item) => [item.id, `${item.case_ref} ${item.title}`])),
    [cases.data],
  );

  return (
    <>
      <PageHeader
        title="AI Investigation Center"
        description="A lead agent reads a case and proposes a plan; nothing runs until you approve it. Specialist agents then work with permission-checked tools, and every finding is checked against the evidence they read."
      />
      <div className="space-y-4">
        {status.isError ? <ErrorState error={status.error} onRetry={() => void status.refetch()} /> : null}
        {status.data ? (
          <>
            <Notice
              tone={status.data.local_only ? "info" : "warn"}
              title={status.data.local_only ? "Local-only mode is on" : "Local-only mode is off"}
            >
              {status.data.local_only
                ? "Nothing is sent to a cloud model. Sessions use a model on this computer or network."
                : "A case's data can go to the cloud model, but only for cases whose owner has consented."}
            </Notice>
            <ProviderList providers={status.data.providers} />
            {can("system:manage") ? <ModelKeys credentials={status.data.credentials} /> : null}
          </>
        ) : status.isPending ? (
          <Skeleton className="h-24" />
        ) : null}
        {can("ai:use") && status.data ? (
          <StartForm providers={status.data.providers.filter(usable)} enabled={status.data.enabled} />
        ) : null}
        <Panel
          title="Sessions"
          actions={
            <Select
              aria-label="Show sessions of"
              className="w-64"
              value={caseFilter}
              onChange={(event) => setCaseFilter(event.target.value)}
            >
              <option value="">All investigations</option>
              {(cases.data?.items ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.case_ref} {item.title}
                </option>
              ))}
            </Select>
          }
          bodyClassName="p-0"
        >
          {sessions.isError ? (
            <div className="p-4">
              <ErrorState error={sessions.error} onRetry={() => void sessions.refetch()} />
            </div>
          ) : sessions.isPending ? (
            <Skeleton className="m-4 h-24" />
          ) : sessions.data.items.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No AI sessions yet">Start one from an investigation above.</EmptyState>
            </div>
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Objective</TH>
                  <TH>Investigation</TH>
                  <TH>Model</TH>
                  <TH>Status</TH>
                  <TH>Started</TH>
                </TR>
              </THead>
              <TBody>
                {sessions.data.items.map((item) => {
                  const state = statusOf(SESSION_STATUS, item.status);
                  return (
                    <TR key={item.id}>
                      <TD className="max-w-md">
                        <Link className="text-accent hover:underline" to={`/ai/${item.id}`}>
                          {item.objective}
                        </Link>
                      </TD>
                      <TD className="text-fg-muted">{caseRefs.get(item.investigation_id) ?? "—"}</TD>
                      <TD>
                        <span className="font-mono text-xs">{item.model}</span>{" "}
                        {item.is_simulated ? <Badge tone="warn">Simulated</Badge> : null}
                      </TD>
                      <TD>
                        <Badge tone={state.tone}>{state.label}</Badge>
                      </TD>
                      <TD className="text-fg-muted">{formatRelative(item.created_at)}</TD>
                    </TR>
                  );
                })}
              </TBody>
            </Table>
          )}
        </Panel>
      </div>
    </>
  );
}

function ProviderList({ providers }: { providers: AiProviderOut[] }) {
  return (
    <div className="grid gap-3 md:grid-cols-3">
      {providers.map((provider) => {
        const Icon = PROVIDER_ICONS[provider.kind];
        const tone =
          provider.status === "configured" ? "ok" : provider.status === "blocked" ? "neutral" : "warn";
        return (
          <Panel key={provider.id} bodyClassName="space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-medium text-fg">
                <Icon className="size-4 text-fg-muted" aria-hidden />
                {provider.name}
              </div>
              <Badge tone={tone}>{provider.status.replace("_", " ")}</Badge>
            </div>
            {provider.model ? <p className="font-mono text-xs text-fg-muted">{provider.model}</p> : null}
            {provider.detail ? <p className="text-xs text-fg-muted">{provider.detail}</p> : null}
            <p className="text-xs text-fg-subtle">{provider.data_note}</p>
          </Panel>
        );
      })}
    </div>
  );
}

/** Administrators store model keys here; a key is never shown again. */
function ModelKeys({ credentials }: { credentials: AiCredentialOut[] }) {
  return (
    <Panel
      title="Model keys"
      description="Kept in the protected secret store and never shown again. Storing a key does not turn off local-only mode or give any case consent."
      bodyClassName="space-y-3"
    >
      {credentials.map((credential) => (
        <ModelKey key={credential.name} credential={credential} />
      ))}
    </Panel>
  );
}

function ModelKey({ credential }: { credential: AiCredentialOut }) {
  const [value, setValue] = useState("");
  const store = useSetAiCredential();
  const remove = useRemoveAiCredential();
  function submit(event: FormEvent) {
    event.preventDefault();
    store.mutate({ name: credential.name, value }, { onSuccess: () => setValue("") });
  }
  return (
    <form className="flex flex-wrap items-end gap-3" onSubmit={submit}>
      <div className="min-w-64 flex-1">
        <Field label={credential.description} hint={credential.name}>
          {(props) => (
            <Input
              {...props}
              type="password"
              autoComplete="off"
              value={value}
              placeholder={credential.configured ? "Stored. Enter a new key to replace it." : "Not stored"}
              onChange={(event) => setValue(event.target.value)}
            />
          )}
        </Field>
      </div>
      <Button
        type="submit"
        icon={<KeyRound className="size-4" aria-hidden />}
        loading={store.isPending}
        disabled={!value.trim()}
      >
        Store key
      </Button>
      {credential.configured ? (
        <Button type="button" variant="danger" loading={remove.isPending} onClick={() => remove.mutate(credential.name)}>
          Remove
        </Button>
      ) : null}
      <FormError error={store.error ?? remove.error} fields={["value"]} />
    </form>
  );
}

function StartForm({ providers, enabled }: { providers: AiProviderOut[]; enabled: boolean }) {
  const navigate = useNavigate();
  const cases = useCases({ sort: "updated", limit: 100 });
  const editable = (cases.data?.items ?? []).filter((item) => item.role !== "viewer" && !item.deleted_at);
  const [caseId, setCaseId] = useState("");
  const [provider, setProvider] = useState("");
  const [objective, setObjective] = useState("");
  const start = useStartSession();
  const chosen = provider || providers[0]?.id || "";
  const cloud = providers.find((item) => item.id === chosen)?.kind === "cloud";

  function submit(event: FormEvent) {
    event.preventDefault();
    start.mutate(
      { investigation_id: caseId, objective, provider: chosen as "local" | "anthropic" | "simulated" },
      { onSuccess: (session) => void navigate(`/ai/${session.id}`) },
    );
  }

  if (!enabled) return <Notice tone="warn">AI investigation is turned off (ai.enabled).</Notice>;
  if (providers.length === 0) {
    return (
      <Notice tone="warn" title="No model can be used">
        Name a local model in ai.local.model, or turn off local-only mode and store an Anthropic key.
      </Notice>
    );
  }
  return (
    <Panel title="Start a session" description="The session belongs to the investigation and runs with your permissions.">
      <form className="grid gap-4 md:grid-cols-[1fr_14rem]" onSubmit={submit}>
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
        <Field label="Model">
          {(props) => (
            <Select {...props} value={chosen} onChange={(event) => setProvider(event.target.value)}>
              {providers.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="md:col-span-2">
          <Field label="Objective" hint="What should the investigation find out? The agents use only the case's evidence and passive collection you approve.">
            {(props) => (
              <textarea
                {...props}
                required
                maxLength={4000}
                rows={3}
                value={objective}
                onChange={(event) => setObjective(event.target.value)}
                className="w-full rounded-md border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg placeholder:text-fg-subtle focus:border-accent focus:outline-none"
              />
            )}
          </Field>
        </div>
        {cloud && caseId ? (
          <div className="md:col-span-2">
            <CloudConsent caseId={caseId} />
          </div>
        ) : null}
        <div className="flex items-center gap-3 md:col-span-2">
          <Button type="submit" variant="primary" loading={start.isPending} disabled={!caseId || !objective.trim()}>
            Prepare a plan
          </Button>
          <FormError error={start.error} fields={["objective", "provider"]} />
        </div>
      </form>
    </Panel>
  );
}

/** The case owner's consent to sending the case's data to the cloud model. */
export function CloudConsent({ caseId }: { caseId: string }) {
  const consent = useConsent(caseId);
  const grant = useGrantConsent(caseId);
  const revoke = useRevokeConsent(caseId);
  const [read, setRead] = useState(false);
  const active = consent.data?.items.find((item) => item.active);
  if (!consent.data) return null;
  if (active) {
    return (
      <Notice tone="info" title="This case may use the cloud model">
        <p>Its owner consented {formatRelative(active.granted_at)}. Withdrawing consent stops its cloud sessions.</p>
        <Button className="mt-2" size="sm" variant="danger" loading={revoke.isPending} onClick={() => revoke.mutate()}>
          Withdraw consent
        </Button>
        <FormError error={revoke.error} />
      </Notice>
    );
  }
  return (
    <Notice tone="warn" title="Consent needed before this case's data goes to the cloud model">
      <p className="mb-2">{consent.data.data_note}</p>
      <Checkbox
        checked={read}
        onChange={(event) => setRead(event.target.checked)}
        label="I own this case and agree to its evidence being sent to the cloud model as described."
      />
      <Button
        className="mt-2"
        size="sm"
        icon={<ShieldCheck className="size-4" aria-hidden />}
        disabled={!read}
        loading={grant.isPending}
        onClick={() => grant.mutate()}
      >
        Give consent for this case
      </Button>
      <FormError error={grant.error} />
    </Notice>
  );
}
