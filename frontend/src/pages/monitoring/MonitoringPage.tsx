/** Monitoring and Alerts: watches that collect again on a schedule, and the
 * alerts raised when a source reports something different from last time. */
import { BellRing, KeyRound, Send } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";

import { useCases } from "@/api/cases";
import {
  useAlerts,
  useCreateWatch,
  useMonitoringSettings,
  useRemoveMonitoringCredential,
  useSetMonitoringCredential,
  useTestNotification,
  useWatches,
} from "@/api/monitoring";
import type { MonitoringCredentialOut, MonitoringSettingsOut, WatchIn } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Badge, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import { statusOf } from "@/lib/ai";
import { formatRelative } from "@/lib/format";
import { ALERT_STATUS, INTERVALS, SEVERITY, WATCH_KINDS, intervalLabel } from "@/lib/monitoring";

export function MonitoringPage() {
  const can = useCan();
  const settings = useMonitoringSettings();
  const [params, setParams] = useSearchParams();
  const caseFilter = params.get("case") ?? "";
  const cases = useCases({ sort: "updated", limit: 100 }, can("cases:read"));
  const caseRefs = useMemo(
    () => new Map((cases.data?.items ?? []).map((item) => [item.id, `${item.case_ref} ${item.title}`])),
    [cases.data],
  );

  return (
    <>
      <PageHeader
        title="Monitoring and Alerts"
        description="A watch collects again on a schedule, passively and within provider quotas. When a source reports something different from its previous observation, an alert shows both observations side by side."
        actions={
          <Select
            aria-label="Show watches and alerts of"
            className="w-64"
            value={caseFilter}
            onChange={(event) => setParams(event.target.value ? { case: event.target.value } : {})}
          >
            <option value="">All investigations</option>
            {(cases.data?.items ?? []).map((item) => (
              <option key={item.id} value={item.id}>
                {item.case_ref} {item.title}
              </option>
            ))}
          </Select>
        }
      />
      <div className="space-y-4">
        {settings.isError ? <ErrorState error={settings.error} onRetry={() => void settings.refetch()} /> : null}
        {settings.data && !settings.data.enabled ? (
          <Notice tone="warn" title="Monitoring is turned off">
            Watches can be set up, but none runs until monitoring.enabled is set and the worker is running.
          </Notice>
        ) : null}
        <Alerts caseFilter={caseFilter} caseRefs={caseRefs} />
        <Watches caseFilter={caseFilter} caseRefs={caseRefs} />
        {can("collection:run") && settings.data ? <WatchForm settings={settings.data} /> : null}
        {settings.data ? <Notifications settings={settings.data} manage={can("system:manage")} /> : null}
      </div>
    </>
  );
}

const STATUS_FILTERS = [
  { id: "open", label: "Open" },
  { id: "acknowledged", label: "Acknowledged" },
  { id: "suppressed", label: "Suppressed" },
] as const;

function Alerts({ caseFilter, caseRefs }: { caseFilter: string; caseRefs: Map<string, string> }) {
  const [statuses, setStatuses] = useState<string[]>(["open"]);
  const [severity, setSeverity] = useState("");
  const alerts = useAlerts({
    investigation_id: caseFilter || undefined,
    status: statuses,
    severity: severity ? [severity] : undefined,
  });

  function toggle(status: string) {
    setStatuses((current) =>
      current.includes(status) ? current.filter((item) => item !== status) : [...current, status],
    );
  }

  return (
    <Panel
      title="Alerts"
      description="Newest first. An alert says a source reported something different between two collections; not when, by whom or why."
      actions={
        <div className="flex flex-wrap items-center gap-3">
          {STATUS_FILTERS.map((item) => (
            <Checkbox
              key={item.id}
              label={item.label}
              checked={statuses.includes(item.id)}
              onChange={() => toggle(item.id)}
            />
          ))}
          <Select
            aria-label="Severity"
            className="w-36"
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
          >
            <option value="">Any severity</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
        </div>
      }
      bodyClassName="p-0"
    >
      {alerts.isError ? (
        <div className="p-4">
          <ErrorState error={alerts.error} onRetry={() => void alerts.refetch()} />
        </div>
      ) : alerts.isPending ? (
        <Skeleton className="m-4 h-24" />
      ) : alerts.data.items.length === 0 ? (
        <div className="p-4">
          <EmptyState title="No alerts">
            {statuses.includes("open") && statuses.length === 1
              ? "Nothing open. A watch's first run records a baseline; alerts come from later runs."
              : "No alerts match these filters."}
          </EmptyState>
        </div>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Severity</TH>
              <TH>Alert</TH>
              <TH>Investigation</TH>
              <TH>Status</TH>
              <TH>Raised</TH>
            </TR>
          </THead>
          <TBody>
            {alerts.data.items.map((item) => {
              const level = statusOf(SEVERITY, item.severity);
              const state = statusOf(ALERT_STATUS, item.status);
              return (
                <TR key={item.id}>
                  <TD>
                    <Badge tone={level.tone}>{level.label}</Badge>
                  </TD>
                  <TD className="max-w-lg">
                    <Link className="text-accent hover:underline" to={`/monitoring/alerts/${item.id}`}>
                      {item.title}
                    </Link>
                    {item.is_simulated ? (
                      <Badge tone="warn" className="ml-2">
                        Simulated
                      </Badge>
                    ) : null}
                    <div className="text-xs text-fg-subtle">{item.provider}</div>
                  </TD>
                  <TD className="text-fg-muted">{caseRefs.get(item.investigation_id) ?? "—"}</TD>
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
  );
}

function Watches({ caseFilter, caseRefs }: { caseFilter: string; caseRefs: Map<string, string> }) {
  const watches = useWatches(caseFilter);
  return (
    <Panel title="Watches" bodyClassName="p-0">
      {watches.isError ? (
        <div className="p-4">
          <ErrorState error={watches.error} onRetry={() => void watches.refetch()} />
        </div>
      ) : watches.isPending ? (
        <Skeleton className="m-4 h-24" />
      ) : watches.data.items.length === 0 ? (
        <div className="p-4">
          <EmptyState title="No watches yet">Set one up below for an investigation you can change.</EmptyState>
        </div>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Watch</TH>
              <TH>Watching</TH>
              <TH>Investigation</TH>
              <TH>Schedule</TH>
              <TH>Last run</TH>
            </TR>
          </THead>
          <TBody>
            {watches.data.items.map((item) => (
              <TR key={item.id}>
                <TD>
                  <Link className="text-accent hover:underline" to={`/monitoring/watches/${item.id}`}>
                    {item.name}
                  </Link>
                  <div className="text-xs text-fg-subtle">{WATCH_KINDS.find((kind) => kind.id === item.kind)?.label}</div>
                </TD>
                <TD className="max-w-xs break-all font-mono text-xs">{item.indicator_value}</TD>
                <TD className="text-fg-muted">{caseRefs.get(item.investigation_id) ?? "—"}</TD>
                <TD>
                  {item.enabled ? (
                    intervalLabel(item.interval_minutes)
                  ) : (
                    <span title={item.paused_reason ?? undefined}>
                      <Badge tone="warn">Paused</Badge>
                    </span>
                  )}
                </TD>
                <TD className="text-fg-muted">{item.last_run_at ? formatRelative(item.last_run_at) : "Not yet"}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </Panel>
  );
}

function WatchForm({ settings }: { settings: MonitoringSettingsOut }) {
  const navigate = useNavigate();
  const cases = useCases({ sort: "updated", limit: 100 });
  const editable = (cases.data?.items ?? []).filter(
    (item) => item.role !== "viewer" && !item.deleted_at && item.status !== "archived",
  );
  const [caseId, setCaseId] = useState("");
  const [kind, setKind] = useState<WatchIn["kind"]>("indicator");
  const [name, setName] = useState("");
  const [input, setInput] = useState("");
  const [keywords, setKeywords] = useState("");
  const [interval, setInterval] = useState(1440);
  const [notify, setNotify] = useState<Array<"webhook" | "email">>([]);
  const [minimum, setMinimum] = useState<WatchIn["notify_min_severity"]>("medium");
  const create = useCreateWatch();
  const intervals = INTERVALS.filter((item) => item.minutes >= settings.min_interval_minutes);
  const configured = settings.channels.filter((channel) => channel.configured);

  function submit(event: FormEvent) {
    event.preventDefault();
    create.mutate(
      {
        investigation_id: caseId,
        name: name.trim() || input.trim(),
        kind,
        input,
        keywords: kind === "feed" ? keywords.split(",").map((word) => word.trim()).filter(Boolean) : [],
        interval_minutes: interval,
        notify,
        notify_min_severity: minimum,
        enabled: true,
      },
      { onSuccess: (watch) => void navigate(`/monitoring/watches/${watch.id}`) },
    );
  }

  return (
    <Panel
      title="Set up a watch"
      description="The watch belongs to the investigation and runs on your behalf with your permissions. Only passive sources run; nothing that needs approval runs unattended."
    >
      <form className="grid gap-4 md:grid-cols-2" onSubmit={submit}>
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
        <Field label="Watch" hint={WATCH_KINDS.find((item) => item.id === kind)?.hint}>
          {(props) => (
            <Select {...props} value={kind} onChange={(event) => setKind(event.target.value as WatchIn["kind"])}>
              {WATCH_KINDS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={kind === "feed" ? "Feed address" : kind === "lookalikes" ? "Domain" : "Indicator"}>
          {(props) => (
            <Input
              {...props}
              required
              maxLength={4000}
              value={input}
              placeholder={kind === "feed" ? "https://example.com/feed.xml" : "example.com"}
              onChange={(event) => setInput(event.target.value)}
            />
          )}
        </Field>
        <Field label="Name" optional>
          {(props) => (
            <Input {...props} maxLength={200} value={name} onChange={(event) => setName(event.target.value)} />
          )}
        </Field>
        {kind === "feed" ? (
          <Field label="Keywords" optional hint="Separated by commas. Only new items mentioning one of them raise an alert.">
            {(props) => <Input {...props} value={keywords} onChange={(event) => setKeywords(event.target.value)} />}
          </Field>
        ) : null}
        <Field label="Schedule" hint={`At most ${settings.max_runs_per_hour} runs an hour across all watches.`}>
          {(props) => (
            <Select {...props} value={interval} onChange={(event) => setInterval(Number(event.target.value))}>
              {intervals.map((item) => (
                <option key={item.minutes} value={item.minutes}>
                  {item.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="space-y-2 md:col-span-2">
          <p className="text-sm text-fg">Notify</p>
          {settings.channels.map((channel) => (
            <Checkbox
              key={channel.channel}
              disabled={!channel.configured}
              checked={notify.includes(channel.channel)}
              onChange={(event) =>
                setNotify((current) =>
                  event.target.checked ? [...current, channel.channel] : current.filter((item) => item !== channel.channel),
                )
              }
              label={`${channel.channel === "email" ? "E-mail" : "Webhook"}${channel.configured ? "" : " (not configured)"}`}
            />
          ))}
          {configured.length ? (
            <Select
              aria-label="Notify from severity"
              className="w-56"
              value={minimum}
              onChange={(event) => setMinimum(event.target.value as WatchIn["notify_min_severity"])}
            >
              <option value="low">For every alert</option>
              <option value="medium">Medium and high alerts</option>
              <option value="high">High alerts only</option>
            </Select>
          ) : null}
        </div>
        <div className="flex items-center gap-3 md:col-span-2">
          <Button
            type="submit"
            variant="primary"
            icon={<BellRing className="size-4" aria-hidden />}
            loading={create.isPending}
            disabled={!caseId || !input.trim()}
          >
            Start watching
          </Button>
          <FormError error={create.error} fields={["input", "interval_minutes", "keywords", "providers", "name"]} />
        </div>
      </form>
    </Panel>
  );
}

function Notifications({ settings, manage }: { settings: MonitoringSettingsOut; manage: boolean }) {
  const test = useTestNotification();
  return (
    <Panel
      title="Notifications"
      description={`Notifications carry ${settings.notification_detail === "full" ? "the alert's title and explanation" : "no case data: only the severity, the watch's name and a link"} (monitoring.notification_detail).`}
      bodyClassName="space-y-3"
    >
      <ul className="space-y-1 text-sm">
        {settings.channels.map((channel) => (
          <li key={channel.channel} className="flex flex-wrap items-center gap-2">
            <Badge tone={channel.configured ? "ok" : "neutral"}>
              {channel.channel === "email" ? "E-mail" : "Webhook"}: {channel.configured ? "configured" : "not configured"}
            </Badge>
            <span className="text-fg-muted">{channel.detail}</span>
            {manage && channel.configured ? (
              <Button
                size="sm"
                icon={<Send className="size-3.5" aria-hidden />}
                loading={test.isPending && test.variables === channel.channel}
                onClick={() => test.mutate(channel.channel)}
              >
                Send a test
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      {test.data ? (
        <Notice tone={test.data.status === "sent" ? "info" : "warn"}>
          Test {test.data.channel}: {test.data.status}. {test.data.detail}
        </Notice>
      ) : null}
      <FormError error={test.error} />
      {manage ? settings.credentials.map((item) => <Credential key={item.name} credential={item} />) : null}
      {settings.notes.length ? (
        <ul className="list-disc space-y-0.5 pl-4 text-xs text-fg-subtle">
          {settings.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      ) : null}
    </Panel>
  );
}

function Credential({ credential }: { credential: MonitoringCredentialOut }) {
  const [value, setValue] = useState("");
  const store = useSetMonitoringCredential();
  const remove = useRemoveMonitoringCredential();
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
              placeholder={credential.configured ? "Stored. Enter a new value to replace it." : "Not stored"}
              onChange={(event) => setValue(event.target.value)}
            />
          )}
        </Field>
      </div>
      <Button type="submit" icon={<KeyRound className="size-4" aria-hidden />} loading={store.isPending} disabled={!value.trim()}>
        Store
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
