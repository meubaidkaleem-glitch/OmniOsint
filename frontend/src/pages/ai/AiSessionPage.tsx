/** One AI session: its plan (approve or reject), tool calls that wait for a
 * decision, the steps, and the report with each finding's verification. */
import { CheckCircle2, CircleAlert, FileText } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";

import {
  SETTLED,
  useAiSession,
  useAiTranscript,
  useCancelSession,
  useDecidePlan,
  useDecideToolCall,
  usePromoteFinding,
} from "@/api/ai";
import type { AiSessionDetailOut, AiToolCallOut } from "@/api/types";
import { useCan } from "@/app/context";
import { Button } from "@/components/ui/button";
import { ErrorState, FormError, Notice } from "@/components/ui/feedback";
import { Checkbox, Input } from "@/components/ui/form";
import { Badge, DefinitionList, PageHeader, Panel, Skeleton } from "@/components/ui/surface";
import { TBody, TD, TH, THead, TR, Table } from "@/components/ui/table";
import {
  AGENTS,
  CALL_STATUS,
  RUN_STATUS,
  SESSION_STATUS,
  asPlan,
  asReport,
  costLabel,
  statusOf,
  type Plan,
  type ReportFinding,
} from "@/lib/ai";
import { formatDateTime } from "@/lib/format";

export function AiSessionPage() {
  const { sessionId = "" } = useParams();
  const session = useAiSession(sessionId);
  if (session.isError) return <ErrorState error={session.error} onRetry={() => void session.refetch()} />;
  if (!session.data) return <Skeleton className="h-64" />;
  return <SessionView session={session.data} />;
}

function SessionView({ session }: { session: AiSessionDetailOut }) {
  const can = useCan();
  const acts = can("ai:use");
  const state = statusOf(SESSION_STATUS, session.status);
  const plan = asPlan(session.plan);
  const report = asReport(session.report);
  const cancel = useCancelSession(session.id);
  const waiting = session.tool_calls.filter((call) => call.status === "proposed");
  const steps = session.runs.filter((run) => run.seq > 0 && run.seq < 1000);

  return (
    <>
      <PageHeader
        meta={
          <>
            <Link className="hover:underline" to="/ai">
              AI Investigation Center
            </Link>{" "}
            ·{" "}
            <Link className="hover:underline" to={`/investigations/${session.investigation_id}`}>
              {session.case_ref}
            </Link>
          </>
        }
        title={session.objective}
        actions={
          acts && !["completed", "failed", "cancelled"].includes(session.status) ? (
            <Button variant="danger" size="sm" loading={cancel.isPending} onClick={() => cancel.mutate()}>
              Cancel session
            </Button>
          ) : null
        }
      />
      <div className="space-y-4">
        {session.is_simulated ? (
          <Notice tone="warn" title="Simulated session">
            A scripted stand-in for a model wrote this session, to show how the engine works. Nothing in it is an
            investigation result, and its findings cannot be promoted.
          </Notice>
        ) : null}
        <Panel bodyClassName="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
          <Badge tone={state.tone}>{state.label}</Badge>
          <span className="text-fg-muted">{session.status_message}</span>
          {!SETTLED.has(session.status) ? <span className="text-xs text-fg-subtle">Updating…</span> : null}
          <span className="ml-auto font-mono text-xs text-fg-muted">
            {session.provider} · {session.model}
          </span>
        </Panel>
        <FormError error={cancel.error} />

        {plan ? <PlanPanel session={session} plan={plan} acts={acts} /> : null}
        {waiting.length ? <WaitingCalls session={session} calls={waiting} acts={acts} /> : null}

        {steps.length ? (
          <Panel title="Steps">
            <ol className="space-y-3">
              {steps.map((run) => {
                const runState = statusOf(RUN_STATUS, run.status);
                return (
                  <li key={run.id} className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      <span className="font-medium text-fg">
                        {run.seq}. {AGENTS[run.agent] ?? run.agent}
                      </span>
                      <Badge tone={runState.tone}>{runState.label}</Badge>
                      {run.evidence_ids.length ? (
                        <span className="text-xs text-fg-subtle">{run.evidence_ids.length} evidence read</span>
                      ) : null}
                    </div>
                    <p className="text-sm text-fg-muted">{run.objective}</p>
                    {run.summary ? <p className="whitespace-pre-wrap text-sm text-fg">{run.summary}</p> : null}
                    {run.error ? <p className="text-sm text-danger">{run.error}</p> : null}
                  </li>
                );
              })}
            </ol>
          </Panel>
        ) : null}

        {report ? (
          <Panel
            title="Report"
            description={`${report.counts.supported} supported finding(s), ${report.counts.unsupported} flagged claim(s). Each finding was checked against the evidence the session read.`}
          >
            <p className="mb-4 whitespace-pre-wrap text-sm text-fg">{report.summary}</p>
            <ul className="space-y-3">
              {report.findings.map((finding) => (
                <FindingItem
                  key={finding.index}
                  session={session}
                  finding={finding}
                  acts={acts}
                />
              ))}
            </ul>
            {report.open_questions.length ? (
              <div className="mt-4">
                <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-fg-subtle">Open questions</h3>
                <ul className="list-disc space-y-1 pl-5 text-sm text-fg-muted">
                  {report.open_questions.map((question) => (
                    <li key={question}>{question}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </Panel>
        ) : null}

        <Panel title="Usage">
          <DefinitionList
            items={[
              ["Model calls", session.usage.model_calls],
              ["Tool calls", session.usage.tool_calls],
              ["Input tokens", session.usage.input_tokens.toLocaleString()],
              ["Output tokens", session.usage.output_tokens.toLocaleString()],
              ["Cached input read", session.usage.cache_read_tokens.toLocaleString()],
              ["Estimated cost", costLabel(session.usage.cost_estimate)],
            ]}
          />
        </Panel>

        <ToolCallLog calls={session.tool_calls} />
        <Transcript sessionId={session.id} />
      </div>
    </>
  );
}

function PlanPanel({ session, plan, acts }: { session: AiSessionDetailOut; plan: Plan; acts: boolean }) {
  const deciding = session.stage === "plan" && session.status === "awaiting_approval";
  const [chosen, setChosen] = useState<Set<number>>(() => new Set(plan.steps.map((step) => step.index)));
  const [note, setNote] = useState("");
  const decide = useDecidePlan(session.id);

  function toggle(index: number, on: boolean) {
    setChosen((current) => {
      const next = new Set(current);
      if (on) next.add(index);
      else next.delete(index);
      return next;
    });
  }

  return (
    <Panel
      title="Plan"
      description={deciding ? "Nothing has run yet. Choose the steps to run, or reject the plan." : undefined}
    >
      <p className="mb-3 text-sm text-fg">{plan.summary}</p>
      <ol className="space-y-3">
        {plan.steps.map((step) => (
          <li key={step.index} className="rounded-md border border-line p-3">
            {deciding && acts ? (
              <Checkbox
                checked={chosen.has(step.index)}
                onChange={(event) => toggle(step.index, event.target.checked)}
                label={`${step.index}. ${AGENTS[step.agent] ?? step.agent}: ${step.objective}`}
                description={step.rationale}
              />
            ) : (
              <>
                <p className="text-sm text-fg">
                  {step.index}. {AGENTS[step.agent] ?? step.agent}: {step.objective}{" "}
                  {step.approved === false ? <Badge>Not run</Badge> : null}
                </p>
                <p className="text-xs text-fg-muted">{step.rationale}</p>
              </>
            )}
          </li>
        ))}
      </ol>
      {plan.truncated ? (
        <p className="mt-2 text-xs text-fg-subtle">The model proposed more steps than allowed; the rest were dropped.</p>
      ) : null}
      {deciding && acts ? (
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <Input
            aria-label="Note"
            placeholder="Note (optional)"
            className="w-72"
            value={note}
            onChange={(event) => setNote(event.target.value)}
          />
          <Button
            variant="primary"
            loading={decide.isPending && decide.variables.approve}
            disabled={chosen.size === 0}
            onClick={() => decide.mutate({ approve: true, steps: [...chosen].sort((a, b) => a - b), note })}
          >
            Approve {chosen.size === plan.steps.length ? "the plan" : `${chosen.size} step(s)`}
          </Button>
          <Button
            variant="danger"
            loading={decide.isPending && !decide.variables.approve}
            onClick={() => decide.mutate({ approve: false, note })}
          >
            Reject
          </Button>
          <FormError error={decide.error} />
        </div>
      ) : null}
    </Panel>
  );
}

function WaitingCalls({
  session,
  calls,
  acts,
}: {
  session: AiSessionDetailOut;
  calls: AiToolCallOut[];
  acts: boolean;
}) {
  const decide = useDecideToolCall(session.id);
  const [note, setNote] = useState("");
  return (
    <Panel
      title="Waiting for your decision"
      description="These calls change something (for example, they start collection) and run only if you approve them. Approving needs the tool's own permission too."
    >
      <ul className="space-y-3">
        {calls.map((call) => (
          <li key={call.id} className="space-y-2 rounded-md border border-warn/40 p-3">
            <p className="text-sm font-medium text-fg">{call.tool}</p>
            <pre className="overflow-x-auto rounded bg-surface-2 p-2 text-xs text-fg-muted">
              {JSON.stringify(call.arguments, null, 2)}
            </pre>
            {acts ? (
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  aria-label="Decision note"
                  placeholder="Note (optional)"
                  className="w-64"
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                />
                <Button
                  size="sm"
                  variant="primary"
                  loading={decide.isPending && decide.variables.callId === call.id && decide.variables.approve}
                  onClick={() => decide.mutate({ callId: call.id, approve: true, note })}
                >
                  Approve
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  loading={decide.isPending && decide.variables.callId === call.id && !decide.variables.approve}
                  onClick={() => decide.mutate({ callId: call.id, approve: false, note })}
                >
                  Deny
                </Button>
              </div>
            ) : null}
          </li>
        ))}
      </ul>
      <FormError error={decide.error} />
    </Panel>
  );
}

function FindingItem({
  session,
  finding,
  acts,
}: {
  session: AiSessionDetailOut;
  finding: ReportFinding;
  acts: boolean;
}) {
  const promote = usePromoteFinding(session.id);
  const supported = finding.verification.status === "supported";
  const promotable =
    acts && supported && !session.is_simulated && !finding.verification.simulated && !finding.promoted_finding_id;
  return (
    <li className="space-y-2 rounded-md border border-line p-3">
      <div className="flex flex-wrap items-center gap-2">
        {supported ? (
          <Badge tone="ok">
            <CheckCircle2 className="size-3" aria-hidden /> Supported by evidence
          </Badge>
        ) : (
          <Badge tone="danger">
            <CircleAlert className="size-3" aria-hidden /> Flagged: not supported
          </Badge>
        )}
        {finding.verification.simulated ? <Badge tone="warn">Simulated evidence</Badge> : null}
        <Badge>Model's confidence: {finding.confidence}</Badge>
        <span className="text-sm font-medium text-fg">{finding.title}</span>
      </div>
      <p className="whitespace-pre-wrap text-sm text-fg">{finding.statement}</p>
      {finding.verification.problems.length ? (
        <ul className="list-disc pl-5 text-xs text-danger">
          {finding.verification.problems.map((problem) => (
            <li key={problem}>{problem}</li>
          ))}
        </ul>
      ) : null}
      {finding.evidence_ids.length ? (
        <p className="flex flex-wrap gap-2 text-xs">
          {finding.evidence_ids.map((id) => (
            <Link
              key={id}
              className="inline-flex items-center gap-1 font-mono text-accent hover:underline"
              to={`/search/evidence/${id}`}
              title={id}
            >
              <FileText className="size-3" aria-hidden />
              {/* Identifiers made together share their time prefix; the tail tells them apart. */}
              {id.slice(-12)}
            </Link>
          ))}
        </p>
      ) : null}
      {finding.promoted_finding_id ? (
        <p className="text-xs text-ok">
          Promoted to a candidate finding of{" "}
          <Link className="hover:underline" to={`/investigations/${session.investigation_id}`}>
            {session.case_ref}
          </Link>
          .
        </p>
      ) : promotable ? (
        <div className="flex items-center gap-2">
          <Button size="sm" loading={promote.isPending} onClick={() => promote.mutate(finding.index)}>
            Promote to a case finding
          </Button>
          <span className="text-xs text-fg-subtle">
            Attaches its evidence to the case and creates a candidate finding for review.
          </span>
        </div>
      ) : null}
      <FormError error={promote.error} />
    </li>
  );
}

function ToolCallLog({ calls }: { calls: AiToolCallOut[] }) {
  if (calls.length === 0) return null;
  return (
    <details className="rounded-lg border border-line bg-surface">
      <summary className="cursor-pointer px-4 py-3 text-sm font-semibold text-fg">
        Tool calls ({calls.length})
      </summary>
      <Table>
        <THead>
          <TR>
            <TH>Tool</TH>
            <TH>Arguments</TH>
            <TH>Result</TH>
            <TH>When</TH>
          </TR>
        </THead>
        <TBody>
          {calls.map((call) => {
            const callState = statusOf(CALL_STATUS, call.status);
            return (
              <TR key={call.id}>
                <TD className="font-mono text-xs">{call.tool}</TD>
                <TD className="max-w-xs truncate font-mono text-xs text-fg-muted">{JSON.stringify(call.arguments)}</TD>
                <TD>
                  <Badge tone={callState.tone}>{callState.label}</Badge>
                  {call.decision_note ? <span className="ml-2 text-xs text-fg-muted">{call.decision_note}</span> : null}
                </TD>
                <TD className="text-xs text-fg-muted">{formatDateTime(call.created_at)}</TD>
              </TR>
            );
          })}
        </TBody>
      </Table>
    </details>
  );
}

function Transcript({ sessionId }: { sessionId: string }) {
  const [open, setOpen] = useState(false);
  const transcript = useAiTranscript(sessionId, open);
  return (
    <details
      className="rounded-lg border border-line bg-surface"
      onToggle={(event) => setOpen((event.target as HTMLDetailsElement).open)}
    >
      <summary className="cursor-pointer px-4 py-3 text-sm font-semibold text-fg">Transcript</summary>
      <div className="space-y-2 px-4 pb-4">
        {transcript.data ? (
          <>
            <p className="text-xs text-fg-subtle">{transcript.data.note}</p>
            {transcript.data.items.map((message) => (
              <div key={`${message.agent_run_id}-${message.seq}`} className="rounded border border-line p-2 text-xs">
                <p className="mb-1 font-semibold uppercase text-fg-subtle">{message.role}</p>
                {message.blocks.map((block, index) => (
                  <pre key={index} className="whitespace-pre-wrap break-words text-fg-muted">
                    {block.type === "text"
                      ? block.text
                      : block.type === "tool_use"
                        ? `→ ${block.tool ?? ""} ${JSON.stringify(block.input)}`
                        : `← ${block.is_error ? "(error) " : ""}${block.text ?? ""}`}
                  </pre>
                ))}
              </div>
            ))}
          </>
        ) : open ? (
          <Skeleton className="h-24" />
        ) : null}
      </div>
    </details>
  );
}
