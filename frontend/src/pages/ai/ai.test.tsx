import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { AiSessionDetailOut, AiStatusOut } from "@/api/types";
import { CASE_ID, NOW, caseOut } from "@/test/cases";
import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const SESSION_ID = "00000000-0000-7000-8000-0000000000a1";
const EVIDENCE_ID = "00000000-0000-7000-8000-0000000000e1";

const DATA_NOTE = "Requests go to Anthropic. Claude Opus 5.6 requires 30-day data retention.";

function status(overrides: Partial<AiStatusOut> = {}): AiStatusOut {
  return {
    enabled: true,
    local_only: true,
    simulated: false,
    providers: [
      {
        id: "local",
        name: "Local model (OpenAI-compatible server)",
        kind: "local",
        model: "qwen3:8b",
        configured: true,
        status: "configured",
        detail: "",
        data_note: "Requests go only to the model server on this computer or network.",
        extra: {},
      },
      {
        id: "anthropic",
        name: "Claude (Anthropic API)",
        kind: "cloud",
        model: "claude-opus-5-6",
        configured: false,
        status: "blocked",
        detail: "Local-only mode is on: nothing is sent to a cloud model.",
        data_note: DATA_NOTE,
        extra: {},
      },
    ],
    limits: { max_plan_steps: 6, max_turns_per_step: 10, max_tool_calls: 60 },
    tools: [],
    credentials: [],
    ...overrides,
  };
}

function session(overrides: Partial<AiSessionDetailOut> = {}): AiSessionDetailOut {
  return {
    id: SESSION_ID,
    investigation_id: CASE_ID,
    case_ref: "CASE-2026-0001",
    objective: "What hosts the kit?",
    provider: "local",
    model: "qwen3:8b",
    mode: "local",
    is_simulated: false,
    status: "awaiting_approval",
    stage: "plan",
    status_message: "The plan is waiting for approval.",
    cancel_requested: false,
    usage: {
      input_tokens: 1200,
      output_tokens: 300,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      model_calls: 2,
      tool_calls: 2,
      cost_estimate: null,
    },
    created_by: null,
    created_at: NOW,
    updated_at: NOW,
    finished_at: null,
    plan: {
      summary: "Read the evidence, then collect more.",
      steps: [
        { index: 1, agent: "analysis", objective: "Read the evidence.", rationale: "Start from what is known.", approved: null },
        { index: 2, agent: "collection", objective: "Collect DNS.", rationale: "Fill gaps.", approved: null },
      ],
      truncated: false,
    },
    plan_decided_by: null,
    plan_decided_at: null,
    report: null,
    runs: [],
    tool_calls: [],
    ...overrides,
  };
}

describe("AI Investigation Center", () => {
  it("shows local-only mode and starts a session on a case", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /ai/status": { body: status() },
      "GET /ai/sessions": { body: { items: [] } },
      "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 100 } },
      "POST /ai/sessions": { status: 201, body: session({ status: "queued", stage: "plan", plan: null }) },
      [`GET /ai/sessions/${SESSION_ID}`]: { body: session({ status: "queued", plan: null }) },
    });
    renderApp("/ai");
    expect(await screen.findByText("Local-only mode is on")).toBeInTheDocument();
    expect(screen.getByText(/30-day data retention/)).toBeInTheDocument();
    expect(screen.getByText("No AI sessions yet")).toBeInTheDocument();

    // Only usable models are offered: the blocked cloud model is not.
    const model = await screen.findByLabelText("Model");
    expect([...(model as HTMLSelectElement).options].map((option) => option.value)).toEqual(["local"]);
    await userEvent.selectOptions(screen.getByLabelText("Investigation"), CASE_ID);
    await userEvent.type(screen.getByLabelText("Objective"), "What hosts the kit?");
    await userEvent.click(screen.getByRole("button", { name: "Prepare a plan" }));
    await waitFor(() => {
      const posted = calls.find((call) => call.method === "POST" && call.path === "/ai/sessions");
      expect(posted?.body).toEqual({ investigation_id: CASE_ID, objective: "What hosts the kit?", provider: "local" });
    });
    expect(await screen.findByRole("heading", { name: "What hosts the kit?" })).toBeInTheDocument();
  });

  it("asks the case owner for consent before the cloud model is used", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /ai/status": {
        body: status({
          local_only: false,
          providers: [
            {
              ...status().providers[1]!,
              configured: true,
              status: "configured",
              detail: "Each case needs its owner's consent before it is used.",
            },
          ],
        }),
      },
      "GET /ai/sessions": { body: { items: [] } },
      "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 100 } },
      [`GET /ai/cases/${CASE_ID}/consent`]: { body: { items: [], data_note: DATA_NOTE } },
      [`PUT /ai/cases/${CASE_ID}/consent`]: { status: 201, body: {} },
    });
    renderApp("/ai");
    expect(await screen.findByText("Local-only mode is off")).toBeInTheDocument();
    await userEvent.selectOptions(await screen.findByLabelText("Investigation"), CASE_ID);
    const give = await screen.findByRole("button", { name: "Give consent for this case" });
    expect(give).toBeDisabled();
    await userEvent.click(screen.getByLabelText(/agree to its evidence being sent/));
    await userEvent.click(give);
    await waitFor(() => {
      const put = calls.find((call) => call.method === "PUT");
      expect(put?.body).toEqual({ provider: "anthropic", acknowledged: true });
    });
  });

  it("lets an administrator store a model key without showing it again", async () => {
    const credential = { name: "anthropic.api_key", description: "The Anthropic API key for the cloud model." };
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /ai/status": { body: status({ credentials: [{ ...credential, configured: false }] }) },
      "GET /ai/sessions": { body: { items: [] } },
      "GET /investigations": { body: { items: [], total: 0, offset: 0, limit: 100 } },
      "PUT /ai/credentials/anthropic.api_key": { body: { ...credential, configured: true } },
    });
    renderApp("/ai");
    const field = await screen.findByLabelText(credential.description);
    expect(field).toHaveAttribute("type", "password");
    await userEvent.type(field, "sk-test-value");
    await userEvent.click(screen.getByRole("button", { name: "Store key" }));
    await waitFor(() => {
      const put = calls.find((call) => call.method === "PUT");
      expect(put?.body).toEqual({ value: "sk-test-value" });
    });
    await waitFor(() => expect(field).toHaveValue(""));
  });

  it("shows no key form to an analyst", async () => {
    mockApi({
      ...shellHandlers(authState({ permissions: ["ai:use", "cases:read", "evidence:read"] })),
      "GET /ai/status": { body: status() },
      "GET /ai/sessions": { body: { items: [] } },
      "GET /investigations": { body: { items: [], total: 0, offset: 0, limit: 100 } },
    });
    renderApp("/ai");
    expect(await screen.findByText("Local-only mode is on")).toBeInTheDocument();
    expect(screen.queryByText("Model keys")).not.toBeInTheDocument();
  });

  it("approves chosen plan steps and decides a waiting tool call", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      [`GET /ai/sessions/${SESSION_ID}`]: { body: session() },
      [`POST /ai/sessions/${SESSION_ID}/plan`]: { body: session({ status: "queued", stage: "execute" }) },
    });
    renderApp(`/ai/${SESSION_ID}`);
    expect(await screen.findByText("Read the evidence, then collect more.")).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText(/2\. Collection specialist/));
    await userEvent.click(screen.getByRole("button", { name: "Approve 1 step(s)" }));
    await waitFor(() => {
      const posted = calls.find((call) => call.method === "POST");
      expect(posted?.body).toEqual({ approve: true, steps: [1], note: "" });
    });
  });

  it("lets a waiting collection be denied", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      [`GET /ai/sessions/${SESSION_ID}`]: {
        body: session({
          stage: "execute",
          status_message: "1 tool call(s) waiting for approval.",
          tool_calls: [
            {
              id: "00000000-0000-7000-8000-0000000000d1",
              agent_run_id: "00000000-0000-7000-8000-0000000000f1",
              tool: "start_collection",
              arguments: { indicator: "example.com" },
              status: "proposed",
              needs_approval: true,
              decided_by: null,
              decided_at: null,
              decision_note: null,
              is_error: null,
              evidence_ids: [],
              result: null,
              created_at: NOW,
              finished_at: null,
            },
          ],
        }),
      },
      [`POST /ai/sessions/${SESSION_ID}/tool-calls/00000000-0000-7000-8000-0000000000d1`]: { body: {} },
    });
    renderApp(`/ai/${SESSION_ID}`);
    expect(await screen.findByText("Waiting for your decision")).toBeInTheDocument();
    expect(screen.getByText(/"indicator": "example.com"/)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Decision note"), "Out of scope");
    await userEvent.click(screen.getByRole("button", { name: "Deny" }));
    await waitFor(() => {
      const posted = calls.find((call) => call.method === "POST");
      expect(posted?.body).toEqual({ approve: false, note: "Out of scope" });
    });
  });

  it("shows verified findings, flags unsupported claims and promotes only supported ones", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      [`GET /ai/sessions/${SESSION_ID}`]: {
        body: session({
          status: "completed",
          stage: "done",
          status_message: "1 supported finding(s), 1 flagged claim(s).",
          report: {
            summary: "The kit is on one host.",
            findings: [
              {
                index: 0,
                title: "Shared host",
                statement: "Both names resolve to one address.",
                confidence: "medium",
                evidence_ids: [EVIDENCE_ID],
                cited: [EVIDENCE_ID],
                verification: { status: "supported", problems: [], simulated: false, not_attached: [] },
                promoted_finding_id: null,
              },
              {
                index: 1,
                title: "Operator identity",
                statement: "Run by a known group.",
                confidence: "low",
                evidence_ids: [],
                cited: [],
                verification: { status: "unsupported", problems: ["Cites no evidence."], simulated: false, not_attached: [] },
                promoted_finding_id: null,
              },
            ],
            open_questions: ["Who registered the domain?"],
            counts: { findings: 2, supported: 1, unsupported: 1 },
            simulated: false,
          },
        }),
      },
      [`POST /ai/sessions/${SESSION_ID}/findings/0/promote`]: {
        status: 201,
        body: { finding_id: "00000000-0000-7000-8000-0000000000f9" },
      },
    });
    renderApp(`/ai/${SESSION_ID}`);
    expect(await screen.findByText("Supported by evidence")).toBeInTheDocument();
    expect(screen.getByText("Flagged: not supported")).toBeInTheDocument();
    expect(screen.getByText("Cites no evidence.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: EVIDENCE_ID.slice(-12) })).toHaveAttribute(
      "href",
      `/search/evidence/${EVIDENCE_ID}`,
    );
    expect(screen.getByText("No price set for this model")).toBeInTheDocument();
    const promote = screen.getAllByRole("button", { name: "Promote to a case finding" });
    expect(promote).toHaveLength(1);
    await userEvent.click(promote[0]!);
    await waitFor(() => expect(calls.some((call) => call.path.endsWith("/findings/0/promote"))).toBe(true));
  });

  it("labels a simulated session and offers no promotion", async () => {
    mockApi({
      ...shellHandlers(),
      [`GET /ai/sessions/${SESSION_ID}`]: {
        body: session({
          is_simulated: true,
          provider: "simulated",
          mode: "simulated",
          status: "completed",
          stage: "done",
          report: {
            summary: "[Simulated model] Scripted.",
            findings: [
              {
                index: 0,
                title: "[Simulated model] Evidence was retrieved",
                statement: "Scripted.",
                confidence: "low",
                evidence_ids: [EVIDENCE_ID],
                cited: [EVIDENCE_ID],
                verification: { status: "supported", problems: [], simulated: true, not_attached: [] },
                promoted_finding_id: null,
              },
            ],
            open_questions: [],
            counts: { findings: 1, supported: 1, unsupported: 0 },
            simulated: true,
          },
        }),
      },
    });
    renderApp(`/ai/${SESSION_ID}`);
    expect(await screen.findByText("Simulated session")).toBeInTheDocument();
    expect(screen.getByText("Simulated evidence")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Promote to a case finding" })).not.toBeInTheDocument();
  });

  it("lets a reader see a session but not act on it", async () => {
    mockApi({
      ...shellHandlers(authState({ permissions: ["cases:read", "evidence:read"] })),
      [`GET /ai/sessions/${SESSION_ID}`]: { body: session() },
    });
    renderApp(`/ai/${SESSION_ID}`);
    expect(await screen.findByText("Read the evidence, then collect more.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cancel session" })).not.toBeInTheDocument();
  });
});
