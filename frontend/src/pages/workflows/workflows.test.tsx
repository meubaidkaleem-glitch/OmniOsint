import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { RunDetailOut, StageCatalogueOut, StepOut, WorkflowDetailOut } from "@/api/types";
import { CASE_ID, NOW, caseOut } from "@/test/cases";
import { authState, shellHandlers } from "@/test/fixtures";
import { errorBody, mockApi, renderApp } from "@/test/utils";

const WORKFLOW_ID = "00000000-0000-7000-8000-0000000000f1";
const RUN_ID = "00000000-0000-7000-8000-0000000000f2";

const EXAMPLE = {
  stages: [
    { key: "lookup", type: "collect", source: "input" },
    { key: "servers", type: "extract", source: "lookup", params: { entity_types: ["domain", "ip_address"] } },
    { key: "servers_lookup", type: "collect", source: "servers" },
    { key: "summary", type: "note", source: "servers_lookup" },
  ],
};

const catalogue: StageCatalogueOut = {
  stages: [
    { type: "collect", label: "Collect", description: "Passive collection.", params_schema: {} },
    { type: "extract", label: "Extract related", description: "Related entities.", params_schema: {} },
    { type: "filter", label: "Filter", description: "Keeps some indicators.", params_schema: {} },
    { type: "watch", label: "Watch", description: "Sets up watches.", params_schema: {} },
    { type: "note", label: "Write a note", description: "Writes a note.", params_schema: {} },
  ],
  extractable: ["domain", "ip_address", "email"],
  max_stages: 12,
  max_inputs: 10,
  example: EXAMPLE,
};

function workflow(overrides: Partial<WorkflowDetailOut> = {}): WorkflowDetailOut {
  const definition = {
    stages: EXAMPLE.stages.map((stage) => ({ label: stage.key, params: {}, ...stage })),
  };
  return {
    id: WORKFLOW_ID,
    name: "Domain sweep",
    description: null,
    current_version: 2,
    stages: 4,
    archived_at: null,
    created_by: "analyst",
    created_at: NOW,
    updated_at: NOW,
    definition,
    versions: [
      { version: 2, definition, note: "Added a note", created_by: "analyst", created_at: NOW },
      { version: 1, definition: { stages: definition.stages.slice(0, 1) }, note: null, created_by: "analyst", created_at: NOW },
    ],
    runs: 0,
    ...overrides,
  };
}

function step(overrides: Partial<StepOut>): StepOut {
  return {
    id: `step-${overrides.stage_key}-${overrides.attempt ?? 1}`,
    seq: 0,
    stage_key: "lookup",
    stage_type: "collect",
    attempt: 1,
    status: "completed",
    message: null,
    input: {},
    output: null,
    state: {},
    error: null,
    retryable: false,
    next_attempt_at: null,
    started_at: NOW,
    finished_at: NOW,
    ...overrides,
  };
}

function run(overrides: Partial<RunDetailOut> = {}): RunDetailOut {
  return {
    id: RUN_ID,
    workflow_id: WORKFLOW_ID,
    workflow_name: "Domain sweep",
    version: 2,
    investigation_id: CASE_ID,
    investigation_title: "Example case",
    inputs: [{ input: "example.com", type: null }],
    indicators: [{ type: "domain", value: "example.com", input: "example.com" }],
    status: "failed",
    message: "Stage servers_lookup failed: All 2 lookups failed.",
    cancel_requested: false,
    created_by: "analyst",
    started_at: NOW,
    finished_at: NOW,
    created_at: NOW,
    definition: workflow().definition,
    steps: [
      step({
        stage_key: "lookup",
        output: { indicators: [{ type: "domain", value: "example.com" }], evidence_ids: ["00000000-0000-7000-8000-00000000e001"] },
      }),
      step({
        seq: 1,
        stage_key: "servers",
        stage_type: "extract",
        output: { indicators: [{ type: "domain", value: "ns1.example.net", from: ["e1"] }] },
      }),
      step({
        seq: 2,
        stage_key: "servers_lookup",
        status: "failed",
        message: "All 2 lookups failed. Trying again (attempt 2).",
        error: { message: "All 2 lookups failed" },
        retryable: true,
      }),
      step({ seq: 3, stage_key: "servers_lookup", attempt: 2, status: "failed", message: "All 2 lookups failed." }),
    ],
    can_edit: true,
    ...overrides,
  };
}

function handlers() {
  return {
    ...shellHandlers(),
    "GET /workflows/stages": { body: catalogue },
    "GET /workflows": { body: { items: [] } },
    "GET /workflows/runs": { body: { items: [], next_cursor: null } },
    "GET /investigations": { body: { items: [caseOut({ status: "running" })], total: 1, offset: 0, limit: 100 } },
  };
}

describe("workflows", () => {
  it("builds a workflow from the example, adds a filter and saves it", async () => {
    const { calls } = mockApi({
      ...handlers(),
      "POST /workflows": { status: 201, body: workflow({ current_version: 1 }) },
      [`GET /workflows/${WORKFLOW_ID}`]: { body: workflow({ current_version: 1 }) },
    });
    renderApp("/workflows/new");
    const user = userEvent.setup();
    // The example is drawn, each stage saying what it reads.
    const extract = await screen.findByRole("button", { name: "Stage 2: servers, Extract related" });
    expect(extract).toHaveTextContent("Reads lookup");
    await user.type(screen.getByRole("textbox", { name: "Name" }), "Domain sweep");

    await user.selectOptions(screen.getByRole("combobox", { name: "Type of stage to add" }), "filter");
    await user.click(screen.getByRole("button", { name: "Add stage" }));
    expect(await screen.findByRole("heading", { name: "Stage 5: filter" })).toBeInTheDocument();
    await user.type(screen.getByRole("textbox", { name: /Ends with/ }), ".example.net, .example.org");

    await user.click(screen.getByRole("button", { name: "Save workflow" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    const body = calls.find((call) => call.method === "POST")?.body as { name: string; definition: { stages: Array<Record<string, unknown>> } };
    expect(body.name).toBe("Domain sweep");
    expect(body.definition.stages.map((stage) => stage.key)).toEqual(["lookup", "servers", "servers_lookup", "summary", "filter"]);
    expect(body.definition.stages[4]).toEqual({
      key: "filter",
      type: "filter",
      source: "summary",
      params: { ends_with: [".example.net", ".example.org"] },
    });
    expect(await screen.findByRole("heading", { name: "Domain sweep" })).toBeInTheDocument();
  });

  it("names the stage a validation error is about", async () => {
    mockApi({
      ...handlers(),
      "POST /workflows": {
        status: 422,
        body: errorBody("validation_failed", "The workflow is not valid.", [
          { field: "stages.1.params.entity_types", message: "Choose at least one entity type." },
        ]),
      },
    });
    renderApp("/workflows/new");
    const user = userEvent.setup();
    await user.type(await screen.findByRole("textbox", { name: "Name" }), "Broken");
    await user.click(screen.getByRole("button", { name: "Save workflow" }));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText(/Stage 2 \(servers\), entity_types:/)).toBeInTheDocument();
    expect(within(alert).getByText(/Choose at least one entity type\./)).toBeInTheDocument();
  });

  it("saves a change as a new version and starts a run in an investigation", async () => {
    let saved = workflow();
    const { calls } = mockApi({
      ...handlers(),
      [`GET /workflows/${WORKFLOW_ID}`]: () => ({ body: saved }),
      [`PATCH /workflows/${WORKFLOW_ID}`]: (request) => {
        const definition = (request.body as { definition: WorkflowDetailOut["definition"] }).definition;
        saved = workflow({ current_version: 3, definition });
        return { body: saved };
      },
      [`POST /workflows/${WORKFLOW_ID}/runs`]: { status: 201, body: run({ status: "queued", steps: [] }) },
      [`GET /workflows/runs/${RUN_ID}`]: { body: run({ status: "queued", steps: [] }) },
    });
    renderApp(`/workflows/${WORKFLOW_ID}`);
    const user = userEvent.setup();
    expect(await screen.findByText("Added a note")).toBeInTheDocument();
    // Running uses a saved version: an unsaved change hides the form.
    await user.click(screen.getByRole("button", { name: "Stage 4: summary, Write a note" }));
    const heading = screen.getByRole("textbox", { name: "Heading" });
    await user.clear(heading);
    await user.type(heading, "Sweep results");
    expect(screen.getByText("Save the changes first; a run uses a saved version.")).toBeInTheDocument();
    await user.type(screen.getByRole("textbox", { name: /What changed/ }), "New heading");
    await user.click(screen.getByRole("button", { name: "Save as a new version" }));
    await waitFor(() => expect(calls.some((call) => call.method === "PATCH")).toBe(true));
    const patch = calls.find((call) => call.method === "PATCH")?.body as { note: string; definition: { stages: Array<{ params: unknown }> } };
    expect(patch.note).toBe("New heading");
    expect(patch.definition.stages[3]?.params).toEqual({ heading: "Sweep results" });

    await user.selectOptions(await screen.findByRole("combobox", { name: "Investigation" }), CASE_ID);
    await user.type(screen.getByRole("textbox", { name: /Indicators/ }), "example.com, example.org");
    await user.click(screen.getByRole("button", { name: /Run version/ }));
    await waitFor(() => expect(calls.some((call) => call.path === `/workflows/${WORKFLOW_ID}/runs`)).toBe(true));
    expect(calls.find((call) => call.path === `/workflows/${WORKFLOW_ID}/runs`)?.body).toEqual({
      investigation_id: CASE_ID,
      inputs: [{ input: "example.com" }, { input: "example.org" }],
    });
    expect(await screen.findByText("The worker is carrying out this run")).toBeInTheDocument();
  });

  it("is read-only without workflows:manage", async () => {
    mockApi({
      ...handlers(),
      ...shellHandlers(authState({ permissions: ["cases:read", "evidence:read"] })),
      [`GET /workflows/${WORKFLOW_ID}`]: { body: workflow() },
    });
    renderApp(`/workflows/${WORKFLOW_ID}`);
    expect(await screen.findByRole("heading", { name: "Domain sweep" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save as a new version" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add stage" })).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Start a run" })).not.toBeInTheDocument();
  });

  it("shows every attempt of a failed run and retries it", async () => {
    const { calls } = mockApi({
      ...handlers(),
      [`GET /workflows/runs/${RUN_ID}`]: { body: run() },
      [`POST /workflows/runs/${RUN_ID}/retry`]: { body: run({ status: "running" }) },
    });
    renderApp(`/workflows/runs/${RUN_ID}`);
    expect(await screen.findByText("All 2 lookups failed. Trying again (attempt 2).")).toBeInTheDocument();
    // The diagram shows the latest attempt of each stage.
    expect(screen.getByText("Failed · attempt 2")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getAllByRole("button", { name: "Details" })[1]!);
    expect(screen.getByText("ns1.example.net")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry the failed stage" }));
    await waitFor(() => expect(calls.some((call) => call.path === `/workflows/runs/${RUN_ID}/retry`)).toBe(true));
  });
});
