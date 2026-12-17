import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { CaseDetailOut, CaseEvidenceDetailOut, CaseOut, FindingOut, ResultRowOut } from "@/api/types";
import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const NOW = "2026-11-27T10:00:00Z";
const CASE_ID = "00000000-0000-7000-8000-0000000000c1";
const EVIDENCE_ID = "00000000-0000-7000-8000-0000000000e1";

function caseOut(overrides: Partial<CaseOut> = {}): CaseOut {
  return {
    id: CASE_ID,
    case_ref: "CASE-2026-0001",
    title: "Phishing kit infrastructure",
    description: "Background",
    objective: "Map the hosting.",
    status: "running",
    status_changed_at: NOW,
    tags: ["phishing"],
    assignee: null,
    created_by: null,
    duplicated_from_id: null,
    created_at: NOW,
    updated_at: NOW,
    archived_at: null,
    deleted_at: null,
    purge_after: null,
    role: "owner",
    ...overrides,
  };
}

function detail(overrides: Partial<CaseDetailOut> = {}, investigation: Partial<CaseOut> = {}): CaseDetailOut {
  return {
    investigation: caseOut(investigation),
    counts: {
      indicators: 1,
      members: 1,
      scopes: 0,
      requests: 1,
      failed_jobs: 0,
      running_jobs: 0,
      evidence: 3,
      simulated_evidence: 3,
      findings: 0,
      notes: 0,
    },
    members: [
      { user_id: "u1", username: "admin", display_name: "Morgan Admin", role: "owner", added_at: NOW, is_assignee: false },
    ],
    scopes: [],
    indicators: [
      {
        id: "i1",
        input_text: "example.org",
        type: "domain",
        label: "Domain",
        value: "example.org",
        display: "example.org",
        entity_id: null,
        readings: [],
        note: null,
        created_by: null,
        created_at: NOW,
      },
    ],
    can_edit: true,
    can_manage: true,
    writable: true,
    collectable: true,
    next_statuses: ["awaiting_review", "completed", "paused"],
    ...overrides,
  };
}

function resultRow(): ResultRowOut {
  return {
    evidence: {
      id: EVIDENCE_ID,
      investigation_id: CASE_ID,
      entity_id: "en1",
      source_id: "simulated",
      provider_id: "simulated",
      job_id: null,
      collection_result_id: null,
      observation_kind: "simulated.attribute",
      source_url: null,
      provider_object_id: "sim-1",
      collected_at: NOW,
      observed_at: null,
      normalized: { attributes: { label: "Simulated attribute" } },
      raw_sha256: null,
      raw_pointer: null,
      content_hash: "a".repeat(64),
      verification_status: "unverified",
      is_redacted: false,
      is_simulated: true,
      transformation_history: [],
      created_at: NOW,
    },
    entity: {
      id: "en1",
      type: "domain",
      label: "Domain",
      canonical_key: "example.org",
      display_name: "example.org",
      attributes: {},
      first_observed_at: NOW,
      last_observed_at: NOW,
      is_simulated: false,
      created_at: NOW,
    },
    attached: "collected",
    attached_at: NOW,
    verification: "unverified",
  };
}

const CASE_HANDLERS = {
  [`GET /investigations/${CASE_ID}`]: { body: detail() },
  [`GET /investigations/${CASE_ID}/findings`]: { body: { items: [] } },
};

describe("investigations list", () => {
  it("searches and filters investigations", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 25 } },
    });
    renderApp("/investigations");
    expect(await screen.findByText("Phishing kit infrastructure")).toBeInTheDocument();
    expect(screen.getByText("CASE-2026-0001")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Search investigations"), "phish");
    await userEvent.click(screen.getByRole("button", { name: "Completed" }));
    await waitFor(() => {
      const last = calls.filter((call) => call.path === "/investigations").at(-1);
      expect(last?.url.searchParams.get("q")).toBe("phish");
      expect(last?.url.searchParams.getAll("status")).toEqual(["completed"]);
    });
  });

  it("creates an investigation and opens it", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      "GET /investigations": { body: { items: [], total: 0, offset: 0, limit: 25 } },
      "POST /investigations": { status: 201, body: detail() },
    });
    const { router } = renderApp("/investigations");
    await userEvent.click(await screen.findByRole("button", { name: /New investigation/ }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Title"), "Phishing kit infrastructure");
    await userEvent.type(within(dialog).getByLabelText(/Tags/), "phishing, infra");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create investigation" }));
    await waitFor(() => expect(router.state.location.pathname).toBe(`/investigations/${CASE_ID}`));
    const created = calls.find((call) => call.method === "POST" && call.path === "/investigations");
    expect(created?.body).toMatchObject({ title: "Phishing kit infrastructure", tags: ["phishing", "infra"], status: "draft" });
  });

  it("hides creation from users who may only read", async () => {
    mockApi({
      ...shellHandlers(authState({ permissions: ["cases:read"], user: { roles: ["viewer"] } })),
      "GET /investigations": { body: { items: [], total: 0, offset: 0, limit: 25 } },
    });
    renderApp("/investigations");
    expect(await screen.findByText("No investigations yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /New investigation/ })).not.toBeInTheDocument();
  });
});

describe("investigation workspace", () => {
  it("shows the overview with its ten tabs and adds an indicator", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      [`POST /investigations/${CASE_ID}/indicators`]: {
        status: 201,
        body: { ...detail().indicators[0], id: "i2", value: "192.0.2.10", display: "192.0.2.10" },
      },
    });
    renderApp(`/investigations/${CASE_ID}`);
    expect(await screen.findByText("Map the hosting.", { selector: "p" })).toBeInTheDocument();
    const tabs = screen.getByRole("navigation", { name: "Investigation" });
    expect(within(tabs).getAllByRole("link").map((link) => link.textContent)).toEqual([
      "Overview",
      "Entities",
      "Results",
      "Graph",
      "Timeline",
      "Evidence",
      "Notes",
      "Tasks",
      "Reports",
      "Activity",
    ]);
    expect(
      screen.getByText("All 3 pieces of evidence came from the simulated provider. They are test data and describe nothing real."),
    ).toBeInTheDocument();
    expect(screen.getByText("1 indicator")).toBeInTheDocument();
    expect(screen.getByText("1 collection run")).toBeInTheDocument();
    expect(screen.getByText("0 findings")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Collect/ })).toHaveAttribute("href", `/search?q=example.org&case=${CASE_ID}`);
    await userEvent.type(screen.getByLabelText("New indicator"), "192.0.2.10");
    await userEvent.click(screen.getByRole("button", { name: "Add indicator" }));
    await waitFor(() =>
      expect(calls.find((call) => call.method === "POST" && call.path.endsWith("/indicators"))?.body).toEqual({
        input: "192.0.2.10",
      }),
    );
  });

  it("keeps product observed apart from vulnerability verified", async () => {
    const finding = (overrides: Partial<FindingOut>): FindingOut => ({
      id: "f1",
      title: "Old web server",
      summary: "The banner shows an affected version.",
      severity: "high",
      status: "supported",
      category: null,
      cites_simulated: false,
      created_at: NOW,
      updated_at: NOW,
      created_by: null,
      evidence_ids: [EVIDENCE_ID],
      kind: "product_observed",
      vulnerability: "CVE-2021-44228",
      verified_evidence_ids: [],
      kind_warning: null,
      ...overrides,
    });
    const { calls } = mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      [`GET /investigations/${CASE_ID}/findings`]: {
        body: {
          items: [
            finding({}),
            finding({
              id: "f2",
              title: "Confirmed on the host",
              kind: "vulnerability_verified",
              kind_warning: "No cited evidence is reviewed as verified any more.",
            }),
          ],
        },
      },
      [`POST /investigations/${CASE_ID}/findings`]: { status: 201, body: finding({ id: "f3" }) },
    });
    renderApp(`/investigations/${CASE_ID}`);
    expect(await screen.findByText("Product observed: CVE-2021-44228")).toBeInTheDocument();
    expect(
      screen.getByText("A product or version affected by CVE-2021-44228 was observed; the vulnerability is not verified."),
    ).toBeInTheDocument();
    expect(screen.getByText("Vulnerability verified: CVE-2021-44228")).toBeInTheDocument();
    expect(screen.getByText("No cited evidence is reviewed as verified any more.")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /New finding/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText("Vulnerability")).toBeNull();
    await userEvent.type(within(dialog).getByLabelText("Title"), "Log4j in the SBOM");
    await userEvent.type(within(dialog).getByLabelText("Summary"), "The SBOM lists an affected log4j-core.");
    await userEvent.selectOptions(within(dialog).getByLabelText("Kind"), "product_observed");
    expect(within(dialog).getByText(/The vulnerability itself is not confirmed/)).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText("Vulnerability"), "CVE-2021-44228");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save finding" }));
    await waitFor(() =>
      expect(
        calls.find((call) => call.method === "POST" && call.path === `/investigations/${CASE_ID}/findings`)?.body,
      ).toMatchObject({ kind: "product_observed", vulnerability: "CVE-2021-44228" }),
    );
  });

  it("is read-only when archived", async () => {
    mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      [`GET /investigations/${CASE_ID}`]: {
        body: detail({ can_edit: false, writable: false, collectable: false, next_statuses: [] }, { status: "archived" }),
      },
    });
    renderApp(`/investigations/${CASE_ID}`);
    expect(await screen.findByText("This investigation is archived")).toBeInTheDocument();
    expect(screen.queryByLabelText("New indicator")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reopen" })).toBeInTheDocument();
  });

  it("marks the graph and reports tabs as planned", async () => {
    mockApi({ ...shellHandlers(), ...CASE_HANDLERS });
    renderApp(`/investigations/${CASE_ID}/graph`);
    expect(await screen.findByText(/Graph: Planned/)).toBeInTheDocument();
    expect(screen.getByText(/Delivered in Phase 7/)).toBeInTheDocument();
  });

  it("lists results and filters them", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      [`GET /investigations/${CASE_ID}/evidence`]: {
        body: {
          items: [resultRow()],
          total: 1,
          offset: 0,
          limit: 25,
          facets: { kinds: ["simulated.attribute"], sources: ["simulated"], entity_types: ["domain"] },
        },
      },
    });
    renderApp(`/investigations/${CASE_ID}/results`);
    expect(await screen.findByRole("link", { name: "simulated.attribute" })).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Observation"), "simulated.attribute");
    await waitFor(() =>
      expect(calls.filter((call) => call.path.endsWith("/evidence")).at(-1)?.url.searchParams.get("kind")).toBe(
        "simulated.attribute",
      ),
    );
    await userEvent.click(screen.getByRole("button", { name: "Cards" }));
    expect(screen.getByText("label: Simulated attribute")).toBeInTheDocument();
  });

  it("shows evidence with its verification, and simulated evidence cannot be reviewed", async () => {
    const evidence: CaseEvidenceDetailOut = {
      evidence: resultRow().evidence,
      entity: resultRow().entity,
      source: null,
      integrity: { content_hash_valid: true, raw_available: false, raw_hash_valid: null, detail: "No raw response." },
      attached: "collected",
      attached_at: NOW,
      verification: { status: "unverified", reviewed_at: null, reviewer: null },
      reviews: [],
      findings: [],
      notes: [],
    };
    mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      [`GET /investigations/${CASE_ID}/evidence/${EVIDENCE_ID}`]: { body: evidence },
    });
    renderApp(`/investigations/${CASE_ID}/evidence/${EVIDENCE_ID}`);
    expect(await screen.findByText("Simulated evidence")).toBeInTheDocument();
    expect(screen.getByText("Collected for this case")).toBeInTheDocument();
    expect(screen.getByText("Simulated evidence cannot be reviewed: it describes nothing real.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Record" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Detach" })).not.toBeInTheDocument();
  });
});

describe("collecting for an investigation", () => {
  it("preselects the investigation from the link and sends it with the plan", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      ...CASE_HANDLERS,
      "GET /search/history": { body: { items: [] } },
      "GET /search/saved": { body: { items: [] } },
      "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 200 } },
      "POST /search/classify": {
        body: {
          input: "example.org",
          status: "recognized",
          message: "Recognised as a domain.",
          candidates: [
            {
              type: "domain",
              label: "Domain",
              value: "example.org",
              display: "example.org",
              rank: "strong",
              reason: "A registrable domain name.",
              notes: [],
              details: {},
              entity_type: "domain",
              modules: ["domain"],
            },
          ],
          mentions: [],
          refanged: false,
          hints: [],
        },
      },
      "POST /collection/plan": {
        body: {
          indicator: { type: "domain", label: "Domain", value: "example.org", display: "example.org", entity_type: "domain" },
          mode: "passive",
          strategy: "free_first",
          providers: null,
          scope: null,
          force_refresh: false,
          modules: [],
          steps: [],
          summary: { ready: 0 },
          warnings: [],
        },
      },
    });
    renderApp(`/search?q=example.org&case=${CASE_ID}`);
    expect(await screen.findByText("Recognised as a domain.")).toBeInTheDocument();
    await waitFor(() =>
      expect(calls.find((call) => call.path === "/collection/plan")?.body).toMatchObject({ investigation_id: CASE_ID }),
    );
    expect(screen.getByLabelText("Investigation")).toHaveValue(CASE_ID);
  });
});
