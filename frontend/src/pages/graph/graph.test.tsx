import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { GraphEdgeOut, GraphNodeOut, GraphOut, RelationshipDetailOut } from "@/api/types";
import { readPalette, toElements, toSvg } from "@/lib/graph";
import { CASE_ID, NOW, detail } from "@/test/cases";
import { ADMIN_PERMISSIONS, authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

// jsdom has no canvas: Cytoscape is replaced by a recorder of what it was given.
const drawn = vi.hoisted(() => ({ elements: [] as Array<{ data: Record<string, unknown> }>, handlers: {} as Record<string, (event: unknown) => void> }));
vi.mock("cytoscape", () => {
  const collection = { removeClass: () => collection, addClass: () => collection, forEach: () => undefined, unselect: () => collection };
  const factory = (options: { elements: Array<{ data: Record<string, unknown> }> }) => {
    drawn.elements = options.elements;
    const instance = {
      on: (event: string, selectorOrHandler: unknown, handler?: (event: unknown) => void) => {
        drawn.handlers[typeof selectorOrHandler === "string" ? `${event} ${selectorOrHandler}` : event] =
          handler ?? (selectorOrHandler as (event: unknown) => void);
      },
      destroy: () => undefined,
      png: () => "data:image/png;base64,AAAA",
      nodes: () => ({ ...collection, length: 0 }),
      elements: () => collection,
      fit: () => undefined,
      zoom: () => 1,
      center: () => undefined,
      layout: () => ({ run: () => undefined }),
      getElementById: () => ({ nonempty: () => false }),
    };
    return instance;
  };
  return { default: factory };
});

const DOMAIN = "00000000-0000-7000-8000-00000000d001";
const ADDRESS = "00000000-0000-7000-8000-00000000d002";
const PHONE = "00000000-0000-7000-8000-00000000d003";
const CARRIER = "00000000-0000-7000-8000-00000000d004";
const RESOLVES = "00000000-0000-7000-8000-00000000e001";
const RANGE = "00000000-0000-7000-8000-00000000e002";

function node(id: string, type: string, label: string, overrides: Partial<GraphNodeOut> = {}): GraphNodeOut {
  return {
    id,
    type,
    type_label: type,
    key: label,
    label,
    simulated: false,
    seed: false,
    depth: 1,
    first_seen: NOW,
    last_seen: NOW,
    aliases: [],
    degree: 1,
    ...overrides,
  };
}

function edge(id: string, source: string, target: string, overrides: Partial<GraphEdgeOut> = {}): GraphEdgeOut {
  return {
    id,
    relationship_ids: [id],
    source,
    target,
    type: "resolves_to",
    label: "resolves to",
    inverse_label: "is resolved from",
    description: null,
    status: "supported",
    status_label: "Supported by independent sources",
    confirmed: false,
    reason: "Reported by 2 independent sources.",
    basis: "evidence",
    inferred: false,
    evidence_count: 2,
    sources: ["dns", "passive"],
    independent_sources: 2,
    first_seen: NOW,
    last_seen: NOW,
    simulated: false,
    evidence_ids: ["ev1", "ev2"],
    decision: null,
    ...overrides,
  };
}

function graph(): GraphOut {
  return {
    nodes: [
      node(DOMAIN, "domain", "example.com", { seed: true, depth: 0 }),
      node(ADDRESS, "ip", "192.0.2.1"),
      node(PHONE, "phone", "+44 7400 123456", { seed: true, depth: 0 }),
      node(CARRIER, "organization", "Carrier Ltd"),
    ],
    edges: [
      edge(RESOLVES, DOMAIN, ADDRESS),
      edge(RANGE, PHONE, CARRIER, {
        type: "number_range_holder",
        label: "number range held by",
        status: "candidate",
        status_label: "Candidate",
        reason: "A provider's inference, not an observation.",
        inferred: true,
        sources: ["phone"],
        independent_sources: 1,
        evidence_count: 1,
      }),
    ],
    stats: {
      nodes: 4,
      edges: 2,
      node_types: { domain: 1, ip: 1, phone: 1, organization: 1 },
      edge_statuses: { supported: 1, candidate: 1 },
      relation_types: { resolves_to: 1, number_range_holder: 1 },
      components: 2,
      simulated_nodes: 0,
    },
    truncated: false,
    notes: [],
    filters: {
      entity_types: [],
      relation_types: [],
      statuses: [],
      include_rejected: false,
      include_derived: true,
      min_independent_sources: 0,
    },
  };
}

function relationshipDetail(): RelationshipDetailOut {
  return {
    edge: edge(RESOLVES, DOMAIN, ADDRESS),
    source: { id: DOMAIN, type: "domain", label: "example.com", simulated: false },
    target: { id: ADDRESS, type: "ip", label: "192.0.2.1", simulated: false },
    evidence: [
      {
        id: "ev1",
        kind: "dns.a",
        source_id: "dns",
        entity_id: DOMAIN,
        observed_at: NOW,
        collected_at: NOW,
        source_url: null,
        simulated: false,
        verification: "verified",
      },
    ],
    assertions: [],
    reviews: [],
    confidence: {
      computed: [
        {
          dimension: "freshness",
          label: "Freshness",
          value: "high",
          rationale: "Last seen today.",
          method: "computed",
          assessed_by: null,
          assessed_at: null,
        },
      ],
      analyst: [],
    },
  };
}

const PERMISSIONS = [...ADMIN_PERMISSIONS, "entities:resolve"];

function handlers() {
  return {
    ...shellHandlers(authState({ permissions: PERMISSIONS })),
    [`GET /investigations/${CASE_ID}`]: { body: detail() },
    [`GET /graph/investigations/${CASE_ID}`]: { body: graph() },
    [`GET /graph/investigations/${CASE_ID}/candidates`]: { body: { items: [], can_resolve: true } },
    [`GET /graph/investigations/${CASE_ID}/snapshots`]: { body: { items: [] } },
    [`GET /graph/investigations/${CASE_ID}/relationships/${RESOLVES}`]: { body: relationshipDetail() },
    "GET /graph/relation-types": {
      body: {
        items: [
          { name: "associated_with", label: "associated with", inverse: "associated with", inferred: false, analyst: true, structural: false, description: null },
        ],
        statuses: {},
      },
    },
  };
}

describe("relationship graph", () => {
  beforeEach(() => {
    drawn.elements = [];
    drawn.handlers = {};
  });

  it("draws an investigation's mixed entities with each edge's status", async () => {
    const { calls } = mockApi(handlers());
    renderApp(`/investigations/${CASE_ID}/graph`);
    expect(await screen.findByTestId("graph-canvas")).toBeInTheDocument();
    const types = drawn.elements.filter((item) => !item.data.source).map((item) => item.data.type);
    expect(types).toEqual(["domain", "ip", "phone", "organization"]);
    const statuses = drawn.elements.filter((item) => item.data.source).map((item) => item.data.status);
    expect(statuses).toEqual(["supported", "candidate"]);
    expect(screen.getByText("4 entities, 2 relationships, 2 groups")).toBeInTheDocument();
    const request = calls.find((call) => call.path === `/graph/investigations/${CASE_ID}`);
    expect(request?.url.searchParams.get("scope")).toBe("case");
    expect(request?.url.searchParams.get("depth")).toBe("1");
  });

  it("lists relationships in a table and shows an edge's provenance", async () => {
    mockApi(handlers());
    renderApp(`/investigations/${CASE_ID}/graph`);
    await userEvent.click(await screen.findByRole("button", { name: "Table view" }));
    const table = screen.getByRole("table");
    expect(within(table).getByText("Candidate")).toBeInTheDocument();
    await userEvent.click(within(table).getByRole("button", { name: "resolves to" }));
    expect(await screen.findByText("Reported by 2 independent sources.")).toBeInTheDocument();
    expect(screen.getByText("Not confirmed")).toBeInTheDocument();
    expect(await screen.findByText("Last seen today.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "dns · dns.a" })).toHaveAttribute(
      "href",
      `/investigations/${CASE_ID}/evidence/ev1`,
    );
    expect(screen.getByRole("button", { name: "Record decision" })).toBeDisabled();
  });

  it("records a decision citing evidence", async () => {
    const { calls } = mockApi({
      ...handlers(),
      [`POST /graph/investigations/${CASE_ID}/relationships/${RESOLVES}/reviews`]: { status: 201, body: {} },
    });
    renderApp(`/investigations/${CASE_ID}/graph`);
    await screen.findByTestId("graph-canvas");
    drawn.handlers["tap edge"]!({ target: { id: () => RESOLVES } });
    await userEvent.selectOptions(await screen.findByLabelText("Decision"), "verified");
    await userEvent.click(screen.getByRole("checkbox", { name: /dns · dns.a/ }));
    await userEvent.type(screen.getAllByLabelText("Rationale")[0]!, "Both records checked.");
    await userEvent.click(screen.getByRole("button", { name: "Record decision" }));
    await waitFor(() => {
      const post = calls.find((call) => call.method === "POST");
      expect(post?.body).toEqual({ decision: "verified", rationale: "Both records checked.", evidence_ids: ["ev1"] });
    });
  });

  it("asserts a relationship as an analyst's hypothesis", async () => {
    const { calls } = mockApi({
      ...handlers(),
      [`POST /graph/investigations/${CASE_ID}/relationships`]: { status: 201, body: { id: "r9", status: "candidate" } },
    });
    renderApp(`/investigations/${CASE_ID}/graph`);
    await userEvent.click(await screen.findByRole("button", { name: "Assert relationship" }));
    expect(screen.getByText(/drawn as a candidate/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("From"), DOMAIN);
    await userEvent.selectOptions(screen.getByLabelText("To"), PHONE);
    await userEvent.type(screen.getByLabelText("Why you think so"), "Listed on the contact page.");
    await userEvent.click(screen.getByRole("button", { name: "Add assertion" }));
    await waitFor(() => {
      const post = calls.find((call) => call.method === "POST");
      expect(post?.body).toEqual({
        source_entity_id: DOMAIN,
        target_entity_id: PHONE,
        type: "associated_with",
        note: "Listed on the contact page.",
      });
    });
  });

  it("finds paths between two entities", async () => {
    const { calls } = mockApi({
      ...handlers(),
      "GET /graph/paths": { body: { paths: [[DOMAIN, RESOLVES, ADDRESS]], graph: graph(), explored: 2, limited: false } },
    });
    renderApp(`/investigations/${CASE_ID}/graph`);
    await screen.findByTestId("graph-canvas");
    drawn.handlers["tap node"]!({ target: { id: () => DOMAIN } });
    await userEvent.click(await screen.findByRole("button", { name: "Paths from here" }));
    drawn.handlers["tap node"]!({ target: { id: () => ADDRESS } });
    await userEvent.click(await screen.findByRole("button", { name: "Paths to here" }));
    expect(await screen.findByRole("button", { name: "Path 1: 1 step" })).toBeInTheDocument();
    const request = calls.find((call) => call.path === "/graph/paths");
    expect(request?.url.searchParams.get("from")).toBe(DOMAIN);
    expect(request?.url.searchParams.get("to")).toBe(ADDRESS);
    expect(request?.url.searchParams.get("investigation")).toBe(CASE_ID);
  });

  it("filters by status and repeats list parameters", async () => {
    const { calls } = mockApi(handlers());
    renderApp(`/investigations/${CASE_ID}/graph`);
    await screen.findByTestId("graph-canvas");
    await userEvent.selectOptions(screen.getByLabelText("Status"), "verified,supported");
    await waitFor(() => {
      const last = calls.filter((call) => call.path === `/graph/investigations/${CASE_ID}`).at(-1);
      expect(last?.url.searchParams.getAll("statuses")).toEqual(["verified", "supported"]);
    });
  });

  it("opens an entity's neighbourhood from all visible evidence", async () => {
    const { calls } = mockApi({ ...handlers(), [`GET /graph/entities/${DOMAIN}`]: { body: graph() } });
    renderApp(`/graph?entity=${DOMAIN}`);
    expect(await screen.findByTestId("graph-canvas")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Relationship Graph" })).toBeInTheDocument();
    const request = calls.find((call) => call.path === `/graph/entities/${DOMAIN}`);
    expect(request?.url.searchParams.get("scope")).toBe("visible");
  });
});

describe("graph drawing", () => {
  it("marks simulated nodes and escapes labels in the SVG export", () => {
    const value = graph();
    value.nodes[0] = node(DOMAIN, "domain", "<script>x</script>", { simulated: true });
    const elements = toElements(value);
    expect(elements[0]!.data.label).toBe("[SIM] <script>x</script>");
    const svg = toSvg(
      value,
      { [DOMAIN]: { x: 0, y: 0 }, [ADDRESS]: { x: 100, y: 0 }, [PHONE]: { x: 0, y: 100 }, [CARRIER]: { x: 100, y: 100 } },
      readPalette(),
      "Case & co",
    );
    expect(svg).not.toContain("<script>");
    expect(svg).toContain("&lt;script&gt;");
    expect(svg).toContain("Case &amp; co");
    expect(svg).toContain('stroke-dasharray="8 5"'); // the candidate is dashed
    expect(svg).toContain(">Candidate<");
    expect(svg).toContain(">Supported<");
  });
});
