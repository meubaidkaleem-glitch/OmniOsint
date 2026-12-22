import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { GraphEdgeOut, GraphNodeOut, InventoryOut, TopologyOut } from "@/api/types";
import { topologyElements } from "@/components/graph/TopologyCanvas";
import { NOW } from "@/test/cases";
import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

// jsdom has no canvas: Cytoscape is replaced by a recorder of what it was given.
const drawn = vi.hoisted(() => ({
  elements: [] as Array<{ data: Record<string, unknown> }>,
  handlers: {} as Record<string, (event: unknown) => void>,
}));
vi.mock("cytoscape", () => {
  const factory = (options: { elements: Array<{ data: Record<string, unknown> }> }) => {
    drawn.elements = options.elements;
    return {
      on: (event: string, selectorOrHandler: unknown, handler?: (event: unknown) => void) => {
        drawn.handlers[typeof selectorOrHandler === "string" ? `${event} ${selectorOrHandler}` : event] =
          handler ?? (selectorOrHandler as (event: unknown) => void);
      },
      destroy: () => undefined,
      zoom: () => 1,
      center: () => undefined,
    };
  };
  return { default: factory };
});

const SCOPE = "00000000-0000-7000-8000-0000000000a1";
const INTERNAL = `internal:scope:${SCOPE}`;
const ROUTER = "00000000-0000-7000-8000-00000000f001";
const HOST = "00000000-0000-7000-8000-00000000f002";
const PUBLIC = "00000000-0000-7000-8000-00000000f003";
const LINK = "00000000-0000-7000-8000-00000000f101";

function node(id: string, type: string, label: string, key: string): GraphNodeOut {
  return {
    id,
    type,
    type_label: type,
    key,
    label,
    simulated: false,
    seed: true,
    depth: 0,
    first_seen: NOW,
    last_seen: NOW,
    aliases: [],
    degree: 1,
  };
}

function edge(): GraphEdgeOut {
  return {
    id: LINK,
    relationship_ids: [LINK],
    source: ROUTER,
    target: HOST,
    type: "has_address",
    label: "has the address",
    inverse_label: "is an address of",
    description: null,
    status: "observed",
    status_label: "Observed",
    confirmed: false,
    reason: "Reported by one source.",
    basis: "evidence",
    inferred: false,
    evidence_count: 1,
    sources: ["snmp"],
    independent_sources: 1,
    first_seen: NOW,
    last_seen: NOW,
    simulated: false,
    evidence_ids: ["ev1"],
    decision: null,
  };
}

function topology(): TopologyOut {
  return {
    graph: {
      nodes: [
        node(ROUTER, "router", "lab-r1", `mac:02:77:00:00:00:02@scope:${SCOPE}`),
        node(HOST, "ip_address", "10.77.0.2", `10.77.0.2@scope:${SCOPE}`),
        node(PUBLIC, "ip_address", "8.8.8.8", "8.8.8.8"),
      ],
      edges: [edge()],
      stats: {
        nodes: 3,
        edges: 1,
        node_types: { router: 1, ip_address: 2 },
        edge_statuses: { observed: 1 },
        relation_types: { has_address: 1 },
        components: 2,
        simulated_nodes: 0,
      },
      truncated: false,
      notes: [],
      filters: {
        entity_types: [],
        relation_types: ["has_address"],
        statuses: ["observed", "supported", "verified"],
        include_rejected: false,
        include_derived: false,
        min_independent_sources: 0,
      },
    },
    zones: [
      { id: "internet", kind: "internet", context: null, label: "Public Internet", nodes: 1 },
      { id: INTERNAL, kind: "internal", context: `scope:${SCOPE}`, label: "Internal network: Lab", nodes: 2 },
    ],
    node_zones: { [ROUTER]: INTERNAL, [HOST]: INTERNAL, [PUBLIC]: "internet" },
  };
}

function inventory(): InventoryOut {
  return {
    scope_id: SCOPE,
    context: `scope:${SCOPE}`,
    name: "Lab",
    devices: [
      {
        entity_id: ROUTER,
        type: "router",
        key: `mac:02:77:00:00:00:02@scope:${SCOPE}`,
        label: "lab-r1",
        first_seen: NOW,
        last_seen: NOW,
        sources: ["snmp"],
        evidence: 2,
        simulated: false,
        addresses: ["10.77.0.2", "10.77.1.1"],
        type_basis: "advertised capabilities",
        description: "OmniOSINT test lab router",
      },
    ],
    hosts: [
      {
        entity_id: HOST,
        type: "ip_address",
        key: `10.77.0.2@scope:${SCOPE}`,
        label: "10.77.0.2",
        first_seen: NOW,
        last_seen: NOW,
        sources: ["nmap"],
        evidence: 1,
        simulated: false,
        mac: "02:77:00:00:00:02",
        open_ports: [22, 80],
        public: false,
        ports_as_of: NOW,
      },
    ],
    segments: [],
    scans: [],
    truncated: false,
    notes: [],
  };
}

function handlers() {
  return {
    ...shellHandlers(authState()),
    "GET /topology/networks": {
      body: {
        items: [
          {
            scope_id: SCOPE,
            context: `scope:${SCOPE}`,
            name: "Lab",
            mode: "authorized_discovery",
            evidence: 9,
            devices: 2,
            hosts: 3,
            last_seen: NOW,
          },
        ],
        formats: { lldpd_json: "lldpd JSON" },
      },
    },
    "GET /scopes": { body: { items: [] } },
    "GET /investigations": { body: { items: [], total: 0, offset: 0, limit: 50 } },
    [`GET /topology/networks/${SCOPE}`]: { body: topology() },
    [`GET /topology/networks/${SCOPE}/inventory`]: { body: inventory() },
  };
}

describe("network topology", () => {
  beforeEach(() => {
    drawn.elements = [];
    drawn.handlers = {};
  });

  it("puts each node in its zone", () => {
    const elements = topologyElements(topology());
    const parents = Object.fromEntries(
      elements.filter((item) => item.group === "nodes").map((item) => [item.data.id, (item.data as Record<string, unknown>).parent]),
    );
    expect(parents[ROUTER]).toBe(`zone:${INTERNAL}`);
    expect(parents[PUBLIC]).toBe("zone:internet");
    expect(parents["zone:internet"]).toBeUndefined();
  });

  it("draws a network's zones and lists its links", async () => {
    mockApi(handlers());
    renderApp(`/network-topology?network=${SCOPE}`);
    await screen.findByTestId("topology-canvas");
    expect(screen.getByText("Public Internet: 1")).toBeInTheDocument();
    expect(screen.getByText("Internal network: Lab: 2")).toBeInTheDocument();
    const ids = drawn.elements.map((item) => item.data.id);
    expect(ids).toContain(`zone:${INTERNAL}`);
    const links = screen.getByRole("table");
    expect(within(links).getByText("has the address")).toBeInTheDocument();
    expect(within(links).getByText("Observed")).toBeInTheDocument();

    drawn.handlers["tap node"]?.({ target: { id: () => ROUTER } });
    expect(await screen.findByRole("link", { name: "Open in the relationship graph" })).toHaveAttribute(
      "href",
      `/graph?entity=${ROUTER}`,
    );
  });

  it("shows the inventory with the latest scan's ports", async () => {
    const user = userEvent.setup();
    mockApi(handlers());
    renderApp(`/network-topology?network=${SCOPE}`);
    await user.click(await screen.findByRole("button", { name: "Inventory" }));
    expect(await screen.findByText("lab-r1")).toBeInTheDocument();
    expect(screen.getByText("10.77.0.2, 10.77.1.1")).toBeInTheDocument();
    expect(screen.getByText("22, 80")).toBeInTheDocument();
    expect(screen.getByText("from advertised capabilities")).toBeInTheDocument();
  });

  it("imports a file as binary and shows the warnings", async () => {
    const user = userEvent.setup();
    const { calls } = mockApi({
      ...handlers(),
      [`POST /topology/networks/${SCOPE}/imports`]: {
        status: 201,
        body: {
          sha256: "a".repeat(64),
          format: "cisco_cdp",
          evidence_count: 3,
          entity_count: 3,
          devices: 3,
          hosts: 0,
          neighbours: 2,
          warnings: ["Read from Cisco's documented output layout; not checked against a live device."],
        },
      },
    });
    renderApp(`/network-topology?network=${SCOPE}&tab=import`);
    const file = new File(["core-sw1#show cdp neighbors detail"], "cdp.txt", { type: "text/plain" });
    await user.upload(await screen.findByLabelText("Network data file"), file);
    await user.type(screen.getByLabelText(/Device the table came from/), "core-sw1");
    await user.click(screen.getByRole("button", { name: "Import file" }));
    expect(await screen.findByText(/not checked against a live device/)).toBeInTheDocument();
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    const sent = calls.find((call) => call.method === "POST")!;
    expect(sent.headers["Content-Type"]).toBe("application/octet-stream");
    expect(sent.url.searchParams.get("device_name")).toBe("core-sw1");
    expect(sent.url.searchParams.get("file_name")).toBe("cdp.txt");
  });
});
