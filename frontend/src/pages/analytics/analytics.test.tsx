import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { GraphMeasuresOut, OverviewOut } from "@/api/types";
import { CASE_ID, NOW, caseOut } from "@/test/cases";
import { shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const overview: OverviewOut = {
  since: "2026-11-20T00:00:00Z",
  until: NOW,
  days: [
    { day: "2026-11-26", lookups_completed: 3, lookups_failed: 1, evidence: 3, alerts: 0, workflow_runs: 1 },
    { day: "2026-11-27", lookups_completed: 5, lookups_failed: 0, evidence: 4, alerts: 2, workflow_runs: 0 },
  ],
  providers: [
    { provider_id: "dns", lookups: 9, completed: 8, failed: 1, other: 0, failure_rate: 0.111, median_seconds: 0.42, evidence: 7 },
  ],
  observation_kinds: [{ key: "dns.records", count: 7 }],
  entity_types: [{ key: "domain", count: 7 }],
  case_statuses: [{ key: "running", count: 2 }],
  alert_severities: [{ key: "medium", count: 2 }],
  workflow_statuses: [{ key: "completed", count: 1 }],
  simulated_evidence: 0,
  notes: ["Counts cover the investigations you may see."],
};

const measures: GraphMeasuresOut = {
  investigation_id: CASE_ID,
  depth: 2,
  nodes: 3,
  edges: 2,
  components: 1,
  largest_component: 3,
  density: 0.667,
  isolated: 0,
  top_degree: [
    { entity_id: "e1", type: "domain", label: "example.com", degree: 2, degree_centrality: 1, betweenness: 1 },
  ],
  top_betweenness: [
    { entity_id: "e1", type: "domain", label: "example.com", degree: 2, degree_centrality: 1, betweenness: 1 },
  ],
  edge_status: [{ key: "observed", count: 2 }],
  relation_types: [{ key: "resolves_to", count: 2 }],
  notes: ["Centrality describes the collected data, not importance."],
};

function handlers() {
  return {
    ...shellHandlers(),
    "GET /analytics/overview": { body: overview },
    "GET /analytics/shared-entities": {
      body: {
        items: [
          {
            entity_id: "e1",
            type: "domain",
            label: "example.com",
            cases: [
              { id: CASE_ID, title: "First case" },
              { id: "c2", title: "Second case" },
            ],
          },
        ],
        note: "Entities observed in more than one investigation you may see.",
      },
    },
    "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 100 } },
    [`GET /analytics/cases/${CASE_ID}/graph`]: { body: measures },
  };
}

describe("analytics", () => {
  it("shows the period's figures, with a table view of the chart", async () => {
    const { calls } = mockApi(handlers());
    renderApp("/analytics");
    expect(await screen.findByText("Lookups finished")).toBeInTheDocument();
    expect(screen.getByText("Lookups finished").parentElement).toHaveTextContent("9");
    expect(screen.getByRole("row", { name: /^dns/ })).toHaveTextContent("11%0.42 s7");
    expect(screen.getByRole("link", { name: "Second case" })).toHaveAttribute("href", "/investigations/c2");

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Show as table" }));
    const row = screen.getByRole("row", { name: /2026-11-26/ });
    expect(within(row).getAllByRole("cell").map((cell) => cell.textContent)).toEqual(["2026-11-26", "3", "1", "3", "0", "1"]);

    await user.selectOptions(screen.getByRole("combobox", { name: "Period" }), "7");
    await waitFor(() =>
      expect(calls.some((call) => call.path === "/analytics/overview" && call.url.searchParams.get("days") === "7")).toBe(true),
    );
  });

  it("measures a chosen investigation's graph", async () => {
    mockApi(handlers());
    renderApp("/analytics");
    const user = userEvent.setup();
    await screen.findByRole("option", { name: new RegExp(caseOut().title) });
    await user.selectOptions(screen.getByRole("combobox", { name: "Investigation" }), CASE_ID);
    expect(await screen.findByText("Most connected")).toBeInTheDocument();
    expect(screen.getByText("0.667")).toBeInTheDocument();
    expect(screen.getByText("Centrality describes the collected data, not importance.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open the graph" })).toHaveAttribute("href", `/investigations/${CASE_ID}/graph`);
  });
});
