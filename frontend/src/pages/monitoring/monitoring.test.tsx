import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type {
  AlertDetailOut,
  AlertOut,
  HistoryComparisonOut,
  HistoryTimelineOut,
  MonitoringSettingsOut,
  WatchOut,
} from "@/api/types";
import { CASE_ID, NOW, caseOut, detail } from "@/test/cases";
import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const WATCH_ID = "00000000-0000-7000-8000-0000000000d1";
const ALERT_ID = "00000000-0000-7000-8000-0000000000d2";
const ENTITY_ID = "00000000-0000-7000-8000-0000000000d3";
const EARLIER = "00000000-0000-7000-8000-0000000000e1";
const LATER = "00000000-0000-7000-8000-0000000000e2";

function settings(overrides: Partial<MonitoringSettingsOut> = {}): MonitoringSettingsOut {
  return {
    enabled: true,
    min_interval_minutes: 60,
    max_runs_per_hour: 60,
    notification_detail: "minimal",
    channels: [
      { channel: "webhook", configured: true, detail: "https://hooks.example.net/omniosint" },
      { channel: "email", configured: false, detail: "monitoring.email.smtp_host is not set." },
    ],
    credentials: [
      { name: "monitoring.webhook_secret", description: "Webhook signing secret", configured: false },
    ],
    kinds: { indicator: "An indicator", lookalikes: "Lookalike domains", feed: "A feed" },
    notes: ["Watches run as passive collections."],
    ...overrides,
  };
}

function watch(overrides: Partial<WatchOut> = {}): WatchOut {
  return {
    id: WATCH_ID,
    investigation_id: CASE_ID,
    name: "Brand domain",
    kind: "indicator",
    input_text: "example.com",
    indicator_type: "domain",
    indicator_value: "example.com",
    providers: ["dns"],
    keywords: [],
    interval_minutes: 1440,
    notify: ["webhook"],
    notify_min_severity: "medium",
    enabled: true,
    paused_reason: null,
    next_run_at: NOW,
    last_run_at: NOW,
    runs: 2,
    created_by: null,
    created_at: NOW,
    updated_at: NOW,
    ...overrides,
  };
}

function alert(overrides: Partial<AlertOut> = {}): AlertOut {
  return {
    id: ALERT_ID,
    watch_id: WATCH_ID,
    investigation_id: CASE_ID,
    entity_id: ENTITY_ID,
    provider: "dns",
    kind: "dns.a",
    severity: "medium",
    title: "DNS A records changed for example.com",
    explanation: "dns reported a difference at some time between the two collections.",
    earlier_evidence_id: EARLIER,
    later_evidence_id: LATER,
    earlier_collected_at: NOW,
    later_collected_at: NOW,
    is_simulated: false,
    status: "open",
    status_by: null,
    status_at: null,
    status_note: null,
    suppressed_until: null,
    notifications: [{ channel: "webhook", status: "sent", at: NOW, detail: null }],
    created_at: NOW,
    ...overrides,
  };
}

function alertDetail(): AlertDetailOut {
  const side = { provider: "dns", source_id: "dns", kind: "dns.a", collected_at: NOW, observed_at: null, is_simulated: false, available: true };
  return {
    alert: alert(),
    watch_name: "Brand domain",
    earlier: { ...side, evidence_id: EARLIER },
    later: { ...side, evidence_id: LATER },
    changes: {
      summary: "1 attribute change(s).",
      changes: [{ path: "records[]", change: "added", before: null, after: "203.0.113.7" }],
      context: [{ path: "ttl", change: "changed", before: 300, after: 60 }],
      related_added: [{ type: "ip_address", value: "203.0.113.7", relation: "resolves_to" }],
      related_removed: [],
    },
    note: "It does not show when the change happened, who made it, or why.",
  };
}

function lists(alerts: AlertOut[] = [alert()]) {
  return {
    ...shellHandlers(),
    "GET /monitoring/settings": { body: settings() },
    "GET /monitoring/alerts/summary": { body: { open: { high: 0, medium: alerts.length, low: 0 }, total_open: alerts.length } },
    "GET /monitoring/alerts": { body: { items: alerts, next_cursor: null } },
    "GET /monitoring/watches": { body: { items: [watch()], next_cursor: null } },
    "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 100 } },
  };
}

describe("monitoring", () => {
  it("lists alerts and watches, and filters alerts", async () => {
    const { calls } = mockApi(lists());
    renderApp("/monitoring");
    expect(await screen.findByRole("link", { name: "DNS A records changed for example.com" })).toHaveAttribute(
      "href",
      `/monitoring/alerts/${ALERT_ID}`,
    );
    expect(screen.getByRole("link", { name: "Brand domain" })).toBeInTheDocument();
    // The navigation shows how many alerts are open.
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(await within(nav).findByLabelText("1 open alert")).toBeInTheDocument();

    const user = userEvent.setup();
    await user.selectOptions(screen.getByRole("combobox", { name: "Severity" }), "high");
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.path === "/monitoring/alerts" &&
            call.url.searchParams.getAll("severity").join() === "high" &&
            call.url.searchParams.getAll("status").join() === "open",
        ),
      ).toBe(true),
    );
  });

  it("creates a feed watch with keywords and only configured channels", async () => {
    const { calls } = mockApi({
      ...lists([]),
      "POST /monitoring/watches": { status: 201, body: watch({ kind: "feed" }) },
      [`GET /monitoring/watches/${WATCH_ID}`]: { body: watch({ kind: "feed" }) },
      [`GET /monitoring/watches/${WATCH_ID}/runs`]: { body: { items: [], next_cursor: null } },
    });
    renderApp("/monitoring");
    const user = userEvent.setup();
    expect(await screen.findByText(/Nothing open\. A watch's first run records a baseline/)).toBeInTheDocument();
    await user.selectOptions(await screen.findByRole("combobox", { name: "Investigation" }), CASE_ID);
    await user.selectOptions(screen.getByRole("combobox", { name: "Watch" }), "feed");
    await user.type(screen.getByRole("textbox", { name: "Feed address" }), "https://news.example.com/feed.xml");
    await user.type(screen.getByRole("textbox", { name: /Keywords/ }), "breach, outage");
    expect(screen.getByRole("checkbox", { name: "E-mail (not configured)" })).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: "Webhook" }));
    await user.click(screen.getByRole("button", { name: "Start watching" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    const body = calls.find((call) => call.method === "POST")?.body as Record<string, unknown>;
    expect(body).toMatchObject({
      investigation_id: CASE_ID,
      kind: "feed",
      input: "https://news.example.com/feed.xml",
      name: "https://news.example.com/feed.xml",
      keywords: ["breach", "outage"],
      notify: ["webhook"],
      interval_minutes: 1440,
    });
    expect(await screen.findByRole("heading", { name: "Brand domain" })).toBeInTheDocument();
  });

  it("offers no watch form without collection:run and no credentials without system:manage", async () => {
    mockApi({
      ...lists(),
      ...shellHandlers(authState({ permissions: ["cases:read", "evidence:read"] })),
    });
    renderApp("/monitoring");
    expect(await screen.findByRole("heading", { name: "Notifications" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start watching" })).not.toBeInTheDocument();
    expect(screen.queryByText("Webhook signing secret")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send a test" })).not.toBeInTheDocument();
  });

  it("shows an alert's comparison and records a suppression", async () => {
    const { calls } = mockApi({
      ...lists(),
      [`GET /monitoring/alerts/${ALERT_ID}`]: { body: alertDetail() },
      [`GET /investigations/${CASE_ID}`]: { body: detail() },
      [`POST /monitoring/alerts/${ALERT_ID}/status`]: { body: alert({ status: "suppressed" }) },
    });
    renderApp(`/monitoring/alerts/${ALERT_ID}`);
    expect(await screen.findByRole("heading", { name: "DNS A records changed for example.com" })).toBeInTheDocument();
    const changes = screen.getByRole("list", { name: "Changes" });
    expect(within(changes).getByText("203.0.113.7")).toBeInTheDocument();
    expect(screen.getByText(/value\(s\) that vary between lookups/)).toBeInTheDocument();
    expect(screen.getByText(/who made it, or why/)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Open the record" })[0]).toHaveAttribute("href", `/search/evidence/${EARLIER}`);
    expect(screen.getByRole("link", { name: "Full history of this entity" })).toHaveAttribute("href", `/historical/${ENTITY_ID}`);

    const user = userEvent.setup();
    await user.type(await screen.findByRole("textbox", { name: /Note/ }), "Planned migration");
    await user.click(screen.getByRole("button", { name: "Suppress" }));
    await waitFor(() => expect(calls.some((call) => call.method === "POST")).toBe(true));
    const body = calls.find((call) => call.method === "POST")?.body as Record<string, unknown>;
    expect(body.status).toBe("suppressed");
    expect(body.note).toBe("Planned migration");
    expect(typeof body.suppressed_until).toBe("string");
  });

  it("hides alert decisions from case viewers", async () => {
    mockApi({
      ...lists(),
      [`GET /monitoring/alerts/${ALERT_ID}`]: { body: alertDetail() },
      [`GET /investigations/${CASE_ID}`]: { body: { ...detail(), can_edit: false } },
    });
    renderApp(`/monitoring/alerts/${ALERT_ID}`);
    expect(await screen.findByRole("heading", { name: "Decision" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Acknowledge" })).not.toBeInTheDocument();
  });

  it("pauses a watch and lists its runs", async () => {
    const { calls } = mockApi({
      ...lists(),
      [`GET /monitoring/watches/${WATCH_ID}`]: { body: watch() },
      [`PATCH /monitoring/watches/${WATCH_ID}`]: { body: watch({ enabled: false }) },
      [`GET /monitoring/watches/${WATCH_ID}/runs`]: {
        body: {
          items: [
            { id: "r1", request_id: null, status: "skipped", message: "The investigation is paused.", series: 0, changes: 0, alerts: 0, started_at: NOW, evaluated_at: NOW },
          ],
          next_cursor: null,
        },
      },
    });
    renderApp(`/monitoring/watches/${WATCH_ID}`);
    expect(await screen.findByText("The investigation is paused.")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(calls.find((call) => call.method === "PATCH")?.body).toEqual({ enabled: false, clear_providers: false }));
  });
});

describe("history", () => {
  const timeline: HistoryTimelineOut = {
    entity: { id: ENTITY_ID, type: "domain", display_name: "example.com", is_simulated: false },
    first_seen: NOW,
    last_seen: NOW,
    truncated: false,
    note: "History starts with the first collection.",
    series: [
      {
        provider: "dns",
        source_id: "dns",
        kind: "dns.a",
        observations: 2,
        changes: 1,
        points: [
          { evidence_id: EARLIER, collected_at: "2026-11-26T10:00:00Z", observed_at: null, fingerprint: "a", changed: false, is_simulated: false },
          { evidence_id: LATER, collected_at: NOW, observed_at: null, fingerprint: "b", changed: true, is_simulated: false },
        ],
      },
    ],
  };
  const comparison: HistoryComparisonOut = {
    earlier: { evidence_id: EARLIER, provider: "dns", source_id: "dns", kind: "dns.a", collected_at: "2026-11-26T10:00:00Z", observed_at: null, is_simulated: false },
    later: { evidence_id: LATER, provider: "dns", source_id: "dns", kind: "dns.a", collected_at: NOW, observed_at: null, is_simulated: false },
    unchanged: false,
    summary: "1 attribute change(s).",
    changes: [{ path: "records[]", change: "removed", before: "192.0.2.1", after: null }],
    context: [],
    related_added: [],
    related_removed: [],
    notes: [],
    note: "A change happened at some time between the two collections.",
  };

  it("compares two picked observations", async () => {
    const { calls } = mockApi({
      ...lists(),
      [`GET /history/entities/${ENTITY_ID}`]: { body: timeline },
      "GET /history/compare": { body: comparison },
    });
    renderApp(`/historical/${ENTITY_ID}`);
    expect(await screen.findByRole("heading", { name: "example.com" })).toBeInTheDocument();
    expect(screen.getByText("Tick two observations below to compare them. The earlier one is always shown first.")).toBeInTheDocument();
    const user = userEvent.setup();
    const boxes = within(screen.getByRole("list", { name: "Observations from dns" })).getAllByRole("checkbox");
    await user.click(boxes[0]!);
    await user.click(boxes[1]!);
    expect(await screen.findByText("192.0.2.1")).toBeInTheDocument();
    const request = calls.find((call) => call.path === "/history/compare");
    expect(new Set([request?.url.searchParams.get("earlier"), request?.url.searchParams.get("later")])).toEqual(
      new Set([EARLIER, LATER]),
    );
  });
});
