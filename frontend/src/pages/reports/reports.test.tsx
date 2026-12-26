import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ReportOut, ReportTypeList } from "@/api/types";
import { CASE_ID, NOW, caseOut, detail } from "@/test/cases";
import { shellHandlers } from "@/test/fixtures";
import { errorBody, mockApi, renderApp } from "@/test/utils";

const SHA = "ab".repeat(32);

const types: ReportTypeList = {
  items: [
    {
      key: "summary",
      title: "Case summary",
      description: "The investigation, its findings and the evidence they cite.",
      formats: [
        { key: "html", label: "HTML" },
        { key: "pdf", label: "PDF" },
        { key: "stix", label: "STIX 2.1" },
      ],
      csv_table: "findings",
    },
    {
      key: "collection",
      title: "Collection log",
      description: "Every lookup that ran, with its outcome.",
      formats: [
        { key: "html", label: "HTML" },
        { key: "csv", label: "CSV" },
      ],
      csv_table: "jobs",
    },
  ],
  tlp_levels: ["clear", "green", "amber", "red"],
};

function report(overrides: Partial<ReportOut> = {}): ReportOut {
  return {
    id: "00000000-0000-7000-8000-0000000000r1",
    investigation_id: CASE_ID,
    case_ref: "CASE-2026-0001",
    case_title: "Phishing kit infrastructure",
    report_type: "summary",
    format: "pdf",
    title: "Case summary: CASE-2026-0001",
    parameters: { tlp: "amber", redact: true },
    sha256: SHA,
    size: 20480,
    media_type: "application/pdf",
    file_name: "CASE-2026-0001-summary.pdf",
    evidence_count: 4,
    finding_count: 2,
    includes_simulated: true,
    generated_by: "admin",
    generated_at: NOW,
    ...overrides,
  };
}

function handlers(items: ReportOut[] = [report()]) {
  return {
    ...shellHandlers(),
    "GET /reports/types": { body: types },
    "GET /reports": { body: { items, next_cursor: null } },
    "GET /investigations": { body: { items: [caseOut()], total: 1, offset: 0, limit: 100 } },
  };
}

afterEach(() => vi.unstubAllGlobals());

describe("reports", () => {
  it("lists reports with their markings and generates one", async () => {
    const { calls } = mockApi({
      ...handlers(),
      "POST /reports": { status: 201, body: report({ format: "csv", report_type: "collection", file_name: "log.csv" }) },
    });
    renderApp("/reports");
    const row = await screen.findByRole("row", { name: /Case summary: CASE-2026-0001/ });
    expect(row).toHaveTextContent("Simulated data");
    expect(row).toHaveTextContent("TLP:AMBER");
    expect(row).toHaveTextContent("4 evidence · 2 findings");
    expect(within(row).getByRole("link", { name: "CASE-2026-0001" })).toHaveAttribute("href", `/investigations/${CASE_ID}`);

    const user = userEvent.setup();
    await user.selectOptions(screen.getByRole("combobox", { name: "Investigation" }), CASE_ID);
    await user.selectOptions(screen.getByLabelText("Report"), "collection");
    // The collection log has no STIX: its formats are offered instead.
    const format = screen.getByLabelText("Format");
    expect(within(format).getAllByRole("option").map((option) => option.textContent)).toEqual(["HTML", "CSV"]);
    await user.selectOptions(format, "csv");
    await user.selectOptions(screen.getByLabelText("Marking"), "green");
    await user.click(screen.getByRole("button", { name: "Generate" }));
    await screen.findByText("Generated: log.csv");
    const post = calls.find((call) => call.method === "POST" && call.path === "/reports");
    expect(post?.body).toEqual({
      investigation: CASE_ID,
      report_type: "collection",
      format: "csv",
      tlp: "green",
      redact: true,
      include_details: true,
      include_notes: false,
      include_rejected: false,
    });
  });

  it("warns when masking is turned off and shows refusals", async () => {
    mockApi({
      ...handlers([]),
      "POST /reports": { status: 403, body: errorBody("permission_denied", "You cannot read this investigation.") },
    });
    renderApp("/reports");
    expect(await screen.findByText("No reports yet")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: /Mask credentials/ }));
    expect(screen.getByText("Masking is off")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Investigation" }), CASE_ID);
    await user.click(screen.getByRole("button", { name: "Generate" }));
    expect(await screen.findByText("You cannot read this investigation.")).toBeInTheDocument();
  });

  it("deletes a report after confirmation", async () => {
    const { calls } = mockApi({ ...handlers(), [`DELETE /reports/${report().id}`]: { status: 204 } });
    renderApp("/reports");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: `Delete ${report().file_name}` }));
    const dialog = await screen.findByRole("dialog", { name: "Delete this report?" });
    await user.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(calls.some((call) => call.method === "DELETE")).toBe(true));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows an investigation's own reports in its tab", async () => {
    const { calls } = mockApi({
      ...handlers(),
      [`GET /investigations/${CASE_ID}`]: { body: detail() },
      [`GET /investigations/${CASE_ID}/findings`]: { body: { items: [] } },
    });
    renderApp(`/investigations/${CASE_ID}/reports`);
    expect(await screen.findByRole("row", { name: /Case summary/ })).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: "Investigation" })).not.toBeInTheDocument();
    const list = calls.find((call) => call.path === "/reports");
    expect(list?.url.searchParams.get("investigation")).toBe(CASE_ID);
  });
});

describe("audit log", () => {
  it("filters by actor and target and exports what it shows", async () => {
    const createObjectURL = vi.fn(() => "blob:audit");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }));
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /admin/audit-events": { body: { items: [], next_cursor: null } },
      "GET /admin/audit-events/export": { body: "occurred_at\r\n", headers: { "content-disposition": 'attachment; filename="omniosint-audit.csv"' } },
    });
    renderApp("/admin/audit");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Actor"), "adm");
    await user.selectOptions(screen.getByLabelText("Target"), "report");
    await waitFor(() =>
      expect(
        calls.some(
          (call) =>
            call.path === "/admin/audit-events" &&
            call.url.searchParams.get("actor") === "adm" &&
            call.url.searchParams.get("target_type") === "report",
        ),
      ).toBe(true),
    );
    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    const exported = calls.find((call) => call.path === "/admin/audit-events/export");
    expect(exported?.url.searchParams.get("actor")).toBe("adm");
    expect(exported?.url.searchParams.get("target_type")).toBe("report");
  });
});
