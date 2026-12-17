import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { ModuleList, ProfileOut } from "@/api/types";
import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const NOW = "2026-11-28T10:00:00Z";
const ENTITY_ID = "00000000-0000-7000-8000-0000000000d1";
const EVIDENCE_ID = "00000000-0000-7000-8000-0000000000e1";

function modules(offline = false): ModuleList {
  const provider = (
    provider_id: string,
    capability_id: string,
    status = "available",
    extra: { verified_live?: boolean; cost?: Record<string, unknown> } = {},
  ) => ({
    provider_id,
    provider_name: provider_id.toUpperCase(),
    capability_id,
    capability_name: capability_id,
    description: "",
    status,
    message: status === "available" ? "Available." : "Disabled: offline mode is on.",
    uses_network: provider_id !== "libphonenumber",
    verified_live: extra.verified_live ?? true,
    cost: extra.cost ?? { kind: "free", credits_per_call: null, note: null },
  });
  return {
    offline_mode: offline,
    items: [
      {
        key: "domain",
        title: "Domain",
        section: "infrastructure",
        summary: "DNS, registration and certificates.",
        entity_types: ["domain", "subdomain"],
        indicator_types: ["domain"],
        caveats: ["Certificate names show that a certificate was issued."],
        providers: [
          provider("dns", "dns.records", offline ? "disabled" : "available"),
          provider("rdap", "rdap.domain", offline ? "disabled" : "available"),
        ],
      },
      {
        key: "ip",
        title: "IP address",
        section: "infrastructure",
        summary: "Network and routing.",
        entity_types: ["ip_address"],
        indicator_types: ["ipv4", "ipv6"],
        caveats: [],
        providers: [provider("rdap", "rdap.ip", offline ? "disabled" : "available")],
      },
      {
        key: "username",
        title: "Username",
        section: "identity",
        summary: "Accounts on platforms.",
        entity_types: ["username"],
        indicator_types: ["username"],
        caveats: ["Matching usernames are candidate associations."],
        providers: [provider("gitlab", "gitlab.profile", offline ? "disabled" : "available")],
      },
      {
        key: "exposure",
        title: "Internet exposure",
        section: "internet_assets",
        summary: "Ports and services providers recorded.",
        entity_types: ["ip_address", "domain", "subdomain"],
        indicator_types: ["ipv4", "ipv6", "domain"],
        caveats: ["Software versions and vulnerability identifiers are not verified."],
        providers: [
          provider("shodan_internetdb", "internetdb.host", offline ? "disabled" : "available"),
          provider("censys", "censys.host", offline ? "disabled" : "available", {
            verified_live: false,
            cost: { kind: "credits", credits_per_call: 1, note: null },
          }),
          provider("shodan", "shodan.host", "not_configured", {
            verified_live: false,
            cost: { kind: "unknown", credits_per_call: null, note: null },
          }),
        ],
      },
    ],
  };
}

function profile(overrides: Partial<ProfileOut> = {}): ProfileOut {
  return {
    entity: {
      id: ENTITY_ID,
      type: "domain",
      canonical_key: "example.com",
      display_name: "example.com",
      attributes: {},
      first_observed_at: NOW,
      last_observed_at: NOW,
      is_simulated: false,
      created_at: NOW,
      label: "Domain",
    },
    module: { key: "domain", title: "Domain", section: "infrastructure" },
    sections: [
      {
        key: "email_security",
        title: "Email security",
        description: "How the domain receives mail.",
        facts: [
          { label: "SPF", value: "v=spf1 -all", evidence_ids: [EVIDENCE_ID], derived: null, tone: null },
          {
            label: "SPF policy for other senders",
            value: "fail: other senders are rejected",
            evidence_ids: [EVIDENCE_ID],
            derived: "Read from the SPF record.",
            tone: "good",
          },
          {
            label: "Earliest capture",
            value: { text: "1997-05-08T13:51:47Z", url: "https://web.archive.org/web/1997/example.com" },
            evidence_ids: [EVIDENCE_ID],
            derived: null,
            tone: null,
          },
        ],
        table: null,
        note: null,
      },
      {
        key: "accounts",
        title: "Platforms checked",
        description: null,
        facts: [],
        table: {
          columns: [
            { key: "platform", label: "Platform" },
            { key: "profile_url", label: "Profile" },
            { key: "website", label: "Website" },
          ],
          rows: [
            {
              cells: { platform: "GitLab", profile_url: "https://gitlab.com/example", website: "javascript:alert(1)" },
              evidence_ids: [EVIDENCE_ID],
            },
          ],
        },
        note: null,
      },
      { key: "archive", title: "Web archive", description: null, facts: [], table: null, note: null },
    ],
    caveats: ["Hosting and mail providers are inferred from public records."],
    coverage: [
      {
        provider_id: "dns",
        provider_name: "DNS",
        capability_id: "dns.records",
        capability_name: "DNS records",
        status: "collected",
        message: "Collected.",
        last_collected_at: NOW,
      },
      {
        provider_id: "crtsh",
        provider_name: "crt.sh",
        capability_id: "crtsh.search",
        capability_name: "Certificate transparency",
        status: "not_collected",
        message: "Not collected yet.",
        last_collected_at: null,
      },
    ],
    simulated_left_out: 2,
    generated_at: NOW,
    ...overrides,
  };
}

const CLASSIFY_DOMAIN = {
  input: "example.com",
  status: "recognized",
  message: "Recognised as a domain.",
  candidates: [
    {
      type: "domain",
      label: "Domain",
      value: "example.com",
      display: "example.com",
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
};

const CLASSIFY_IP = {
  ...CLASSIFY_DOMAIN,
  input: "192.0.2.10",
  message: "Recognised as an IPv4 address.",
  candidates: [
    {
      ...CLASSIFY_DOMAIN.candidates[0],
      type: "ipv4",
      label: "IPv4 address",
      value: "192.0.2.10",
      display: "192.0.2.10",
      entity_type: "ip_address",
      modules: ["ip"],
    },
  ],
};

describe("intelligence sections", () => {
  it("internet assets: labels unverified and costly sources and opens the exposure profile", async () => {
    const exposure = profile({ module: { key: "exposure", title: "Internet exposure", section: "internet_assets" } });
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: modules() },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "POST /search/classify": { body: CLASSIFY_IP },
      "GET /intelligence/profiles": { status: 404, body: { error: { code: "not_found", message: "Nothing is known." } } },
      "POST /collection/requests": { status: 201, body: { id: "req-2", entity_id: ENTITY_ID } },
      [`GET /intelligence/profiles/${ENTITY_ID}`]: { body: exposure },
      "GET /collection/requests/req-2": { body: { request: { status: "completed" }, jobs: [] } },
    });
    const { router } = renderApp("/internet-assets");
    expect(await screen.findByRole("heading", { name: "Internet exposure" })).toBeInTheDocument();
    expect(screen.getAllByText("Not verified live")).toHaveLength(2);
    expect(screen.getByText("· 1 credit per call")).toBeInTheDocument();
    expect(screen.getByText("· cost not stated by the provider")).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText("Indicator to look up"), "192.0.2.10");
    await userEvent.click(screen.getByRole("button", { name: "Look up" }));
    // Shodan has no key: two of the three sources can run, and the paid one waits.
    const collect = await screen.findByRole("button", { name: /Collect from 2 sources/ });
    expect(screen.getByText(/1 lookup uses credits or has an unstated cost and waits for approval/)).toBeInTheDocument();
    await userEvent.click(collect);
    await waitFor(() => expect(router.state.location.pathname).toBe(`/internet-assets/${ENTITY_ID}`));
    const submitted = calls.find((call) => call.method === "POST" && call.path === "/collection/requests");
    expect(submitted?.body).toMatchObject({ input: "192.0.2.10", type: "ipv4", providers: ["shodan_internetdb", "censys"] });
    await waitFor(() =>
      expect(calls.some((call) => call.path === `/intelligence/profiles/${ENTITY_ID}` && call.url.searchParams.get("module") === "exposure")).toBe(true),
    );
  });

  it("collects with the module's own sources and opens the profile", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: modules() },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "POST /search/classify": { body: CLASSIFY_DOMAIN },
      "GET /intelligence/profiles": { status: 404, body: { error: { code: "not_found", message: "Nothing is known." } } },
      "POST /collection/requests": { status: 201, body: { id: "req-1", entity_id: ENTITY_ID } },
      [`GET /intelligence/profiles/${ENTITY_ID}`]: { body: profile() },
      "GET /collection/requests/req-1": { body: { request: { status: "completed" }, jobs: [] } },
    });
    const { router } = renderApp("/infrastructure");
    expect(await screen.findByRole("heading", { name: "Domain" })).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Indicator to look up"), "example.com");
    await userEvent.click(screen.getByRole("button", { name: "Look up" }));
    const collect = await screen.findByRole("button", { name: /Collect from 2 sources/ });
    expect(screen.getByText(/Sends the domain to: DNS, RDAP/)).toBeInTheDocument();
    await userEvent.click(collect);
    await waitFor(() => expect(router.state.location.pathname).toBe(`/infrastructure/${ENTITY_ID}`));
    const submitted = calls.find((call) => call.method === "POST" && call.path === "/collection/requests");
    expect(submitted?.body).toMatchObject({ input: "example.com", type: "domain", providers: ["dns", "rdap"] });
  });

  it("says when offline mode stops network sources", async () => {
    mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: modules(true) },
      "GET /entities": { body: { items: [], next_cursor: null } },
    });
    renderApp("/identity");
    expect(await screen.findByText("Offline mode is on")).toBeInTheDocument();
    expect(screen.getAllByText("Disabled").length).toBeGreaterThan(0);
    // Only the identity modules are shown here.
    expect(screen.queryByRole("heading", { name: "Domain" })).not.toBeInTheDocument();
  });

  it("labels simulated entities among those recently seen", async () => {
    const real = profile().entity;
    const simulated = { ...real, id: "e2", display_name: "host-1.simulated.example", is_simulated: true };
    mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: modules() },
      "GET /entities": { body: { items: [real, simulated], next_cursor: null } },
    });
    renderApp("/infrastructure");
    // The mock answers every entity type with both, so each appears more than once.
    const [link] = await screen.findAllByRole("link", { name: "host-1.simulated.example" });
    expect(within(link?.closest("li") as HTMLElement).getByText("Simulated")).toBeInTheDocument();
    const [other] = screen.getAllByRole("link", { name: "example.com" });
    expect(within(other?.closest("li") as HTMLElement).queryByText("Simulated")).toBeNull();
  });

  it("software: imports an SBOM, says what is sent and opens its profile", async () => {
    const DOCUMENT_ID = "00000000-0000-7000-8000-0000000000f1";
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: { offline_mode: false, items: [] } },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "GET /software/sboms": {
        body: {
          items: [
            {
              evidence_id: "ev-1",
              document_entity_id: DOCUMENT_ID,
              sha256: "c".repeat(64),
              name: "demo-app 1.0",
              file_name: "bom.json",
              format: "CycloneDX",
              components: 4,
              investigation_id: null,
              imported_at: NOW,
            },
          ],
        },
      },
      "POST /software/sboms": {
        status: 201,
        body: {
          sha256: "c".repeat(64),
          document_entity_id: DOCUMENT_ID,
          evidence_count: 4,
          format: "CycloneDX",
          spec_version: "1.5",
          name: "demo-app 1.0",
          components: 4,
          with_purl: 3,
          checkable: 3,
          warnings: [],
          check_request_id: "req-9",
          check_message: null,
        },
      },
      [`GET /intelligence/profiles/${DOCUMENT_ID}`]: { body: profile() },
      "GET /collection/requests/req-9": { body: { request: { status: "running" }, jobs: [] } },
    });
    const { router } = renderApp("/software-supply-chain");
    expect(await screen.findByRole("link", { name: "demo-app 1.0" })).toBeInTheDocument();
    expect(screen.getByText(/CycloneDX · 4 components/)).toBeInTheDocument();
    expect(screen.getByText(/package URLs and versions of its components \(not the file\) are sent to OSV/)).toBeInTheDocument();
    const importButton = screen.getByRole("button", { name: "Import" });
    expect(importButton).toBeDisabled();

    await userEvent.click(screen.getByLabelText("Check the components against OSV"));
    expect(screen.queryByText(/are sent to OSV/)).toBeNull();
    await userEvent.click(screen.getByLabelText("Check the components against OSV"));
    const file = new File(['{"bomFormat": "CycloneDX"}'], "bom.json", { type: "application/json" });
    await userEvent.upload(screen.getByLabelText("SBOM file"), file);
    await userEvent.click(importButton);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/software-supply-chain/${DOCUMENT_ID}`),
    );
    const sent = calls.find((call) => call.method === "POST" && call.path === "/software/sboms");
    expect(sent?.url.searchParams.get("file_name")).toBe("bom.json");
    expect(sent?.url.searchParams.get("check")).toBe("true");
    expect(sent?.body).toBeInstanceOf(Blob);
  });

  it("software: says why the OSV check was not queued instead of moving on", async () => {
    const DOCUMENT_ID = "00000000-0000-7000-8000-0000000000f2";
    mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: { offline_mode: true, items: [] } },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "GET /software/sboms": { body: { items: [] } },
      "POST /software/sboms": {
        status: 201,
        body: {
          sha256: "d".repeat(64),
          document_entity_id: DOCUMENT_ID,
          evidence_count: 2,
          format: "SPDX",
          spec_version: "SPDX-2.3",
          name: "demo-image",
          components: 2,
          with_purl: 2,
          checkable: 2,
          warnings: [],
          check_request_id: null,
          check_message: "The OSV check was not queued: Offline mode is on.",
        },
      },
    });
    const { router } = renderApp("/software-supply-chain");
    const file = new File(['{"spdxVersion": "SPDX-2.3"}'], "image.spdx.json", { type: "application/json" });
    await userEvent.upload(await screen.findByLabelText("SBOM file"), file);
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText("Imported without an OSV check")).toBeInTheDocument();
    expect(screen.getByText(/Offline mode is on\./)).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/software-supply-chain");
    expect(screen.getByRole("link", { name: "Open the SBOM" })).toHaveAttribute(
      "href",
      `/software-supply-chain/${DOCUMENT_ID}`,
    );
  });

  it("software: needs collection:run to import", async () => {
    mockApi({
      ...shellHandlers(authState({ permissions: ["evidence:read", "cases:read"], user: { roles: ["viewer"] } })),
      "GET /intelligence/modules": { body: { offline_mode: false, items: [] } },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "GET /software/sboms": { body: { items: [] } },
    });
    renderApp("/software-supply-chain");
    expect(await screen.findByText("Importing an SBOM needs the collection:run permission.")).toBeInTheDocument();
    expect(await screen.findByText("No SBOM imported yet.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Import" })).toBeNull();
  });

  it("is hidden from users who may not read evidence", async () => {
    mockApi({ ...shellHandlers(authState({ permissions: ["cases:read"], user: { roles: ["viewer"] } })) });
    renderApp("/");
    const nav = await screen.findByRole("navigation", { name: "Main navigation" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: /Dashboard/ })).toBeInTheDocument());
    expect(within(nav).queryByRole("link", { name: /Infrastructure Intelligence/ })).not.toBeInTheDocument();
  });
});

describe("profiles", () => {
  it("cites evidence, labels what is derived and links only to web addresses", async () => {
    mockApi({
      ...shellHandlers(),
      [`GET /intelligence/profiles/${ENTITY_ID}`]: { body: profile() },
      "GET /intelligence/modules": { body: modules() },
    });
    renderApp(`/infrastructure/${ENTITY_ID}`);
    expect(await screen.findByRole("heading", { name: "example.com" })).toBeInTheDocument();
    expect(screen.getByText(/derived: Read from the SPF record/)).toBeInTheDocument();
    const evidence = screen.getAllByRole("link", { name: "evidence" });
    expect(evidence[0]).toHaveAttribute("href", `/search/evidence/${EVIDENCE_ID}`);
    expect(screen.getByRole("link", { name: /1997/ })).toHaveAttribute(
      "href",
      "https://web.archive.org/web/1997/example.com",
    );
    const table = screen.getByRole("table");
    expect(within(table).getByRole("link", { name: "open" })).toHaveAttribute("href", "https://gitlab.com/example");
    expect(within(table).getByText("javascript:alert(1)").closest("a")).toBeNull();
    expect(screen.getByText("Nothing collected for this yet.")).toBeInTheDocument();
    expect(screen.getByText(/2 simulated observations are about this entity/)).toBeInTheDocument();
    expect(screen.getByText("Hosting and mail providers are inferred from public records.")).toBeInTheDocument();
    expect(screen.getByText("Not collected yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Collect again/ })).toBeInTheDocument();
  });
});
