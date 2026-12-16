import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import type { AdapterOut } from "@/api/types";
import { authState, providerList, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

function shodan(configured: boolean): AdapterOut {
  return {
    id: "shodan",
    name: "Shodan",
    category: "internet_assets",
    version: "1.0",
    description: "Shodan's scan records.",
    status: configured ? "available" : "not_configured",
    message: configured ? "Available." : "Not configured — API credentials required.",
    simulated: false,
    verified_live: false,
    requires_credentials: true,
    missing_credentials: configured ? [] : ["shodan.api_key"],
    credentials: [{ name: "shodan.api_key", required: true, configured, help: "The API key on your account page." }],
    last_health: configured
      ? { status: "ok", detail: "Shodan accepted the key.", quota: { plan: "dev", remaining: 87, limit: 100, unit: "query credits" } }
      : null,
    last_health_at: null,
    circuit: "closed",
    rate_limit: { requests: 1, per_seconds: 1, burst: 1 },
    capabilities: [],
    usage_today: { requests: 0, failures: 0, cache_hits: 0, credits: 0 },
  };
}

describe("provider keys", () => {
  it("an administrator stores a key, which is never shown again", async () => {
    let configured = false;
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /providers": { body: providerList() },
      "GET /providers/adapters": () => ({ body: { items: [shodan(configured)] } }),
      "PUT /providers/shodan/credentials/shodan.api_key": () => {
        configured = true;
        return { body: { name: "shodan.api_key", required: true, configured: true, help: null } };
      },
    });
    renderApp("/integrations");
    const row = (await screen.findByText("Shodan's scan records.")).closest("tr") as HTMLElement;
    expect(within(row).getByText("Not verified live")).toBeInTheDocument();
    expect(within(row).getByText("missing")).toBeInTheDocument();
    const field = within(row).getByLabelText("Shodan key (shodan.api_key)");
    expect(field).toHaveAttribute("type", "password");
    await userEvent.type(field, "secret-value-123");
    await userEvent.click(within(row).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(within(row).getByText("stored")).toBeInTheDocument());
    const sent = calls.find((call) => call.method === "PUT");
    expect(sent?.body).toEqual({ value: "secret-value-123" });
    expect(field).toHaveValue("");
    expect(screen.queryByText(/secret-value-123/)).toBeNull();
    expect(within(row).getByText(/87 of 100 query credits left/)).toBeInTheDocument();
  });

  it("others see whether a key is stored, not a form", async () => {
    mockApi({
      ...shellHandlers(authState({ permissions: ["collection:read", "collection:run"], user: { roles: ["analyst"] } })),
      "GET /providers": { body: providerList() },
      "GET /providers/adapters": { body: { items: [shodan(false)] } },
    });
    renderApp("/integrations");
    const row = (await screen.findByText("Shodan's scan records.")).closest("tr") as HTMLElement;
    expect(within(row).getByText("missing")).toBeInTheDocument();
    expect(within(row).queryByRole("button", { name: "Save" })).toBeNull();
  });
});
