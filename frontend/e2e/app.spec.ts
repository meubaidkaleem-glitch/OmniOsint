import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test, type Page } from "@playwright/test";

/**
 * One continuous journey through the interface against the real backend.
 *
 * Phase 1: first-run setup, dashboard, navigation, administration, audit
 * trail, a second user with a forced password change, and sign-out.
 * Phase 2: universal search, collection plans, jobs run by the real worker,
 * evidence with its integrity check, a visible provider failure, and an active
 * operation that needs a scope and an approval. Collection uses the simulated
 * provider (enabled by scripts/dev/run-e2e.sh), which generates test data in
 * documentation ranges only; the interface must label all of it as simulated.
 * Phase 3: an investigation created, collected for, with notes and a finding
 * citing its evidence; searched, archived and reopened; and a viewer member
 * who can read it but not change it, and cannot see other investigations.
 * Phase 4: the intelligence modules. The journey runs offline (no third-party
 * service is contacted), so a phone number is collected with libphonenumber,
 * which runs locally, and network sources say that offline mode turns them off.
 * Phase 5: internet asset providers. Still offline: the section says no source
 * can run and labels the adapters built from documentation; an administrator
 * stores a provider key, which is never shown again, and removes it.
 * Phase 6: an SBOM is imported (offline, so the OSV check is not queued and the
 * page says so) and its components and dependency map are shown; the
 * vulnerability section says offline mode stops its sources; a finding records
 * a product observed for a vulnerability.
 * Phase 7: the relationship graph. A phone number collected offline into an
 * investigation (one reserved for fiction) is drawn with its range holder, as a dashed candidate (an
 * inference, never confirmed); the table view lists the same relationships, a
 * snapshot is kept, and the graph is exported with its provenance.
 * Phase 8: network topology. Offline, so nothing is scanned: an administrator
 * records a discovery scope for the test lab range, imports an lldpd neighbour
 * table and an Nmap XML file into it, and the inventory and the zoned map show
 * the devices and hosts. The page itself never contacts anything.
 * Phase 11: monitoring. A watch on an indicator runs through the worker's
 * scheduler with the simulated provider: its first run is the baseline, and a
 * second run with the same data raises no alert.
 *
 * Phase 12: workflows and analytics. A workflow is built from the example,
 * saved, and run by the worker in an investigation; analytics count it.
 * Phase 13: reports and audit. An evidence register is generated from that
 * investigation, downloaded and checked against its hash; the audit log shows
 * the generation and download and exports them as CSV.
 */

const ADMIN = { username: "admin", password: "correct horse battery staple" };
const ANALYST = { username: "jordan", temporary: "temporary passphrase 1", final: "a brand new passphrase" };
const shots = process.env.OMNIOSINT_E2E_SCREENSHOTS;

async function capture(page: Page, name: string) {
  if (shots) await page.screenshot({ path: `${shots}/${name}.png`, fullPage: false });
}

async function signIn(page: Page, username: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL((url) => url.pathname !== "/login");
}

test.describe.serial("Phase 1 interface", () => {
  test("first-run setup creates the administrator and signs in", async ({ page }) => {
    const setupUrl = process.env.OMNIOSINT_E2E_SETUP_URL;
    test.skip(!setupUrl, "OMNIOSINT_E2E_SETUP_URL is not set");
    await page.goto(setupUrl!);
    await expect(page.getByRole("heading", { name: "First-run setup" })).toBeVisible();
    await expect(page.getByLabel("Setup token")).not.toHaveValue("");
    expect(page.url()).not.toContain("#token=");
    await capture(page, "01-setup");

    await page.getByLabel("Username").fill(ADMIN.username);
    await page.getByLabel("Display name").fill("Morgan Admin");
    await page.getByLabel("Password", { exact: true }).fill(ADMIN.password);
    await page.getByLabel("Confirm password").fill(ADMIN.password);
    await page.getByRole("button", { name: "Create administrator" }).click();

    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "System health", exact: true })).toBeVisible();
    await capture(page, "02-dashboard");

    // Setup cannot be repeated.
    await page.goto("/setup");
    await expect(page.getByRole("heading", { name: "Sign in" }).or(page.getByRole("heading", { name: "Dashboard" }))).toBeVisible();
  });

  test("the dashboard reports real records and unavailable metrics honestly", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await expect(page.getByText("Active user accounts")).toBeVisible();
    // Since Phase 11 every metric has a data source: watches and alerts are real counts.
    await expect(page.getByText("Active watches")).toBeVisible();
    await expect(page.getByText("Alerts, last 7 days")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Not yet available" })).toHaveCount(0);
    // Since Phase 7 a verified finding is a real count: one citing verified evidence.
    await expect(page.getByText("Findings citing verified evidence")).toBeVisible();
    // Real adapters only: 14 from Phase 4, 7 from Phase 5, 12 from Phase 6 and 8 from Phase 8.
    await expect(page.getByText("53 integrations available.")).toBeVisible();
  });

  test("navigation has twenty-two sections, none of them planned", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await expect(nav.getByRole("link")).toHaveCount(22);
    await expect(nav.locator('[data-feature-status="planned"]')).toHaveCount(0);
    await nav.getByRole("link", { name: /Reports and Evidence/ }).click();
    await expect(page.getByRole("heading", { name: "Reports", exact: true })).toBeVisible();

    await nav.getByRole("link", { name: "Integrations" }).click();
    await expect(page.getByRole("heading", { name: /catalogued sources/ })).toBeVisible();
    await expect(page.getByText(/^53 available · \d+ planned · \d+ excluded$/)).toBeVisible();
    await capture(page, "04-integrations");
  });

  test("an administrator creates a user, and it is audited", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/admin/users");
    await page.getByRole("button", { name: "New user" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Username").fill(ANALYST.username);
    await dialog.getByLabel("Display name").fill("Jordan Lee");
    await dialog.getByLabel("Initial password").fill("short");
    await dialog.getByRole("button", { name: "Create user" }).click();
    await expect(dialog.getByText("Use at least 12 characters.")).toBeVisible();
    await dialog.getByLabel("Initial password").fill(ANALYST.temporary);
    await dialog.getByRole("button", { name: "Create user" }).click();
    await expect(dialog).toBeHidden();
    const row = page.getByRole("row", { name: /Jordan Lee/ });
    await expect(row.getByText("Password change due")).toBeVisible();
    await capture(page, "05-users");

    await page.getByRole("link", { name: "Audit log" }).click();
    await expect(page.getByRole("cell", { name: "user.created" })).toBeVisible();
    await page.getByRole("cell", { name: "user.created" }).click();
    await expect(page.getByRole("dialog").getByText('"username": "jordan"')).toBeVisible();
    await capture(page, "06-audit-detail");
    await page.keyboard.press("Escape");

    await page.getByRole("link", { name: "System status" }).click();
    await expect(page.getByRole("heading", { name: "Components" })).toBeVisible();
    await expect(page.getByRole("cell", { name: /PostgreSQL database/ })).toBeVisible();
    await capture(page, "07-system-status");
  });

  test("a new user must change the temporary password and sees only what they may", async ({ page }) => {
    await signIn(page, ANALYST.username, ANALYST.temporary);
    await expect(page.getByRole("heading", { name: "Change your password" })).toBeVisible();
    await page.getByLabel("Current password").fill(ANALYST.temporary);
    await page.getByLabel("New password", { exact: true }).fill(ANALYST.final);
    await page.getByLabel("Confirm new password").fill(ANALYST.final);
    await page.getByRole("button", { name: "Change password" }).click();
    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();

    await page.goto("/admin");
    const tabs = page.getByRole("navigation", { name: "Administration" });
    // Analysts may read scopes (to choose one for active work), not manage users.
    await expect(tabs.getByRole("link")).toHaveText(["My account", "Scopes"]);
    await page.goto("/admin/users");
    await expect(page.getByText("You do not have access to this page.")).toBeVisible();
  });

  test("command palette, theme and sign-out", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
    await page.keyboard.press("Control+k");
    await page.getByPlaceholder(/a section or (an )?action/).fill("relationship");
    await capture(page, "08-command-palette");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: "Relationship Graph" })).toBeVisible();

    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByRole("menuitem", { name: "Light theme" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "System health", exact: true })).toBeVisible();
    await capture(page, "09-dashboard-light");

    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByRole("menuitem", { name: "Sign out" }).click();
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
    await page.goto("/admin/users");
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  });
});

async function openSearch(page: Page) {
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Universal Search/ }).click();
  await expect(page.getByLabel("Indicator")).toBeVisible();
}

function panel(page: Page, title: string) {
  return page.locator("section", { has: page.getByRole("heading", { name: title, exact: true }) });
}

test.describe.serial("Phase 2 universal search", () => {
  test("an indicator is classified, planned and collected", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await openSearch(page);
    await page.getByLabel("Indicator").fill("192.0.2.10");
    await expect(page.getByText("Recognised as an IPv4 address.")).toBeVisible();

    const plan = panel(page, "Collection plan");
    await expect(plan.getByRole("row", { name: /Simulated lookup/ }).getByText("Will run")).toBeVisible();
    await expect(plan.getByText(/The simulated provider is enabled/)).toBeVisible();
    await expect(plan.getByText(/^Planned — integration not yet implemented\./).first()).toBeVisible();
    await capture(page, "10-search-plan");

    await plan.getByRole("button", { name: /^Run \d+ steps?$/ }).click();
    await page.waitForURL(/\/search\/requests\//);
    await expect(page.getByText(/This request used the simulated provider/)).toBeVisible();
    const row = page.getByRole("row", { name: /simulated\.lookup/ });
    await expect(row.getByText("Succeeded")).toBeVisible({ timeout: 30_000 });
    await row.click();
    await expect(page.getByText("History", { exact: true })).toBeVisible();
    await capture(page, "11-request");

    await page.getByRole("link", { name: "simulated.attribute" }).first().click();
    await expect(page.getByText(/generated by the simulated provider for testing/)).toBeVisible();
    await expect(page.getByText("Content matches its hash")).toBeVisible();
    await expect(page.getByText("Raw response matches its hash")).toBeVisible();
    await page.getByRole("button", { name: "Show", exact: true }).click();
    await expect(page.locator("pre")).toContainText("Simulated data generated by OmniOSINT for testing");
    await capture(page, "12-evidence");

    // The collection appears in the history, labelled as simulated.
    await page.getByRole("link", { name: "Back to collection history" }).click();
    const historyRow = page.getByRole("row", { name: /192\.0\.2\.10/ });
    await expect(historyRow.getByText("Simulated")).toBeVisible();
    await expect(historyRow.getByText("Completed")).toBeVisible();
  });

  test("an ambiguous input waits for the analyst's choice", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await openSearch(page);
    await page.getByLabel("Indicator").fill("da39a3ee5e6b4b0d3255bfef95601890afd80709");
    await expect(page.getByText(/Choose the reading you mean/)).toBeVisible();
    await expect(panel(page, "Collection plan")).toHaveCount(0);
    await page.getByRole("radio", { name: /File hash/ }).check();
    await expect(panel(page, "Collection plan").getByText("File hash: da39a3ee5e6b4b0d3255bfef95601890afd80709")).toBeVisible();
  });

  test("a provider failure is shown with its real reason", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await openSearch(page);
    await page.getByLabel("Indicator").fill("192.0.2.20");
    const plan = panel(page, "Collection plan");
    await plan.getByLabel("Simulated provider behaviour").selectOption({ label: "Quota used up" });
    await plan.getByRole("button", { name: /^Run \d+ steps?$/ }).click();
    await page.waitForURL(/\/search\/requests\//);
    const row = page.getByRole("row", { name: /simulated\.lookup/ });
    await expect(row.getByText("Failed")).toBeVisible({ timeout: 30_000 });
    await expect(row.getByText("Simulated quota exhaustion.")).toBeVisible();
    await row.click();
    await expect(page.getByText("provider_quota_exceeded")).toBeVisible();
    await capture(page, "13-failed-job");
  });

  test("an active operation needs a recorded scope and an approval", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);

    // Without a scope the active probe is blocked.
    await openSearch(page);
    await page.getByLabel("Indicator").fill("192.0.2.30");
    let plan = panel(page, "Collection plan");
    await plan.getByLabel("Mode").selectOption("active");
    await expect(plan.getByRole("row", { name: /Simulated active probe/ }).getByText("Blocked")).toBeVisible();

    await page.goto("/admin/scopes");
    await page.getByRole("button", { name: /Record a scope/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).fill("Documentation network");
    await dialog.getByLabel("Authorised by").fill("E2E test owner");
    await dialog.getByLabel("Targets").fill("cidr 192.0.2.0/24\n!ip 192.0.2.66");
    const record = dialog.getByRole("button", { name: "Record scope" });
    await expect(record).toBeDisabled();
    await dialog.getByLabel(/Written authorisation exists/).check();
    await record.click();
    await expect(dialog).toBeHidden();
    await expect(page.getByText("192.0.2.0/24").first()).toBeVisible();
    await capture(page, "14-scope");

    await openSearch(page);
    await page.getByLabel("Indicator").fill("192.0.2.30");
    plan = panel(page, "Collection plan");
    await plan.getByLabel("Mode").selectOption("active");
    await plan.getByLabel("Scope").selectOption({ label: "Documentation network" });
    const probe = plan.getByRole("row", { name: /Simulated active probe/ });
    await expect(probe.getByText("Needs approval")).toBeVisible();
    await plan.getByRole("button", { name: /^Run \d+ steps?$/ }).click();
    await page.waitForURL(/\/search\/requests\//);

    const row = page.getByRole("row", { name: /simulated\.probe/ });
    await expect(row.getByText("Awaiting approval")).toBeVisible();
    await expect(row.getByText("Active")).toBeVisible();
    await row.click();
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(row.getByText("Succeeded")).toBeVisible({ timeout: 30_000 });
    await capture(page, "15-approved-probe");
  });
});

test.describe.serial("Phase 3 investigations", () => {
  const CASE_TITLE = "Documentation hosting";

  test("an investigation is created, collected for, and its evidence cited by a finding", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Investigations/ }).click();
    await page.getByRole("button", { name: /New investigation/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Title").fill(CASE_TITLE);
    await dialog.getByLabel("Objective", { exact: false }).fill("Find where the documentation network is hosted.");
    await dialog.getByLabel(/Tags/).fill("e2e, hosting");
    await dialog.getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: new RegExp(CASE_TITLE) })).toBeVisible();
    const tabs = page.getByRole("navigation", { name: "Investigation" });
    await expect(tabs.getByRole("link")).toHaveCount(10);

    await page.getByLabel("New indicator").fill("192.0.2.40");
    await page.getByRole("button", { name: "Add indicator" }).click();
    await expect(page.getByRole("cell", { name: "192.0.2.40", exact: true })).toBeVisible();
    await capture(page, "16-case-overview");

    await panel(page, "Indicators").getByRole("link", { name: "Collect" }).click();
    await page.waitForURL(/\/search\?/);
    await expect(page.getByRole("combobox", { name: "Investigation" })).not.toHaveValue("");
    const plan = panel(page, "Collection plan");
    await plan.getByRole("button", { name: /^Run \d+ steps?$/ }).click();
    await page.waitForURL(/\/search\/requests\//);
    await expect(page.getByRole("row", { name: /simulated\.lookup/ }).getByText("Succeeded")).toBeVisible({ timeout: 30_000 });
    await page.getByRole("link", { name: "investigation", exact: true }).click();
    await expect(page.getByRole("heading", { name: /192\.0\.2\.40/ })).toBeVisible();
    await tabs.getByRole("link", { name: "Timeline" }).click();
    await expect(page.getByText("Collection for 192.0.2.40")).toBeVisible();

    await tabs.getByRole("link", { name: "Results" }).click();
    await expect(page.getByText(/^1–\d+ of \d+$/)).toBeVisible();
    await capture(page, "17-case-results");

    await tabs.getByRole("link", { name: "Overview" }).click();
    await page.getByRole("button", { name: "New finding" }).click();
    const findingDialog = page.getByRole("dialog");
    await findingDialog.getByLabel("Title").fill("Hosted in the documentation range");
    await findingDialog.getByLabel("Summary").fill("Every observation points to 192.0.2.0/24.");
    await findingDialog.getByLabel("Status").selectOption("supported");
    await findingDialog.getByRole("button", { name: "Save finding" }).click();
    await expect(findingDialog.getByText(/must cite at least one piece of evidence/)).toBeVisible();
    await findingDialog.getByLabel("Status").selectOption("candidate");
    await findingDialog.getByRole("button", { name: "Save finding" }).click();
    await expect(findingDialog).toBeHidden();

    await tabs.getByRole("link", { name: "Evidence" }).click();
    await page.getByRole("link", { name: "simulated.attribute" }).first().click();
    // The address changes before the page does: wait for a heading only the evidence page has.
    await expect(page.getByRole("heading", { name: "Findings and notes" })).toBeVisible();
    await expect(page.getByText("Collected for this case")).toBeVisible();
    await page.getByLabel("Finding").selectOption({ label: "Hosted in the documentation range" });
    await page.getByRole("button", { name: "Cite", exact: true }).click();
    const citations = panel(page, "Findings and notes").getByRole("listitem");
    await expect(citations.filter({ hasText: "Hosted in the documentation range" })).toBeVisible();
    await page.getByLabel("Add a note").fill("Same host as last month.");
    await page.getByRole("button", { name: "Add note" }).click();
    // The box clears once saved; the text box itself must not satisfy the check.
    await expect(page.getByLabel("Add a note")).toHaveValue("");
    await expect(citations.filter({ hasText: "Same host as last month." })).toBeVisible();
    await capture(page, "18-case-evidence");

    await tabs.getByRole("link", { name: "Activity" }).click();
    await expect(page.getByRole("cell", { name: /case\.finding_evidence_added/ })).toBeVisible();

    await tabs.getByRole("link", { name: "Overview" }).click();
    await expect(page.getByText("1 finding", { exact: true })).toBeVisible();
    await capture(page, "22-case-workspace");
  });

  test("investigations are searched, archived and reopened", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByLabel("Search investigations").fill("192.0.2.40");
    await expect(page.getByRole("link", { name: CASE_TITLE })).toBeVisible();
    await capture(page, "19-investigations");
    await page.getByRole("button", { name: "Archived" }).click();
    await expect(page.getByText("No investigation matches")).toBeVisible();
    await page.getByRole("button", { name: "Archived" }).click();
    await page.getByRole("link", { name: CASE_TITLE }).click();
    await expect(page.getByRole("navigation", { name: "Investigation" })).toBeVisible();
    await page.getByRole("button", { name: "Archive", exact: true }).click();
    await expect(page.getByText("This investigation is archived")).toBeVisible();
    await expect(page.getByLabel("New indicator")).toHaveCount(0);
    await capture(page, "20-case-archived");
    await page.getByRole("button", { name: "Reopen" }).click();
    await expect(page.getByText("This investigation is archived")).toHaveCount(0);
    await expect(page.getByLabel("New indicator")).toBeVisible();
  });

  test("a viewer member can read the investigation but not change it", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByRole("button", { name: /New investigation/ }).click();
    await page.getByRole("dialog").getByLabel("Title").fill("Not shared");
    await page.getByRole("dialog").getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: /Not shared/ })).toBeVisible();

    await page.goto("/investigations");
    await page.getByRole("link", { name: CASE_TITLE }).click();
    await page.getByLabel("Username to add").fill(ANALYST.username);
    await page.getByLabel("Role", { exact: true }).selectOption("viewer");
    await page.getByRole("button", { name: "Add member" }).click();
    await expect(page.getByText(`(${ANALYST.username})`)).toBeVisible();
    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByRole("menuitem", { name: "Sign out" }).click();

    await signIn(page, ANALYST.username, ANALYST.final);
    await page.goto("/investigations");
    await expect(page.getByRole("link", { name: CASE_TITLE })).toBeVisible();
    await expect(page.getByRole("link", { name: "Not shared" })).toHaveCount(0);
    await page.getByRole("link", { name: CASE_TITLE }).click();
    await expect(page.getByRole("navigation", { name: "Investigation" })).toBeVisible();
    await expect(page.getByRole("heading", { name: new RegExp(CASE_TITLE) })).toContainText("Viewer");
    await expect(page.getByLabel("New indicator")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "New finding" })).toHaveCount(0);
    await capture(page, "21-case-viewer");
    await page.getByRole("navigation", { name: "Investigation" }).getByRole("link", { name: "Tasks" }).click();
    await expect(page.getByRole("heading", { name: /192\.0\.2\.40/ })).toBeVisible();
  });
});

test.describe.serial("Phase 4 intelligence modules", () => {
  test("a phone number is collected offline and its profile cites the evidence", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Identity Intelligence/ }).click();
    await expect(page.getByText("Offline mode is on")).toBeVisible();
    // A number from Ofcom's range reserved for drama: valid, and nobody's.
    await page.getByLabel("Indicator to look up").fill("+44 20 7946 0000");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText("Runs on this computer (libphonenumber): the phone number is not sent anywhere.")).toBeVisible();
    await page.getByRole("button", { name: /Collect from 1 source/ }).click();
    await page.waitForURL(/\/identity\/[0-9a-f-]+\?request=/);
    await expect(page.getByText("Range area")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText("London", { exact: true })).toBeVisible();
    await expect(page.getByText(/Nothing here identifies the subscriber/).first()).toBeVisible();
    await capture(page, "23-phone-profile");
    await page.getByRole("main").getByRole("link", { name: "evidence", exact: true }).first().click();
    await expect(page.getByText("phone.metadata").first()).toBeVisible();
  });

  test("network sources say offline mode turns them off", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/infrastructure");
    await expect(page.getByText("Offline mode is on")).toBeVisible();
    await page.getByLabel("Indicator to look up").fill("example.com");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText("No source for this module can run in this installation.")).toBeVisible();
    await capture(page, "24-infrastructure-offline");
  });
});

test.describe.serial("Phase 5 internet asset providers", () => {
  test("the section labels its sources and says offline mode stops them", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Internet Asset Intelligence/ }).click();
    await expect(page.getByRole("heading", { name: "Internet exposure" })).toBeVisible();
    await expect(page.getByText("Offline mode is on")).toBeVisible();
    await expect(page.getByText("Not verified live").first()).toBeVisible();
    await expect(page.getByText("· 1 credit per call").first()).toBeVisible();
    await page.getByLabel("Indicator to look up").fill("192.0.2.10");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText("No source for this module can run in this installation.")).toBeVisible();
    await capture(page, "25-internet-assets");
  });

  test("an administrator stores a provider key and removes it", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/integrations");
    const row = page.getByRole("row", { name: /Shodan's scan records/ });
    await expect(row.getByText("missing")).toBeVisible();
    const field = row.getByLabel("Shodan key (shodan.api_key)");
    await expect(field).toHaveAttribute("type", "password");
    await field.fill("e2e-placeholder-key-not-real");
    await row.getByRole("button", { name: "Save" }).click();
    await expect(row.getByText("stored")).toBeVisible();
    await expect(field).toHaveValue("");
    await expect(page.getByText("e2e-placeholder-key-not-real")).toHaveCount(0);
    await capture(page, "26-provider-keys");
    await row.getByRole("button", { name: "Remove" }).click();
    await expect(row.getByText("missing")).toBeVisible();
    // Both changes are in the audit trail, without the value.
    await page.goto("/admin/audit");
    await expect(page.getByText("provider.credential.removed").first()).toBeVisible();
    await expect(page.getByText("provider.credential.set").first()).toBeVisible();
  });
});

const SBOM = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  metadata: { component: { "bom-ref": "app", name: "demo-app", version: "1.0" } },
  components: [
    { "bom-ref": "lodash", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20" },
    { "bom-ref": "jinja", name: "Jinja2", version: "3.1.6", purl: "pkg:pypi/jinja2@3.1.6" },
    { "bom-ref": "markupsafe", name: "MarkupSafe", version: "2.1.5", purl: "pkg:pypi/markupsafe@2.1.5" },
  ],
  dependencies: [
    { ref: "app", dependsOn: ["lodash", "jinja"] },
    { ref: "jinja", dependsOn: ["markupsafe"] },
  ],
};

test.describe.serial("Phase 6 threat, vulnerability and software", () => {
  test("an SBOM is imported and its components and dependencies are shown", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Software and Supply Chain/ }).click();
    await expect(page.getByText("No SBOM imported yet.")).toBeVisible();
    await expect(page.getByText(/package URLs and versions of its components \(not the file\) are sent to OSV/)).toBeVisible();
    await page.getByLabel("SBOM file").setInputFiles({
      name: "bom.json",
      mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify(SBOM)),
    });
    await page.getByRole("button", { name: "Import" }).click();
    // Offline: the SBOM is kept, the check is not queued, and the page says why.
    await expect(page.getByText("Imported without an OSV check")).toBeVisible();
    await expect(page.getByText(/Offline mode is on/).last()).toBeVisible();
    await capture(page, "27-sbom-import");
    await page.getByRole("link", { name: "Open the SBOM" }).click();
    await page.waitForURL(/\/software-supply-chain\/[0-9a-f-]+$/);
    await expect(page.getByText("pkg:npm/lodash@4.17.20").first()).toBeVisible();
    await expect(page.getByText("pkg:pypi/markupsafe@2.1.5").first()).toBeVisible();
    await capture(page, "28-sbom-profile");
    await page.goto("/software-supply-chain");
    await expect(page.getByRole("link", { name: "demo-app 1.0", exact: true })).toBeVisible();
  });

  test("the vulnerability section says offline mode stops its sources", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Vulnerability Intelligence/ }).click();
    await expect(page.getByText("Offline mode is on")).toBeVisible();
    await page.getByLabel("Indicator to look up").fill("CVE-2021-44228");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText("No source for this module can run in this installation.")).toBeVisible();
    await capture(page, "29-vulnerability-offline");
    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Threat Intelligence/ }).click();
    await expect(page.getByText("Offline mode is on")).toBeVisible();
    await expect(page.getByText("Not verified live").first()).toBeVisible();
  });
});

test.describe.serial("Phase 7 relationship graph", () => {
  const CASE_TITLE = "Number range";

  test("an investigation's graph shows provenance and keeps candidates apart", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByRole("button", { name: /New investigation/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Title").fill(CASE_TITLE);
    await dialog.getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: new RegExp(CASE_TITLE) })).toBeVisible();
    const tabs = page.getByRole("navigation", { name: "Investigation" });

    // A mobile number ACMA reserves for fiction: valid, with a range holder, and nobody's.
    await page.getByLabel("New indicator").fill("+61 491 570 156");
    await page.getByRole("button", { name: "Add indicator" }).click();
    await panel(page, "Indicators").getByRole("link", { name: "Collect" }).click();
    await page.waitForURL(/\/search\?/);
    await panel(page, "Collection plan").getByRole("button", { name: /^Run \d+ steps?$/ }).click();
    await page.waitForURL(/\/search\/requests\//);
    await expect(page.getByRole("row", { name: /libphonenumber|phone/i }).getByText("Succeeded").first()).toBeVisible({
      timeout: 30_000,
    });
    await page.getByRole("link", { name: "investigation", exact: true }).click();

    await tabs.getByRole("link", { name: "Graph" }).click();
    await expect(page.getByTestId("graph-canvas")).toBeVisible();
    await expect(page.locator("canvas").first()).toBeVisible();
    await expect(page.getByText(/^Candidate: \d+$/)).toBeVisible();
    await expect(page.getByText("Legend")).toBeVisible();
    await capture(page, "30-case-graph");

    await page.getByRole("button", { name: "Table view" }).click();
    const table = page.getByRole("table");
    await table.getByRole("button", { name: "is in a number range allocated to" }).click();
    await expect(page.getByText("Not confirmed")).toBeVisible();
    await expect(page.getByText("Inference", { exact: true })).toBeVisible();
    await expect(page.getByText(/A provider's inference, not an observation/)).toBeVisible();
    await expect(page.getByRole("link", { name: /phone/ }).first()).toBeVisible();
    await capture(page, "31-graph-edge-provenance");

    await page.getByLabel("Snapshot label").fill("After the first collection");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("After the first collection")).toBeVisible();

    await page.getByRole("button", { name: "Export graph" }).click();
    const download = page.waitForEvent("download");
    await page.getByRole("menuitem", { name: "Relationships (CSV)" }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(/\.edges\.csv$|edges\.csv$/);

    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Relationship Graph/ }).click();
    await page.getByRole("link", { name: new RegExp(CASE_TITLE) }).click();
    await expect(page.getByTestId("graph-canvas")).toBeVisible();
  });
});

test.describe.serial("Phase 8 network topology", () => {
  const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), "../../tests/fixtures/network");

  test("imported network data builds an inventory and a zoned topology", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/admin/scopes");
    await page.getByRole("button", { name: /Record a scope/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).fill("Test lab");
    await dialog.getByLabel("Authorised by").fill("E2E test owner");
    await dialog.getByLabel("Targets").fill("cidr 10.77.0.0/16");
    await dialog.getByLabel(/Written authorisation exists/).check();
    await dialog.getByRole("button", { name: "Record scope" }).click();
    await expect(dialog).toBeHidden();

    await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: /Network Topology/ }).click();
    await expect(page.getByText("How networks get here")).toBeVisible();
    await page.getByLabel("Internal network (scope)").selectOption({ label: "Test lab (nothing recorded yet)" });
    await page.getByRole("button", { name: "Import" }).click();

    for (const name of ["lldpd_lab_h1.json", "nmap_lab_hosts.xml"]) {
      await page.getByLabel("Network data file").setInputFiles({
        name,
        mimeType: "application/octet-stream",
        buffer: readFileSync(resolve(FIXTURES, name)),
      });
      await page.getByRole("button", { name: "Import file" }).click();
      await expect(page.getByText("Imported", { exact: true })).toBeVisible();
      await expect(page.getByText(name.endsWith(".xml") ? /^nmap_xml:/ : /^lldpd_json:/)).toBeVisible();
    }
    await capture(page, "32-network-import");

    await page.getByRole("button", { name: "Inventory" }).click();
    await expect(page.getByRole("link", { name: "lab-h1" })).toBeVisible();
    await expect(page.getByRole("link", { name: "lab-r1" })).toBeVisible();
    await expect(page.getByRole("link", { name: "10.77.0.2", exact: true })).toBeVisible();
    await capture(page, "33-network-inventory");

    await page.getByRole("button", { name: "Map" }).click();
    await expect(page.getByTestId("topology-canvas")).toBeVisible();
    await expect(page.getByText(/^Internal network: Test lab: \d+$/)).toBeVisible();
    await expect(page.getByRole("table")).toBeVisible();
    await capture(page, "34-network-topology");
  });
});

test.describe.serial("Phase 9 images, documents and maps", () => {
  const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), "../../tests/fixtures/files");

  test("a photo is analysed in isolation and its stated location is mapped with a caveat", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await nav.getByRole("link", { name: /Image and Document Intelligence/ }).click();
    await expect(page.getByText(/nothing in it is run, opened or fetched/)).toBeVisible();
    await page.getByLabel("Image or document").setInputFiles({
      name: "photo_gps.jpg",
      mimeType: "image/jpeg",
      buffer: readFileSync(resolve(FIXTURES, "photo_gps.jpg")),
    });
    await page.getByRole("button", { name: "Analyse" }).click();
    await expect(page).toHaveURL(/\/image-document\/[0-9a-f-]+$/);
    await expect(page.getByRole("heading", { name: "photo_gps.jpg" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "What the file says about itself" })).toBeVisible();
    await expect(page.getByText(/not proof that any person was there/).first()).toBeVisible();
    await capture(page, "35-image-profile");

    await nav.getByRole("link", { name: /Geospatial Intelligence/ }).click();
    await expect(page.getByText("No map tiles")).toBeVisible();
    await expect(page.getByLabel(/Stated in files \(1\)/)).toBeChecked();
    const map = page.getByRole("region", { name: "Map of locations in the evidence" });
    await expect(map.locator("path.leaflet-interactive")).toHaveCount(1);
    await map.locator("path.leaflet-interactive").click();
    await expect(page.getByText("51.50000, -0.12750")).toBeVisible();
    await expect(page.getByRole("link", { name: "Open the evidence" })).toBeVisible();
    // Offline mode: no tiles and no place search reach OpenStreetMap.
    await expect(page.getByLabel("Place name", { exact: true })).toHaveCount(0);
    await capture(page, "36-geospatial-map");
  });

  test("organisations, news and research share one section and read identifiers", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await nav.getByRole("link", { name: /Social and Media Intelligence/ }).click();
    await expect(page.getByRole("heading", { name: "Social and Media Intelligence" })).toBeVisible();
    for (const module of ["Organisation", "News mentions", "Published research"]) {
      await expect(page.getByRole("heading", { name: module, exact: true })).toBeVisible();
    }
    await expect(page.getByText(/candidates, not the organisation you mean/)).toBeVisible();
    // An ORCID iD with a valid check digit is read as one, here in offline mode.
    await page.getByLabel("Indicator to look up").fill("https://orcid.org/0000-0002-1825-0097");
    await page.getByRole("button", { name: "Look up" }).click();
    await expect(page.getByText(/ORCID iD/).first()).toBeVisible();
    await capture(page, "37-social-media");
  });
});

test.describe.serial("Phase 10 AI investigation", () => {
  test("a plan runs only once approved, collection waits for a decision, and findings are checked", async ({
    page,
  }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByRole("button", { name: /New investigation/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Title").fill("AI review");
    await dialog.getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: /AI review/ })).toBeVisible();
    await page.getByLabel("New indicator").fill("example.com");
    await page.getByRole("button", { name: "Add indicator" }).click();
    await expect(panel(page, "Indicators").getByText("example.com")).toBeVisible();

    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await nav.getByRole("link", { name: /AI Investigation Center/ }).click();
    await expect(page.getByText("Local-only mode is on", { exact: true })).toBeVisible();
    const caseSelect = page.getByLabel("Investigation", { exact: true });
    const caseValue = await caseSelect.locator("option", { hasText: "AI review" }).getAttribute("value");
    await caseSelect.selectOption(caseValue ?? "");
    await page.getByLabel("Model", { exact: true }).selectOption({ label: "Simulated model (scripted, for tests)" });
    await page.getByLabel("Objective").fill("What is known about example.com?");
    await capture(page, "38-ai-center");
    await page.getByRole("button", { name: "Prepare a plan" }).click();
    await page.waitForURL(/\/ai\/[0-9a-f-]+$/);
    await expect(page.getByText("Simulated session")).toBeVisible();

    // The worker plans; nothing runs until the plan is approved.
    const approve = page.getByRole("button", { name: "Approve the plan" });
    await expect(approve).toBeVisible({ timeout: 30_000 });
    await capture(page, "39-ai-plan");
    await approve.click();

    // Collection changes the case, so it waits for a decision.
    await expect(page.getByText("Waiting for your decision")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(/"indicator": "example.com"/)).toBeVisible();
    await page.getByRole("button", { name: "Approve", exact: true }).click();

    await expect(page.getByRole("heading", { name: "Report" })).toBeVisible({ timeout: 90_000 });
    await expect(page.getByText("Supported by evidence")).toBeVisible();
    await expect(page.getByText("Flagged: not supported")).toBeVisible();
    await expect(page.getByText("Cites no evidence.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Promote to a case finding" })).toHaveCount(0);
    await page.getByRole("heading", { name: "Report" }).evaluate((node) => node.scrollIntoView({ block: "start" }));
    await capture(page, "40-ai-report");
  });
});

test.describe.serial("Phase 11 monitoring", () => {
  test("a watch's first run is a baseline and an unchanged run raises no alert", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByRole("button", { name: /New investigation/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Title").fill("Brand watch");
    await dialog.getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: /Brand watch/ })).toBeVisible();

    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await nav.getByRole("link", { name: /Monitoring and Alerts/ }).click();
    await expect(page.getByRole("heading", { name: "Set up a watch" })).toBeVisible();
    const caseSelect = page.getByLabel("Investigation", { exact: true });
    const caseValue = await caseSelect.locator("option", { hasText: "Brand watch" }).getAttribute("value");
    await caseSelect.selectOption(caseValue ?? "");
    await page.getByLabel("Indicator", { exact: true }).fill("example.org");
    await page.getByLabel("Name").fill("example.org records");
    await expect(page.getByRole("checkbox", { name: "Webhook (not configured)" })).toBeDisabled();
    await capture(page, "41-monitoring");
    await page.getByRole("button", { name: "Start watching" }).click();
    await page.waitForURL(/\/monitoring\/watches\/[0-9a-f-]+$/);
    await expect(page.getByRole("heading", { name: "example.org records" })).toBeVisible();

    // The scheduler starts the run, the worker collects, the next pass compares.
    const runs = panel(page, "Runs");
    await expect(runs.getByText("Compared", { exact: true })).toHaveCount(1, { timeout: 60_000 });
    await expect(page.getByText("No alerts from this watch")).toBeVisible();

    await page.getByRole("button", { name: "Run now" }).click();
    await expect(runs.getByText("Compared", { exact: true })).toHaveCount(2, { timeout: 60_000 });
    await expect(page.getByText("No alerts from this watch")).toBeVisible();
    await capture(page, "42-watch");
  });
});

test.describe.serial("Phase 12 workflows and analytics", () => {
  test("a workflow is built, saved and run, and analytics count the run", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    await page.getByRole("button", { name: /New investigation/ }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Title").fill("Workflow journey");
    await dialog.getByRole("button", { name: "Create investigation" }).click();
    await expect(page.getByRole("heading", { name: /Workflow journey/ })).toBeVisible();

    const nav = page.getByRole("navigation", { name: "Main navigation" });
    await nav.getByRole("link", { name: /Workflows/ }).click();
    await page.getByRole("button", { name: "New workflow" }).click();
    await expect(page.getByRole("heading", { name: "New workflow" })).toBeVisible();
    await page.getByLabel("Name").fill("Look up and note");
    // From the example, keep the first lookup and the note.
    await page.getByRole("button", { name: "Stage 2: servers, Extract related" }).click();
    await page.getByRole("button", { name: "Remove" }).click();
    await page.getByRole("button", { name: "Stage 2: servers_lookup, Collect" }).click();
    await page.getByRole("button", { name: "Remove" }).click();
    await expect(page.getByRole("button", { name: "Stage 2: summary, Write a note" })).toContainText("Reads lookup");
    await capture(page, "43-workflow-builder");
    await page.getByRole("button", { name: "Save workflow" }).click();
    await page.waitForURL(/\/workflows\/[0-9a-f-]+$/);
    await expect(page.getByRole("heading", { name: "Look up and note" })).toBeVisible();

    const caseSelect = page.getByLabel("Investigation", { exact: true });
    const caseValue = await caseSelect.locator("option", { hasText: "Workflow journey" }).getAttribute("value");
    await caseSelect.selectOption(caseValue ?? "");
    await page.getByLabel("Indicators", { exact: true }).fill("example.org");
    await page.getByRole("button", { name: "Run version 1" }).click();
    await page.waitForURL(/\/workflows\/runs\/[0-9a-f-]+$/);

    // The worker collects (simulated provider, offline) and writes the note.
    await expect(page.getByRole("heading", { name: /Run of version 1/ })).toContainText("Completed", { timeout: 60_000 });
    await expect(page.getByRole("row", { name: /summary/ })).toContainText("Note written.");
    await expect(page.getByText(/simulated test data, not real findings/)).toBeVisible();
    await capture(page, "44-workflow-run");

    await nav.getByRole("link", { name: /Analytics/ }).click();
    await expect(page.getByRole("heading", { name: "Lookups per day" })).toBeVisible();
    const runs = page.getByText("Workflow runs", { exact: true }).locator("..");
    await expect(runs).not.toContainText(/^Workflow runs0$/);
    await capture(page, "45-analytics");
  });
});

test.describe.serial("Phase 13 reports and audit", () => {
  test("a report cites its evidence, matches its hash, and the audit log records it", async ({ page }) => {
    await signIn(page, ADMIN.username, ADMIN.password);
    await page.goto("/investigations");
    // The investigation the workflow journey collected into (simulated evidence).
    await page.getByRole("link", { name: /Workflow journey/ }).first().click();
    const tabs = page.getByRole("navigation", { name: "Investigation" });
    await tabs.getByRole("link", { name: "Reports" }).click();

    await page.getByLabel("Report", { exact: true }).selectOption("evidence");
    await page.getByLabel("Format", { exact: true }).selectOption("html");
    await page.getByLabel("Marking", { exact: true }).selectOption("amber");
    await page.getByRole("button", { name: "Generate" }).click();
    await expect(page.getByText(/^Generated: /)).toBeVisible();
    const row = page.getByRole("row", { name: /Evidence register/ }).first();
    await expect(row).toContainText("Simulated data");
    await expect(row).toContainText("TLP:AMBER");
    await capture(page, "46-reports");

    const download = page.waitForEvent("download");
    await row.getByRole("button", { name: /^Download / }).click();
    const file = await download;
    const path = await file.path();
    const content = readFileSync(path);
    const digest = createHash("sha256").update(content).digest("hex");
    await expect(row.getByTitle(digest)).toBeVisible();
    const html = content.toString("utf-8");
    expect(html).toContain("TLP:AMBER");
    expect(html).toContain("simulated test data");
    expect(html).toContain('id="E1"');
    expect(html).not.toContain("<script");

    await page.goto("/admin/audit");
    await page.getByLabel("Target", { exact: true }).selectOption("report");
    await expect(page.getByRole("row", { name: /report\.downloaded/ })).toBeVisible();
    await expect(page.getByRole("row", { name: /report\.generated/ })).toBeVisible();
    await capture(page, "47-audit-filters");
    const exported = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export CSV" }).click();
    const csv = readFileSync(await (await exported).path()).toString("utf-8");
    expect(csv).toContain("report.downloaded");
    expect(csv.split("\r\n")[0]).toContain("occurred_at,category,action,outcome");
  });
});
