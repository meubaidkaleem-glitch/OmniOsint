import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { monitoringKeys } from "@/api/monitoring";
import type { AlertSummaryOut } from "@/api/types";
import { useUiStore } from "@/stores/ui";
import { shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

import { alertNotice } from "./AlertNotifier";

/** A stand-in for the browser's Notification API that records what was shown. */
function stubNotifications(permission: NotificationPermission, answer: NotificationPermission) {
  const shown: { title: string; body?: string }[] = [];
  class FakeNotification {
    static permission = permission;
    static requestPermission = vi.fn(() => {
      FakeNotification.permission = answer;
      return Promise.resolve(answer);
    });
    onclick: (() => void) | null = null;
    constructor(title: string, options?: NotificationOptions) {
      shown.push({ title, body: options?.body });
    }
    close() {}
  }
  vi.stubGlobal("Notification", FakeNotification);
  return { shown, FakeNotification };
}

const summary = (total: number, high = 0): AlertSummaryOut => ({
  open: high ? { high } : {},
  total_open: total,
});

describe("alert notifications", () => {
  beforeEach(() => {
    window.localStorage.clear();
    useUiStore.setState({ alertNotifications: false });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("words a rise in counts only, and stays quiet otherwise", () => {
    expect(alertNotice(summary(1), summary(3, 1))).toBe("2 new alerts. 3 open, 1 high.");
    expect(alertNotice(summary(0), summary(1))).toBe("1 new alert. 1 open.");
    expect(alertNotice(summary(3), summary(3))).toBeNull();
    expect(alertNotice(summary(3), summary(1))).toBeNull();
  });

  it("is turned on under My account only once the browser allows it", async () => {
    const { FakeNotification } = stubNotifications("default", "granted");
    mockApi({ ...shellHandlers(), "GET /auth/sessions": { body: { items: [] } } });
    renderApp("/admin/account");
    const box = await screen.findByRole("checkbox", { name: /Notify me of new monitoring alerts/ });
    await userEvent.click(box);
    await waitFor(() => expect(box).toBeChecked());
    expect(FakeNotification.requestPermission).toHaveBeenCalledOnce();
    expect(window.localStorage.getItem("omniosint.notify.alerts")).toBe("1");
  });

  it("explains a refusal and leaves the setting off", async () => {
    stubNotifications("default", "denied");
    mockApi({ ...shellHandlers(), "GET /auth/sessions": { body: { items: [] } } });
    renderApp("/admin/account");
    const box = await screen.findByRole("checkbox", { name: /Notify me of new monitoring alerts/ });
    await userEvent.click(box);
    expect(await screen.findByText("Notifications are blocked")).toBeInTheDocument();
    expect(box).not.toBeChecked();
    expect(useUiStore.getState().alertNotifications).toBe(false);
  });

  it("notifies when open alerts rise, never for those open at load", async () => {
    const { shown } = stubNotifications("granted", "granted");
    useUiStore.setState({ alertNotifications: true });
    mockApi({ ...shellHandlers(), "GET /monitoring/alerts/summary": { body: summary(2) } });
    const { client } = renderApp("/");
    await waitFor(() => expect(client.getQueryData(monitoringKeys.summary)).toEqual(summary(2)));
    expect(shown).toEqual([]);
    client.setQueryData(monitoringKeys.summary, summary(4, 1));
    await waitFor(() =>
      expect(shown).toEqual([{ title: "OmniOSINT monitoring", body: "2 new alerts. 4 open, 1 high." }]),
    );
    client.setQueryData(monitoringKeys.summary, summary(3, 1));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(shown).toHaveLength(1);
  });
});
