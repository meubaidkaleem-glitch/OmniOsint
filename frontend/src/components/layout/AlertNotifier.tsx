import { useEffect, useRef } from "react";
import { useNavigate } from "react-router";

import { useAlertSummary } from "@/api/monitoring";
import type { AlertSummaryOut } from "@/api/types";
import { useUiStore } from "@/stores/ui";

/** Whether this browser can show system notifications at all. */
export function notificationsSupported(): boolean {
  return typeof window !== "undefined" && "Notification" in window;
}

/**
 * The text of a notification for a rise in open alerts, or null when there is
 * nothing new. Counts only: no case, watch or indicator ever reaches the
 * operating system's notification centre.
 */
export function alertNotice(previous: AlertSummaryOut, current: AlertSummaryOut): string | null {
  const added = current.total_open - previous.total_open;
  if (added <= 0) return null;
  const high = current.open.high ?? 0;
  return (
    `${added} new alert${added === 1 ? "" : "s"}. ${current.total_open} open` +
    (high ? `, ${high} high.` : ".")
  );
}

/**
 * Raises a system notification when the number of open monitoring alerts rises,
 * if the user turned this on under My account and the browser allows it. The
 * first summary after loading is the baseline, so opening the interface never
 * notifies about alerts that were already open.
 */
export function AlertNotifier() {
  const enabled = useUiStore((state) => state.alertNotifications);
  const summary = useAlertSummary();
  const previous = useRef<AlertSummaryOut | null>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const current = summary.data;
    if (!current) return;
    const before = previous.current;
    previous.current = current;
    if (!before || !enabled || !notificationsSupported()) return;
    if (Notification.permission !== "granted") return;
    const body = alertNotice(before, current);
    if (!body) return;
    const notification = new Notification("OmniOSINT monitoring", {
      body,
      tag: "omniosint-alerts",
    });
    notification.onclick = () => {
      window.focus();
      void navigate("/monitoring");
      notification.close();
    };
  }, [summary.data, enabled, navigate]);

  return null;
}
