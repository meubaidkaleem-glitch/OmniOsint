/** Monitoring watches, alerts and entity history (Phase 11). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./client";
import type {
  AlertDetailOut,
  AlertList,
  AlertOut,
  AlertStatusIn,
  AlertSummaryOut,
  HistoryComparisonOut,
  HistoryTimelineOut,
  MonitoringCredentialOut,
  MonitoringSettingsOut,
  TestNotificationOut,
  WatchIn,
  WatchList,
  WatchOut,
  WatchPatch,
  WatchRunList,
} from "./types";

export const monitoringKeys = {
  all: ["monitoring"] as const,
  settings: ["monitoring", "settings"] as const,
  summary: ["monitoring", "summary"] as const,
  watches: (caseId: string) => ["monitoring", "watches", caseId] as const,
  watch: (id: string) => ["monitoring", "watch", id] as const,
  runs: (id: string) => ["monitoring", "runs", id] as const,
  alerts: (filter: AlertFilter) => ["monitoring", "alerts", filter] as const,
  alert: (id: string) => ["monitoring", "alert", id] as const,
};

export const historyKeys = {
  timeline: (entityId: string, simulated: boolean) => ["history", entityId, simulated] as const,
  compare: (earlier: string, later: string) => ["history", "compare", earlier, later] as const,
};

export interface AlertFilter {
  investigation_id?: string;
  watch_id?: string;
  status?: string[];
  severity?: string[];
}

export function useMonitoringSettings(enabled = true) {
  return useQuery({
    queryKey: monitoringKeys.settings,
    queryFn: ({ signal }) => api.get<MonitoringSettingsOut>("/monitoring/settings", undefined, signal),
    enabled,
  });
}

/** Open alerts by severity; refreshed every minute for the navigation badge. */
export function useAlertSummary(enabled = true) {
  return useQuery({
    queryKey: monitoringKeys.summary,
    queryFn: ({ signal }) => api.get<AlertSummaryOut>("/monitoring/alerts/summary", undefined, signal),
    enabled,
    refetchInterval: 60_000,
  });
}

export function useWatches(caseId: string, enabled = true) {
  return useQuery({
    queryKey: monitoringKeys.watches(caseId),
    queryFn: ({ signal }) =>
      api.get<WatchList>("/monitoring/watches", { investigation_id: caseId || undefined, limit: 200 }, signal),
    enabled,
  });
}

export function useWatch(id: string) {
  return useQuery({
    queryKey: monitoringKeys.watch(id),
    queryFn: ({ signal }) => api.get<WatchOut>(`/monitoring/watches/${id}`, undefined, signal),
    // The scheduler changes it in the background: refresh while it is enabled.
    refetchInterval: (query) => (query.state.data?.enabled ? 10_000 : false),
  });
}

export function useWatchRuns(id: string) {
  return useQuery({
    queryKey: monitoringKeys.runs(id),
    queryFn: ({ signal }) => api.get<WatchRunList>(`/monitoring/watches/${id}/runs`, { limit: 50 }, signal),
    // Quickly while a run is collecting; otherwise now and then, as the
    // scheduler starts runs in the background.
    refetchInterval: (query) => (query.state.data?.items.some((run) => run.status === "collecting") ? 3000 : 10_000),
  });
}

export function useAlerts(filter: AlertFilter) {
  return useQuery({
    queryKey: monitoringKeys.alerts(filter),
    queryFn: ({ signal }) => api.get<AlertList>("/monitoring/alerts", { ...filter, limit: 100 }, signal),
  });
}

export function useAlert(id: string) {
  return useQuery({
    queryKey: monitoringKeys.alert(id),
    queryFn: ({ signal }) => api.get<AlertDetailOut>(`/monitoring/alerts/${id}`, undefined, signal),
  });
}

function useRefresh() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: monitoringKeys.all });
}

export function useCreateWatch() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: WatchIn) => api.post<WatchOut>("/monitoring/watches", body),
    onSuccess: () => refresh(),
  });
}

export function useUpdateWatch(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: WatchPatch) => api.patch<WatchOut>(`/monitoring/watches/${id}`, body),
    onSuccess: () => refresh(),
  });
}

export function useRunWatch(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.post<WatchOut>(`/monitoring/watches/${id}/run`),
    onSuccess: () => refresh(),
  });
}

export function useDeleteWatch() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (id: string) => api.delete(`/monitoring/watches/${id}`),
    onSuccess: () => refresh(),
  });
}

export function useSetAlertStatus(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: AlertStatusIn) => api.post<AlertOut>(`/monitoring/alerts/${id}/status`, body),
    onSuccess: () => refresh(),
  });
}

/** Store or remove a notification secret (system:manage). The value is never returned. */
export function useSetMonitoringCredential() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: ({ name, value }: { name: string; value: string }) =>
      api.put<MonitoringCredentialOut>(`/monitoring/credentials/${name}`, { value }),
    onSuccess: () => refresh(),
  });
}

export function useRemoveMonitoringCredential() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (name: string) => api.delete<MonitoringCredentialOut>(`/monitoring/credentials/${name}`),
    onSuccess: () => refresh(),
  });
}

export function useTestNotification() {
  return useMutation({
    mutationFn: (channel: string) => api.post<TestNotificationOut>("/monitoring/test-notification", { channel }),
  });
}

export function useTimeline(entityId: string, includeSimulated: boolean) {
  return useQuery({
    queryKey: historyKeys.timeline(entityId, includeSimulated),
    queryFn: ({ signal }) =>
      api.get<HistoryTimelineOut>(`/history/entities/${entityId}`, { include_simulated: includeSimulated }, signal),
    enabled: Boolean(entityId),
  });
}

export function useComparison(earlier: string, later: string) {
  return useQuery({
    queryKey: historyKeys.compare(earlier, later),
    queryFn: ({ signal }) => api.get<HistoryComparisonOut>("/history/compare", { earlier, later }, signal),
    enabled: Boolean(earlier && later && earlier !== later),
  });
}
