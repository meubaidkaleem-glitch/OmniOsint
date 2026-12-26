/** Figures over recorded collection and evidence (Phase 12). */
import { useQuery } from "@tanstack/react-query";

import { api } from "./client";
import type { GraphMeasuresOut, OverviewOut, SharedEntities } from "./types";

export function useOverview(days: number) {
  return useQuery({
    queryKey: ["analytics", "overview", days],
    queryFn: ({ signal }) => api.get<OverviewOut>("/analytics/overview", { days }, signal),
  });
}

export function useSharedEntities() {
  return useQuery({
    queryKey: ["analytics", "shared"],
    queryFn: ({ signal }) => api.get<SharedEntities>("/analytics/shared-entities", { limit: 50 }, signal),
  });
}

export function useGraphMeasures(caseId: string, depth: number) {
  return useQuery({
    queryKey: ["analytics", "graph", caseId, depth],
    queryFn: ({ signal }) =>
      api.get<GraphMeasuresOut>(`/analytics/cases/${caseId}/graph`, { depth }, signal),
    enabled: Boolean(caseId),
  });
}
