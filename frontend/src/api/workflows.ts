/** Saved workflows and their runs (Phase 12). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./client";
import type {
  RunDetailOut,
  RunIn,
  RunList,
  RunOut,
  StageCatalogueOut,
  WorkflowDetailOut,
  WorkflowIn,
  WorkflowList,
  WorkflowPatch,
} from "./types";

export const workflowKeys = {
  all: ["workflows"] as const,
  catalogue: ["workflows", "stages"] as const,
  list: (archived: boolean) => ["workflows", "list", archived] as const,
  detail: (id: string) => ["workflows", "detail", id] as const,
  runs: (filter: RunFilter) => ["workflows", "runs", filter] as const,
  run: (id: string) => ["workflows", "run", id] as const,
};

export interface RunFilter {
  workflow_id?: string;
  investigation_id?: string;
  status?: string;
}

const ACTIVE = new Set(["queued", "running"]);

export function useStageCatalogue() {
  return useQuery({
    queryKey: workflowKeys.catalogue,
    queryFn: ({ signal }) => api.get<StageCatalogueOut>("/workflows/stages", undefined, signal),
    staleTime: Infinity,
  });
}

export function useWorkflows(includeArchived: boolean) {
  return useQuery({
    queryKey: workflowKeys.list(includeArchived),
    queryFn: ({ signal }) =>
      api.get<WorkflowList>("/workflows", { include_archived: includeArchived }, signal),
  });
}

export function useWorkflow(id: string, enabled = true) {
  return useQuery({
    queryKey: workflowKeys.detail(id),
    queryFn: ({ signal }) => api.get<WorkflowDetailOut>(`/workflows/${id}`, undefined, signal),
    enabled: enabled && Boolean(id),
  });
}

export function useRuns(filter: RunFilter) {
  return useQuery({
    queryKey: workflowKeys.runs(filter),
    queryFn: ({ signal }) => api.get<RunList>("/workflows/runs", { ...filter, limit: 100 }, signal),
    // The worker advances runs in the background.
    refetchInterval: (query) => (query.state.data?.items.some((run) => ACTIVE.has(run.status)) ? 3000 : 15_000),
  });
}

export function useRun(id: string) {
  return useQuery({
    queryKey: workflowKeys.run(id),
    queryFn: ({ signal }) => api.get<RunDetailOut>(`/workflows/runs/${id}`, undefined, signal),
    refetchInterval: (query) => {
      const data = query.state.data;
      if (!data) return false;
      if (ACTIVE.has(data.status)) return 2000;
      return false;
    },
  });
}

function useRefresh() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: workflowKeys.all });
}

export function useCreateWorkflow() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: WorkflowIn) => api.post<WorkflowDetailOut>("/workflows", body),
    onSuccess: () => refresh(),
  });
}

export function useUpdateWorkflow(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: WorkflowPatch) => api.patch<WorkflowDetailOut>(`/workflows/${id}`, body),
    onSuccess: () => refresh(),
  });
}

export function useStartRun(workflowId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: RunIn) => api.post<RunOut>(`/workflows/${workflowId}/runs`, body),
    onSuccess: () => refresh(),
  });
}

export function useCancelRun(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.post<RunDetailOut>(`/workflows/runs/${id}/cancel`),
    onSuccess: () => refresh(),
  });
}

export function useRetryRun(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.post<RunDetailOut>(`/workflows/runs/${id}/retry`),
    onSuccess: () => refresh(),
  });
}
