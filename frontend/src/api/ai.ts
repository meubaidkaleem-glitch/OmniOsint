/** AI investigation sessions (Phase 10). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./client";
import type {
  AiConsentsOut,
  AiCredentialOut,
  AiPromotedOut,
  AiSessionDetailOut,
  AiSessionIn,
  AiSessionListOut,
  AiSessionOut,
  AiStatusOut,
  AiToolCallOut,
  AiTranscriptOut,
} from "./types";

export const aiKeys = {
  all: ["ai"] as const,
  status: ["ai", "status"] as const,
  sessions: (caseId: string) => ["ai", "sessions", caseId] as const,
  session: (id: string) => ["ai", "session", id] as const,
  transcript: (id: string) => ["ai", "transcript", id] as const,
  consent: (caseId: string) => ["ai", "consent", caseId] as const,
};

/** Statuses after which a session changes only when an analyst acts. */
export const SETTLED = new Set(["awaiting_approval", "completed", "failed", "cancelled"]);

export function useAiStatus(enabled = true) {
  return useQuery({
    queryKey: aiKeys.status,
    queryFn: ({ signal }) => api.get<AiStatusOut>("/ai/status", undefined, signal),
    enabled,
  });
}

export function useAiSessions(caseId: string, enabled = true) {
  return useQuery({
    queryKey: aiKeys.sessions(caseId),
    queryFn: ({ signal }) =>
      api.get<AiSessionListOut>("/ai/sessions", { investigation_id: caseId || undefined }, signal),
    enabled,
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => !SETTLED.has(item.status)) ? 3000 : false,
  });
}

export function useAiSession(id: string) {
  return useQuery({
    queryKey: aiKeys.session(id),
    queryFn: ({ signal }) => api.get<AiSessionDetailOut>(`/ai/sessions/${id}`, undefined, signal),
    // Poll while the worker is on it.
    refetchInterval: (query) => (query.state.data && SETTLED.has(query.state.data.status) ? false : 2500),
  });
}

export function useAiTranscript(id: string, enabled: boolean) {
  return useQuery({
    queryKey: aiKeys.transcript(id),
    queryFn: ({ signal }) => api.get<AiTranscriptOut>(`/ai/sessions/${id}/transcript`, undefined, signal),
    enabled,
  });
}

export function useConsent(caseId: string, enabled = true) {
  return useQuery({
    queryKey: aiKeys.consent(caseId),
    queryFn: ({ signal }) => api.get<AiConsentsOut>(`/ai/cases/${caseId}/consent`, undefined, signal),
    enabled: enabled && Boolean(caseId),
  });
}

function useRefresh() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: aiKeys.all });
}

export function useStartSession() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: AiSessionIn) => api.post<AiSessionOut>("/ai/sessions", body),
    onSuccess: () => refresh(),
  });
}

export function useGrantConsent(caseId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.put(`/ai/cases/${caseId}/consent`, { provider: "anthropic", acknowledged: true }),
    onSuccess: () => refresh(),
  });
}

export function useRevokeConsent(caseId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.delete(`/ai/cases/${caseId}/consent`),
    onSuccess: () => refresh(),
  });
}

export function useDecidePlan(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: { approve: boolean; steps?: number[]; note?: string }) =>
      api.post<AiSessionDetailOut>(`/ai/sessions/${id}/plan`, body),
    onSuccess: () => refresh(),
  });
}

export function useDecideToolCall(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: ({ callId, ...body }: { callId: string; approve: boolean; note?: string }) =>
      api.post<AiToolCallOut>(`/ai/sessions/${id}/tool-calls/${callId}`, body),
    onSuccess: () => refresh(),
  });
}

export function useCancelSession(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => api.post<AiSessionOut>(`/ai/sessions/${id}/cancel`),
    onSuccess: () => refresh(),
  });
}

export function usePromoteFinding(id: string) {
  const refresh = useRefresh();
  const client = useQueryClient();
  return useMutation({
    mutationFn: (index: number) => api.post<AiPromotedOut>(`/ai/sessions/${id}/findings/${index}/promote`),
    onSuccess: () => {
      void refresh();
      void client.invalidateQueries({ queryKey: ["cases"] });
    },
  });
}

/** Store or remove a model key (system:manage). The value is never returned. */
export function useSetAiCredential() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ name, value }: { name: string; value: string }) =>
      api.put<AiCredentialOut>(`/ai/credentials/${name}`, { value }),
    onSuccess: () => void client.invalidateQueries({ queryKey: aiKeys.status }),
  });
}

export function useRemoveAiCredential() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.delete<AiCredentialOut>(`/ai/credentials/${name}`),
    onSuccess: () => void client.invalidateQueries({ queryKey: aiKeys.status }),
  });
}
