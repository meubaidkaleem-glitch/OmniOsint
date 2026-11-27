/** TanStack Query hooks for investigations (Phase 3). */
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./client";
import { queryKeys } from "./queries";
import type {
  ActivityList,
  CaseDetailOut,
  CaseEntityList,
  CaseEvidenceDetailOut,
  CaseIn,
  CaseListOut,
  CaseOut,
  CaseRequestList,
  CaseStatus,
  CaseUpdateIn,
  CompareOut,
  FindingIn,
  FindingList,
  FindingOut,
  FindingUpdateIn,
  IndicatorOut,
  MemberOut,
  NoteIn,
  NoteList,
  NoteOut,
  RawOut,
  ResultListOut,
  ResultRowOut,
  ReviewIn,
  ReviewOut,
  ScopeOut,
  TimelineOut,
} from "./types";

export interface CaseFilters {
  q?: string;
  status?: CaseStatus[];
  tag?: string;
  created_from?: string;
  created_to?: string;
  sort?: "updated" | "created" | "title" | "reference";
  deleted?: boolean;
  offset?: number;
  limit?: number;
}

export interface ResultFilters {
  q?: string;
  kind?: string;
  source?: string;
  entity_type?: string;
  verification?: string;
  simulated?: string;
  sort?: string;
  order?: "asc" | "desc";
  offset?: number;
  limit?: number;
}

export const caseKeys = {
  all: ["cases"] as const,
  list: (filters: CaseFilters) => ["cases", "list", filters] as const,
  detail: (id: string) => ["cases", id] as const,
  part: (id: string, part: string, extra?: unknown) => ["cases", id, part, extra] as const,
};

function casePath(id: string, part = ""): string {
  return `/investigations/${encodeURIComponent(id)}${part}`;
}

/** Query parameters with repeated keys (status=a&status=b) are built by hand. */
function listQuery(filters: CaseFilters): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value === undefined || value === "" || value === false) continue;
    if (Array.isArray(value)) value.forEach((item) => params.append(key, String(item)));
    else params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

export function useCases(filters: CaseFilters, enabled = true) {
  return useQuery({
    queryKey: caseKeys.list(filters),
    queryFn: ({ signal }) => api.get<CaseListOut>(`/investigations${listQuery(filters)}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useCase(id: string) {
  return useQuery({
    queryKey: caseKeys.detail(id),
    queryFn: ({ signal }) => api.get<CaseDetailOut>(casePath(id), undefined, signal),
    enabled: Boolean(id),
  });
}

/** Invalidate everything about one case, plus lists and the dashboard. */
function useCaseRefresh() {
  const client = useQueryClient();
  return async (id?: string) => {
    await client.invalidateQueries({ queryKey: caseKeys.all });
    if (id) await client.invalidateQueries({ queryKey: caseKeys.detail(id) });
    await client.invalidateQueries({ queryKey: queryKeys.dashboard });
  };
}

export function useCreateCase() {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (body: CaseIn) => api.post<CaseDetailOut>("/investigations", body),
    onSuccess: () => refresh(),
  });
}

export function useUpdateCase(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (body: CaseUpdateIn) => api.patch<CaseDetailOut>(casePath(id), body),
    onSuccess: () => refresh(id),
  });
}

export type CaseAction =
  | { action: "status"; status: CaseStatus; reason?: string }
  | { action: "archive" }
  | { action: "reopen"; reason?: string }
  | { action: "duplicate"; title?: string }
  | { action: "delete" }
  | { action: "restore" };

export function useCaseAction(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (input: CaseAction): Promise<CaseDetailOut | CaseOut> => {
      switch (input.action) {
        case "status":
          return api.post<CaseDetailOut>(casePath(id, "/status"), { status: input.status, reason: input.reason });
        case "archive":
          return api.post<CaseDetailOut>(casePath(id, "/archive"));
        case "reopen":
          return api.post<CaseDetailOut>(casePath(id, "/reopen"), { reason: input.reason });
        case "duplicate":
          return api.post<CaseDetailOut>(casePath(id, "/duplicate"), input.title ? { title: input.title } : {});
        case "delete":
          return api.delete<CaseOut>(casePath(id));
        case "restore":
          return api.post<CaseOut>(casePath(id, "/restore"));
      }
    },
    onSuccess: () => refresh(id),
  });
}

export function useSetMember(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (body: { user: string; role: string }) => api.put<MemberOut>(casePath(id, "/members"), body),
    onSuccess: () => refresh(id),
  });
}

export function useRemoveMember(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (user: string) => api.delete(casePath(id, `/members/${encodeURIComponent(user)}`)),
    onSuccess: () => refresh(id),
  });
}

export function useAttachScope(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (scopeId: string) => api.post<ScopeOut>(casePath(id, "/scopes"), { scope_id: scopeId }),
    onSuccess: () => refresh(id),
  });
}

export function useDetachScope(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (scopeId: string) => api.delete(casePath(id, `/scopes/${scopeId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useAddIndicator(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (body: { input: string; type?: string | null; note?: string | null }) =>
      api.post<IndicatorOut>(casePath(id, "/indicators"), body),
    onSuccess: () => refresh(id),
  });
}

export function useRemoveIndicator(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (indicatorId: string) => api.delete(casePath(id, `/indicators/${indicatorId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useCaseRequests(id: string) {
  return useQuery({
    queryKey: caseKeys.part(id, "requests"),
    queryFn: ({ signal }) => api.get<CaseRequestList>(casePath(id, "/requests"), { limit: 50 }, signal),
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => ["pending", "running", "awaiting_approval"].includes(item.request.status))
        ? 3000
        : false,
  });
}

export function useCaseResults(id: string, filters: ResultFilters) {
  return useQuery({
    queryKey: caseKeys.part(id, "results", filters),
    queryFn: ({ signal }) =>
      api.get<ResultListOut>(casePath(id, "/evidence"), filters as Record<string, string | number>, signal),
    placeholderData: keepPreviousData,
  });
}

export function useCaseEvidence(id: string, evidenceId: string | null) {
  return useQuery({
    queryKey: caseKeys.part(id, "evidence", evidenceId),
    queryFn: ({ signal }) => api.get<CaseEvidenceDetailOut>(casePath(id, `/evidence/${evidenceId}`), undefined, signal),
    enabled: Boolean(evidenceId),
  });
}

export function useCaseRaw(id: string, evidenceId: string, unmasked: boolean, enabled: boolean) {
  return useQuery({
    queryKey: caseKeys.part(id, "raw", { evidenceId, unmasked }),
    queryFn: ({ signal }) =>
      api.get<RawOut>(casePath(id, `/evidence/${evidenceId}/raw`), { unmasked: unmasked || undefined }, signal),
    enabled,
    retry: false,
  });
}

export function useAttachEvidence(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (body: { evidence_id: string; note?: string | null }) =>
      api.post<ResultRowOut>(casePath(id, "/evidence"), body),
    onSuccess: () => refresh(id),
  });
}

export function useDetachEvidence(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (evidenceId: string) => api.delete(casePath(id, `/evidence/${evidenceId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useReviewEvidence(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: ({ evidenceId, ...body }: ReviewIn & { evidenceId: string }) =>
      api.post<ReviewOut>(casePath(id, `/evidence/${evidenceId}/reviews`), body),
    onSuccess: () => refresh(id),
  });
}

export function useFindings(id: string) {
  return useQuery({
    queryKey: caseKeys.part(id, "findings"),
    queryFn: ({ signal }) => api.get<FindingList>(casePath(id, "/findings"), undefined, signal),
  });
}

export function useSaveFinding(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (input: { findingId?: string; body: FindingIn | FindingUpdateIn }) =>
      input.findingId
        ? api.patch<FindingOut>(casePath(id, `/findings/${input.findingId}`), input.body)
        : api.post<FindingOut>(casePath(id, "/findings"), input.body),
    onSuccess: () => refresh(id),
  });
}

export function useFindingEvidence(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (input: { findingId: string; evidenceId: string; cite: boolean }) =>
      input.cite
        ? api.post<FindingOut>(casePath(id, `/findings/${input.findingId}/evidence`), { evidence_id: input.evidenceId })
        : api.delete<FindingOut>(casePath(id, `/findings/${input.findingId}/evidence/${input.evidenceId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useDeleteFinding(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (findingId: string) => api.delete(casePath(id, `/findings/${findingId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useNotes(id: string, target?: { type: string; id: string }) {
  return useQuery({
    queryKey: caseKeys.part(id, "notes", target),
    queryFn: ({ signal }) =>
      api.get<NoteList>(
        casePath(id, "/notes"),
        target ? { target_type: target.type, target_id: target.id } : undefined,
        signal,
      ),
  });
}

export function useSaveNote(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (input: { noteId?: string; body: NoteIn }) =>
      input.noteId
        ? api.patch<NoteOut>(casePath(id, `/notes/${input.noteId}`), { body: input.body.body })
        : api.post<NoteOut>(casePath(id, "/notes"), input.body),
    onSuccess: () => refresh(id),
  });
}

export function useDeleteNote(id: string) {
  const refresh = useCaseRefresh();
  return useMutation({
    mutationFn: (noteId: string) => api.delete(casePath(id, `/notes/${noteId}`)),
    onSuccess: () => refresh(id),
  });
}

export function useCaseActivity(id: string, cursor: string | null) {
  return useQuery({
    queryKey: caseKeys.part(id, "activity", cursor),
    queryFn: ({ signal }) =>
      api.get<ActivityList>(casePath(id, "/activity"), { limit: 50, cursor: cursor ?? undefined }, signal),
    placeholderData: keepPreviousData,
  });
}

export function useCaseTimeline(id: string) {
  return useQuery({
    queryKey: caseKeys.part(id, "timeline"),
    queryFn: ({ signal }) => api.get<TimelineOut>(casePath(id, "/timeline"), undefined, signal),
  });
}

export function useCaseEntities(id: string) {
  return useQuery({
    queryKey: caseKeys.part(id, "entities"),
    queryFn: ({ signal }) => api.get<CaseEntityList>(casePath(id, "/entities"), undefined, signal),
  });
}

export function useCompare(a: string, b: string) {
  return useQuery({
    queryKey: ["cases", "compare", a, b],
    queryFn: ({ signal }) => api.get<CompareOut>("/investigations/compare", { a, b }, signal),
    enabled: Boolean(a && b && a !== b),
    retry: false,
  });
}
