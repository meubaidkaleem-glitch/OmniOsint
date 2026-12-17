/** The relationship graph API (Phase 7). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { caseKeys } from "@/api/cases";
import { api } from "@/api/client";
import type {
  AssertIn,
  AssertOut,
  AssessIn,
  DecideIn,
  GraphOut,
  MergeCandidateList,
  PathOut,
  ProposeIn,
  RelationshipDetailOut,
  RelationshipReviewIn,
  RelationTypeList,
  SnapshotDetailOut,
  SnapshotIn,
  SnapshotList,
  SnapshotOut,
} from "@/api/types";

/** What a graph is drawn from and which of it is shown. */
export interface GraphParams {
  depth: number;
  /** case: only evidence attached to the case; visible: everything the reader may see. */
  scope: "case" | "visible";
  statuses: string[];
  entityTypes: string[];
  relationTypes: string[];
  includeRejected: boolean;
  includeDerived: boolean;
  includeSimulated: boolean;
  minSources: number;
  maxNodes: number;
}

export const DEFAULT_GRAPH_PARAMS: GraphParams = {
  depth: 1,
  scope: "case",
  statuses: [],
  entityTypes: [],
  relationTypes: [],
  includeRejected: false,
  includeDerived: true,
  includeSimulated: true,
  minSources: 0,
  maxNodes: 300,
};

export function graphQuery(params: GraphParams) {
  return {
    depth: params.depth,
    scope: params.scope,
    statuses: params.statuses,
    entity_types: params.entityTypes,
    relation_types: params.relationTypes,
    include_rejected: params.includeRejected,
    include_derived: params.includeDerived,
    include_simulated: params.includeSimulated,
    min_sources: params.minSources,
    max_nodes: params.maxNodes,
  };
}

export const graphKeys = {
  all: ["graph"] as const,
  relationTypes: ["graph", "relation-types"] as const,
  caseGraph: (caseId: string, params: GraphParams) => ["graph", "case", caseId, params] as const,
  entityGraph: (entityId: string, params: GraphParams) => ["graph", "entity", entityId, params] as const,
  detail: (caseId: string, relationshipId: string) => ["graph", "detail", caseId, relationshipId] as const,
  candidates: (caseId: string) => ["graph", "candidates", caseId] as const,
  snapshots: (caseId: string) => ["graph", "snapshots", caseId] as const,
  snapshot: (snapshotId: string) => ["graph", "snapshot", snapshotId] as const,
  paths: (from: string, to: string, caseId: string | null, maxDepth: number) =>
    ["graph", "paths", from, to, caseId ?? "", maxDepth] as const,
};

export function useRelationTypes() {
  return useQuery({
    queryKey: graphKeys.relationTypes,
    queryFn: ({ signal }) => api.get<RelationTypeList>("/graph/relation-types", undefined, signal),
    staleTime: 5 * 60_000,
  });
}

export function useCaseGraph(caseId: string, params: GraphParams) {
  return useQuery({
    queryKey: graphKeys.caseGraph(caseId, params),
    queryFn: ({ signal }) =>
      api.get<GraphOut>(`/graph/investigations/${caseId}`, graphQuery(params), signal),
    enabled: Boolean(caseId),
  });
}

export function useEntityGraph(entityId: string, params: GraphParams) {
  return useQuery({
    queryKey: graphKeys.entityGraph(entityId, params),
    queryFn: ({ signal }) =>
      api.get<GraphOut>(`/graph/entities/${entityId}`, { ...graphQuery(params), scope: "visible" }, signal),
    enabled: Boolean(entityId),
  });
}

export function useRelationshipDetail(caseId: string, relationshipId: string | null) {
  return useQuery({
    queryKey: graphKeys.detail(caseId, relationshipId ?? ""),
    queryFn: ({ signal }) =>
      api.get<RelationshipDetailOut>(
        `/graph/investigations/${caseId}/relationships/${relationshipId}`,
        undefined,
        signal,
      ),
    enabled: Boolean(caseId && relationshipId),
  });
}

export function usePaths(
  from: string | null,
  to: string | null,
  caseId: string | null,
  maxDepth: number,
  params: GraphParams,
) {
  return useQuery({
    queryKey: [...graphKeys.paths(from ?? "", to ?? "", caseId, maxDepth), params],
    queryFn: ({ signal }) =>
      api.get<PathOut>(
        "/graph/paths",
        {
          ...graphQuery(params),
          from: from!,
          to: to!,
          investigation: caseId ?? undefined,
          max_depth: maxDepth,
        },
        signal,
      ),
    enabled: Boolean(from && to),
  });
}

function useGraphMutation<TBody, TResult>(caseId: string, request: (body: TBody) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: request,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: graphKeys.all });
      void client.invalidateQueries({ queryKey: caseKeys.detail(caseId) });
    },
  });
}

export function useAssertRelationship(caseId: string) {
  return useGraphMutation(caseId, (body: AssertIn) =>
    api.post<AssertOut>(`/graph/investigations/${caseId}/relationships`, body),
  );
}

export function useReviewRelationship(caseId: string, relationshipId: string) {
  return useGraphMutation(caseId, (body: RelationshipReviewIn) =>
    api.post(`/graph/investigations/${caseId}/relationships/${relationshipId}/reviews`, body),
  );
}

export function useAssessRelationship(caseId: string, relationshipId: string) {
  return useGraphMutation(caseId, (body: AssessIn) =>
    api.post<void>(`/graph/investigations/${caseId}/relationships/${relationshipId}/confidence`, body),
  );
}

export function useMergeCandidates(caseId: string) {
  return useQuery({
    queryKey: graphKeys.candidates(caseId),
    queryFn: ({ signal }) =>
      api.get<MergeCandidateList>(`/graph/investigations/${caseId}/candidates`, undefined, signal),
    enabled: Boolean(caseId),
  });
}

export function useProposeMerge(caseId: string) {
  return useGraphMutation(caseId, (body: ProposeIn) =>
    api.post(`/graph/investigations/${caseId}/candidates`, body),
  );
}

export function useDecideMerge(caseId: string) {
  return useGraphMutation(caseId, ({ candidateId, ...body }: DecideIn & { candidateId: string }) =>
    api.post(`/graph/investigations/${caseId}/candidates/${candidateId}/decision`, body),
  );
}

export function useUnmerge(caseId: string) {
  return useGraphMutation(caseId, ({ entityId, rationale }: { entityId: string; rationale: string }) =>
    api.post(`/graph/investigations/${caseId}/entities/${entityId}/unmerge`, { rationale }),
  );
}

export function useSnapshots(caseId: string) {
  return useQuery({
    queryKey: graphKeys.snapshots(caseId),
    queryFn: ({ signal }) => api.get<SnapshotList>(`/graph/investigations/${caseId}/snapshots`, undefined, signal),
    enabled: Boolean(caseId),
  });
}

export function useSnapshot(snapshotId: string | null) {
  return useQuery({
    queryKey: graphKeys.snapshot(snapshotId ?? ""),
    queryFn: ({ signal }) => api.get<SnapshotDetailOut>(`/graph/snapshots/${snapshotId}`, undefined, signal),
    enabled: Boolean(snapshotId),
  });
}

export function useSaveSnapshot(caseId: string) {
  return useGraphMutation(caseId, (body: SnapshotIn) =>
    api.post<SnapshotOut>(`/graph/investigations/${caseId}/snapshots`, body),
  );
}
