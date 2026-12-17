import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ApiError, api } from "@/api/client";
import type { EntityList, ModuleList, ProfileOut, SbomImportOut, SbomList } from "@/api/types";

export const intelligenceKeys = {
  modules: ["intelligence", "modules"] as const,
  profile: (entityId: string, module?: string) => ["intelligence", "profile", entityId, module ?? ""] as const,
  lookup: (module: string, value: string) => ["intelligence", "lookup", module, value] as const,
  recent: (types: readonly string[]) => ["intelligence", "recent", ...types] as const,
  sboms: ["software", "sboms"] as const,
};

export function useModules() {
  return useQuery({
    queryKey: intelligenceKeys.modules,
    queryFn: ({ signal }) => api.get<ModuleList>("/intelligence/modules", undefined, signal),
    staleTime: 30_000,
  });
}

/** An entity's profile in `module`, or in its main module when none is given. */
export function useProfile(entityId: string, module?: string) {
  return useQuery({
    queryKey: intelligenceKeys.profile(entityId, module),
    queryFn: ({ signal }) =>
      api.get<ProfileOut>(`/intelligence/profiles/${entityId}`, module ? { module } : undefined, signal),
    enabled: Boolean(entityId),
  });
}

/** The profile a module already has for `value`, or `null` when nothing is known yet. */
export function useProfileLookup(module: string | null, value: string | null) {
  return useQuery({
    queryKey: intelligenceKeys.lookup(module ?? "", value ?? ""),
    queryFn: async ({ signal }) => {
      try {
        return await api.get<ProfileOut>("/intelligence/profiles", { module: module!, value: value! }, signal);
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) return null;
        throw error;
      }
    },
    enabled: Boolean(module && value),
  });
}

/** Entities of the given types collected most recently, newest first. */
export function useRecentEntities(types: readonly string[]) {
  return useQuery({
    queryKey: intelligenceKeys.recent(types),
    queryFn: async ({ signal }) => {
      const lists = await Promise.all(
        types.map((type) => api.get<EntityList>("/entities", { type, limit: 10 }, signal)),
      );
      return lists
        .flatMap((list) => list.items)
        .sort((a, b) => (b.last_observed_at ?? "").localeCompare(a.last_observed_at ?? ""))
        .slice(0, 12);
    },
    enabled: types.length > 0,
  });
}

/** SBOMs imported so far, newest first. */
export function useSboms() {
  return useQuery({
    queryKey: intelligenceKeys.sboms,
    queryFn: ({ signal }) => api.get<SbomList>("/software/sboms", { limit: 20 }, signal),
  });
}

export interface SbomUpload {
  file: File;
  check: boolean;
  investigationId?: string;
}

/** Import an SBOM file; its OSV check is queued unless `check` is false. */
export function useImportSbom() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ file, check, investigationId }: SbomUpload) =>
      api.upload<SbomImportOut>("/software/sboms", file, {
        file_name: file.name,
        check,
        investigation_id: investigationId,
      }),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: intelligenceKeys.sboms });
      void client.invalidateQueries({ queryKey: ["intelligence", "recent"] });
    },
  });
}
