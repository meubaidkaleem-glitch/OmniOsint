/** The network topology API (Phase 8). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "@/api/client";
import type { ImportOut, InventoryOut, NetworkList, TopologyOut } from "@/api/types";

export const topologyKeys = {
  all: ["topology"] as const,
  networks: ["topology", "networks"] as const,
  inventory: (scopeId: string) => ["topology", "inventory", scopeId] as const,
  network: (scopeId: string, includePublic: boolean) => ["topology", "network", scopeId, includePublic] as const,
  case: (caseId: string, includePublic: boolean) => ["topology", "case", caseId, includePublic] as const,
};

export function useNetworks(enabled = true) {
  return useQuery({
    queryKey: topologyKeys.networks,
    queryFn: ({ signal }) => api.get<NetworkList>("/topology/networks", undefined, signal),
    enabled,
  });
}

export function useInventory(scopeId: string | null) {
  return useQuery({
    queryKey: topologyKeys.inventory(scopeId ?? ""),
    queryFn: ({ signal }) => api.get<InventoryOut>(`/topology/networks/${scopeId}/inventory`, undefined, signal),
    enabled: scopeId !== null,
  });
}

export function useNetworkTopology(scopeId: string | null, includePublic: boolean) {
  return useQuery({
    queryKey: topologyKeys.network(scopeId ?? "", includePublic),
    queryFn: ({ signal }) =>
      api.get<TopologyOut>(`/topology/networks/${scopeId}`, { include_public: includePublic }, signal),
    enabled: scopeId !== null,
  });
}

export function useCaseTopology(caseId: string | null, includePublic: boolean) {
  return useQuery({
    queryKey: topologyKeys.case(caseId ?? "", includePublic),
    queryFn: ({ signal }) =>
      api.get<TopologyOut>(`/topology/investigations/${caseId}`, { include_public: includePublic }, signal),
    enabled: caseId !== null,
  });
}

export interface NetworkImport {
  scopeId: string;
  file: File;
  format?: string;
  deviceName?: string;
  deviceType?: string;
  investigationId?: string;
}

/** Import a network data file into a scope's network. Nothing is contacted. */
export function useImportNetworkData() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ scopeId, file, format, deviceName, deviceType, investigationId }: NetworkImport) =>
      api.upload<ImportOut>(
        `/topology/networks/${scopeId}/imports`,
        file,
        {
          file_name: file.name,
          format: format || undefined,
          device_name: deviceName || undefined,
          device_type: deviceType || undefined,
          investigation_id: investigationId || undefined,
        },
        "application/octet-stream",
      ),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: topologyKeys.all });
    },
  });
}
