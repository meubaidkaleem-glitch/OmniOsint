/** Maps and places (Phase 9). */
import { useMutation, useQuery } from "@tanstack/react-query";

import { api } from "@/api/client";
import type { GeoSettingsOut, MapPointsOut, PlaceSearchOut } from "@/api/types";

export type MapLayer = "stated_in_file" | "ip_estimate" | "place";

export interface PointFilter {
  caseId: string;
  layers: readonly MapLayer[];
  since: string;
  until: string;
}

export const geoKeys = {
  settings: ["geo", "settings"] as const,
  points: (filter: PointFilter) => ["geo", "points", filter] as const,
};

export function useGeoSettings(enabled = true) {
  return useQuery({
    queryKey: geoKeys.settings,
    queryFn: ({ signal }) => api.get<GeoSettingsOut>("/geo/settings", undefined, signal),
    enabled,
  });
}

export function useMapPoints(filter: PointFilter, enabled = true) {
  return useQuery({
    queryKey: geoKeys.points(filter),
    queryFn: ({ signal }) =>
      api.get<MapPointsOut>(
        "/geo/points",
        {
          investigation_id: filter.caseId || undefined,
          layer: filter.layers,
          since: filter.since ? `${filter.since}T00:00:00Z` : undefined,
          until: filter.until ? `${filter.until}T23:59:59Z` : undefined,
        },
        signal,
      ),
    enabled: enabled && filter.layers.length > 0,
  });
}

/** Look up a place by name. Sent to OpenStreetMap only when the analyst submits it. */
export function usePlaceSearch() {
  return useMutation({
    mutationFn: (text: string) => api.get<PlaceSearchOut>("/geo/search", { q: text }),
  });
}
