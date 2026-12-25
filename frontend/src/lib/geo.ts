/** Map helpers that need no map: layer names, colours and clustering. */
import type { MapPointOut } from "@/api/types";
import type { MapLayer } from "@/api/geo";

export const LAYERS: ReadonlyArray<{ key: MapLayer; label: string; colour: string; help: string }> = [
  {
    key: "stated_in_file",
    label: "Stated in files",
    colour: "#f59e0b",
    help: "GPS coordinates written into submitted images: the file's claim, not proof anyone was there.",
  },
  {
    key: "ip_estimate",
    label: "IP estimates",
    colour: "#38bdf8",
    help: "Where geolocation databases place an address block; drawn with the database's precision.",
  },
  {
    key: "place",
    label: "Place names",
    colour: "#a78bfa",
    help: "What OpenStreetMap names at coordinates you investigated.",
  },
];

export const LAYER_BY_KEY = Object.fromEntries(LAYERS.map((layer) => [layer.key, layer])) as Record<
  MapLayer,
  (typeof LAYERS)[number]
>;

export interface Cluster {
  key: string;
  latitude: number;
  longitude: number;
  points: MapPointOut[];
}

/**
 * Group points that fall in the same square of `cellSize` pixels at the current
 * zoom. `project` turns a latitude and longitude into pixels.
 */
export function clusterPoints(
  points: readonly MapPointOut[],
  project: (latitude: number, longitude: number) => { x: number; y: number },
  cellSize = 48,
): Cluster[] {
  const cells = new Map<string, MapPointOut[]>();
  for (const point of points) {
    const { x, y } = project(point.latitude, point.longitude);
    const key = `${Math.floor(x / cellSize)}:${Math.floor(y / cellSize)}`;
    const found = cells.get(key);
    if (found) found.push(point);
    else cells.set(key, [point]);
  }
  return [...cells.entries()].map(([key, members]) => ({
    key,
    latitude: members.reduce((sum, point) => sum + point.latitude, 0) / members.length,
    longitude: members.reduce((sum, point) => sum + point.longitude, 0) / members.length,
    points: members,
  }));
}

/** "about 25 km", "about 800 m", or what the source said when it gave no radius. */
export function radiusLabel(point: Pick<MapPointOut, "radius_m" | "precision">): string {
  if (point.radius_m === null || point.radius_m === undefined) return `${point.precision} (no radius stated)`;
  const metres = point.radius_m;
  const size = metres >= 1000 ? `${Math.round(metres / 1000).toLocaleString()} km` : `${Math.round(metres)} m`;
  return `${point.precision}, about ${size}`;
}
