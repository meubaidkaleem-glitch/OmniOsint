/** A Leaflet map of evidence locations. Markers are drawn as vectors, so the only
 * images it loads are the map tiles an administrator configured, if any. */
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import { useEffect, useRef } from "react";

import type { MapLayer } from "@/api/geo";
import type { MapPointOut, TilesOut } from "@/api/types";
import { LAYER_BY_KEY, clusterPoints } from "@/lib/geo";

export interface Focus {
  /** [south, north, west, east] */
  box: readonly [number, number, number, number];
  key: number;
}

interface Props {
  points: readonly MapPointOut[];
  tiles: TilesOut | undefined;
  selectedId: string | null;
  onSelect: (point: MapPointOut | null) => void;
  focus: Focus | null;
}

/** A plain grid, drawn when no tile server is configured. */
function graticule(): L.LayerGroup {
  const group = L.layerGroup();
  const style = { color: "#334155", weight: 1, opacity: 0.6, interactive: false };
  for (let lat = -60; lat <= 60; lat += 30) group.addLayer(L.polyline([[lat, -180], [lat, 180]], style));
  for (let lon = -180; lon <= 180; lon += 30) group.addLayer(L.polyline([[-85, lon], [85, lon]], style));
  group.addLayer(L.polyline([[0, -180], [0, 180]], { ...style, color: "#475569", weight: 1.5 }));
  return group;
}

export function EvidenceMap({ points, tiles, selectedId, onSelect, focus }: Props) {
  const element = useRef<HTMLDivElement | null>(null);
  const map = useRef<L.Map | null>(null);
  const markers = useRef<L.LayerGroup | null>(null);
  const fitted = useRef(false);
  const select = useRef(onSelect);
  useEffect(() => {
    select.current = onSelect;
  }, [onSelect]);

  // The map itself, and its background.
  useEffect(() => {
    const container = element.current;
    if (!container) return;
    // Leaflet focuses the map on mousedown and then restores the window's scroll
    // position, but this interface scrolls inside its main area: without this,
    // focusing a map partly off screen scrolls it mid-click and the click is lost.
    container.focus = (options?: FocusOptions) => HTMLElement.prototype.focus.call(container, { ...options, preventScroll: true });
    const created = L.map(container, {
      center: [20, 0],
      zoom: 2,
      minZoom: 1,
      maxZoom: tiles?.max_zoom ?? 19,
      worldCopyJump: true,
      attributionControl: true,
    });
    created.attributionControl.setPrefix(false);
    if (tiles?.enabled && tiles.url) {
      L.tileLayer(tiles.url, {
        attribution: tiles.attribution,
        maxZoom: tiles.max_zoom,
        referrerPolicy: "no-referrer",
        crossOrigin: false,
      }).addTo(created);
    } else {
      graticule().addTo(created);
    }
    markers.current = L.layerGroup().addTo(created);
    created.on("click", () => select.current(null));
    map.current = created;
    fitted.current = false;
    return () => {
      created.remove();
      map.current = null;
      markers.current = null;
    };
  }, [tiles?.enabled, tiles?.url, tiles?.attribution, tiles?.max_zoom]);

  // The points: precision circles, markers and clusters, redrawn on zoom.
  useEffect(() => {
    const current = map.current;
    const group = markers.current;
    if (!current || !group) return;

    function draw() {
      if (!current || !group) return;
      group.clearLayers();
      const zoom = current.getZoom();
      const clusters = clusterPoints(points, (lat, lon) => current.project([lat, lon], zoom));
      for (const cluster of clusters) {
        if (cluster.points.length > 1) {
          const icon = L.divIcon({
            className: "omni-cluster",
            html: `<span>${cluster.points.length}</span>`,
            iconSize: [32, 32],
          });
          const marker = L.marker([cluster.latitude, cluster.longitude], {
            icon,
            title: `${cluster.points.length} locations`,
            keyboard: true,
          });
          marker.on("click", (event) => {
            L.DomEvent.stopPropagation(event);
            const bounds = L.latLngBounds(cluster.points.map((point) => [point.latitude, point.longitude]));
            if (bounds.getNorthEast().equals(bounds.getSouthWest()) || zoom >= current.getMaxZoom()) {
              select.current(cluster.points[0] ?? null);
            } else {
              current.fitBounds(bounds.pad(0.3));
            }
          });
          group.addLayer(marker);
          continue;
        }
        const point = cluster.points[0];
        if (!point) continue;
        const colour = LAYER_BY_KEY[point.layer as MapLayer]?.colour ?? "#94a3b8";
        const selected = point.id === selectedId;
        if (point.radius_m) {
          group.addLayer(
            L.circle([point.latitude, point.longitude], {
              radius: point.radius_m,
              color: colour,
              weight: 1,
              opacity: 0.7,
              fillOpacity: selected ? 0.18 : 0.08,
              interactive: false,
            }),
          );
        }
        const marker = L.circleMarker([point.latitude, point.longitude], {
          radius: selected ? 9 : 6,
          color: selected ? "#f8fafc" : colour,
          weight: 2,
          fillColor: colour,
          fillOpacity: 0.9,
          // A click on a point must not also reach the map, which clears the choice.
          bubblingMouseEvents: false,
        });
        marker.bindTooltip(`${point.label} · ${LAYER_BY_KEY[point.layer as MapLayer]?.label ?? point.layer}`);
        marker.on("click", (event) => {
          L.DomEvent.stopPropagation(event);
          select.current(point);
        });
        group.addLayer(marker);
      }
    }

    draw();
    current.on("zoomend", draw);
    if (!fitted.current && points.length) {
      fitted.current = true;
      const bounds = L.latLngBounds(points.map((point) => [point.latitude, point.longitude]));
      current.fitBounds(bounds.pad(0.2), { maxZoom: 12 });
    }
    return () => {
      current.off("zoomend", draw);
    };
  }, [points, selectedId]);

  // A place the analyst searched for.
  useEffect(() => {
    if (!focus || !map.current) return;
    const [south, north, west, east] = focus.box;
    map.current.fitBounds(
      [
        [south, west],
        [north, east],
      ],
      { maxZoom: 15 },
    );
  }, [focus]);

  return (
    <div
      ref={element}
      role="region"
      aria-label="Map of locations in the evidence"
      className="omni-map h-[560px] w-full overflow-hidden rounded-md border border-line bg-surface-2"
    />
  );
}
