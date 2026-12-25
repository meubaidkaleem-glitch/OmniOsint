import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { MapPointOut } from "@/api/types";
import { clusterPoints, radiusLabel } from "@/lib/geo";
import { placeBox } from "@/pages/geo/MapWorkspace";
import { shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

// Leaflet needs a real layout engine; the stand-in lists the points it was given.
vi.mock("@/components/map/EvidenceMap", () => ({
  EvidenceMap: ({
    points,
    tiles,
    onSelect,
  }: {
    points: MapPointOut[];
    tiles: { enabled: boolean };
    onSelect: (point: MapPointOut) => void;
  }) => (
    <div aria-label="Map stand-in" data-tiles={String(tiles.enabled)}>
      {points.map((point) => (
        <button key={point.id} type="button" onClick={() => onSelect(point)}>
          marker {point.label}
        </button>
      ))}
    </div>
  ),
}));

const ENTITY_ID = "00000000-0000-7000-8000-0000000000b1";

function point(overrides: Partial<MapPointOut> = {}): MapPointOut {
  return {
    id: "00000000-0000-7000-8000-0000000000e1",
    layer: "stated_in_file",
    latitude: 51.5,
    longitude: -0.1275,
    radius_m: null,
    precision: "as stated",
    label: "holiday.jpg",
    entity_id: ENTITY_ID,
    entity_type: "geographic_location",
    subject: "51.5,-0.1275",
    time: "2024-05-01T11:30:00Z",
    time_basis: "GPS time in the file",
    source: "Image and document import",
    investigation_id: null,
    caveat: "Coordinates written into a file are the file's claim, not proof that any person was there.",
    details: {},
    ...overrides,
  };
}

const settings = {
  tiles: { enabled: false, url: null, attribution: "© OpenStreetMap contributors", max_zoom: 19, note: "Map tiles are off." },
  place_search: true,
  place_search_note: "Searches are sent to OpenStreetMap Nominatim when you submit them.",
  layers: ["stated_in_file", "ip_estimate", "place"],
  notes: ["Nothing is tracked live."],
};

describe("geospatial workspace", () => {
  it("draws evidence points, explains one, and filters by layer and date", async () => {
    const estimate = point({
      id: "00000000-0000-7000-8000-0000000000e2",
      layer: "ip_estimate",
      label: "Amsterdam, NL",
      entity_type: "ip_address",
      subject: "193.0.6.139",
      radius_m: 25_000,
      precision: "city",
      caveat: "An estimate for the address block, never the location of a person.",
    });
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: { offline_mode: false, items: [] } },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "GET /geo/settings": { body: settings },
      "GET /geo/points": { body: { items: [point(), estimate], truncated: false, notes: ["Nothing is tracked live."] } },
    });
    renderApp("/geospatial");
    expect(await screen.findByText("Map tiles are off.")).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "marker Amsterdam, NL" }));
    expect(screen.getByText("city, about 25 km")).toBeInTheDocument();
    expect(screen.getByText(/never the location of a person/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "193.0.6.139" })).toHaveAttribute("href", `/infrastructure/${ENTITY_ID}`);
    expect(screen.getByRole("link", { name: "Open the evidence" })).toHaveAttribute(
      "href",
      "/search/evidence/00000000-0000-7000-8000-0000000000e2",
    );

    await userEvent.click(screen.getByLabelText(/IP estimates/));
    await waitFor(() => {
      const last = calls.filter((call) => call.path === "/geo/points").at(-1);
      expect(last?.url.searchParams.getAll("layer")).toEqual(["stated_in_file", "place"]);
    });
    await userEvent.type(screen.getByLabelText(/From/), "2024-06-01");
    await waitFor(() => {
      const last = calls.filter((call) => call.path === "/geo/points").at(-1);
      expect(last?.url.searchParams.get("since")).toBe("2024-06-01T00:00:00Z");
    });
  });

  it("searches for a place only when asked", async () => {
    const { calls } = mockApi({
      ...shellHandlers(),
      "GET /intelligence/modules": { body: { offline_mode: false, items: [] } },
      "GET /entities": { body: { items: [], next_cursor: null } },
      "GET /geo/settings": { body: settings },
      "GET /geo/points": { body: { items: [], truncated: false, notes: [] } },
      "GET /geo/search": {
        body: {
          items: [
            {
              name: "Eiffel Tower",
              display_name: "Eiffel Tower, Paris, France",
              latitude: 48.858,
              longitude: 2.294,
              bounding_box: [48.857, 48.859, 2.293, 2.296],
              category: "tourism",
              type: "attraction",
            },
          ],
          cached: false,
          attribution: "Data © OpenStreetMap contributors, ODbL 1.0.",
        },
      },
    });
    renderApp("/geospatial");
    await userEvent.type(await screen.findByLabelText("Place name"), "Eiffel Tower");
    expect(calls.some((call) => call.path === "/geo/search")).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    expect(await screen.findByRole("button", { name: /Eiffel Tower, Paris/ })).toBeInTheDocument();
    expect(calls.filter((call) => call.path === "/geo/search")).toHaveLength(1);
    expect(screen.getByText(/ODbL/)).toBeInTheDocument();
  });
});

describe("map helpers", () => {
  it("clusters points that share a cell and keeps others apart", () => {
    const project = (lat: number, lon: number) => ({ x: lon * 10, y: lat * 10 });
    const clusters = clusterPoints(
      [point({ id: "a", latitude: 1, longitude: 1 }), point({ id: "b", latitude: 1.5, longitude: 1.5 }), point({ id: "c", latitude: 40, longitude: 40 })],
      project,
      48,
    );
    expect(clusters.map((cluster) => cluster.points.length).sort()).toEqual([1, 2]);
    expect(clusters.find((cluster) => cluster.points.length === 2)?.latitude).toBeCloseTo(1.25);
  });

  it("describes precision and builds a box around a point without one", () => {
    expect(radiusLabel({ radius_m: 500_000, precision: "country" })).toBe("country, about 500 km");
    expect(radiusLabel({ radius_m: 800, precision: "place" })).toBe("place, about 800 m");
    expect(radiusLabel({ radius_m: null, precision: "as stated" })).toBe("as stated (no radius stated)");
    expect(
      placeBox({ name: null, display_name: null, latitude: 10, longitude: 20, bounding_box: null, category: null, type: null }),
    ).toEqual([9.99, 10.01, 19.99, 20.01]);
  });
});
