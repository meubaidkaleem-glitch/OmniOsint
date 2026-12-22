/** A network topology drawn with Cytoscape.js: each zone (the public
 * Internet, an internal network, unplaced addresses) is a box around its nodes. */
import cytoscape, { type Core } from "cytoscape";
import { useEffect, useRef } from "react";

import type { TopologyOut } from "@/api/types";
import { readPalette, stylesheet, toElements } from "@/lib/graph";

export interface TopologyCanvasProps {
  topology: TopologyOut;
  onSelectNode: (id: string) => void;
  onClear: () => void;
  label: string;
}

const ZONE_PREFIX = "zone:";

export function zoneElementId(zoneId: string): string {
  return `${ZONE_PREFIX}${zoneId}`;
}

/** The graph's elements with zone boxes as compound parents. */
export function topologyElements(topology: TopologyOut) {
  const elements = toElements(topology.graph);
  const zones = topology.zones.map((zone) => ({
    group: "nodes" as const,
    data: { id: zoneElementId(zone.id), label: zone.label, zone: zone.kind },
    classes: `zone zone-${zone.kind}`,
  }));
  for (const element of elements) {
    if (element.group !== "nodes") continue;
    const zone = topology.node_zones[String(element.data.id)];
    if (zone) element.data.parent = zoneElementId(zone);
  }
  return [...zones, ...elements];
}

export function TopologyCanvas({
  topology,
  onSelectNode,
  onClear,
  label,
}: TopologyCanvasProps) {
  const container = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const handlers = useRef({ onSelectNode, onClear });
  useEffect(() => {
    handlers.current = { onSelectNode, onClear };
  });

  useEffect(() => {
    if (!container.current) return;
    const palette = readPalette();
    const instance = cytoscape({
      container: container.current,
      elements: topologyElements(topology) as cytoscape.ElementDefinition[],
      style: [
        ...stylesheet(palette),
        {
          selector: "node.zone",
          style: {
            shape: "round-rectangle",
            "background-color": palette.surface,
            "background-opacity": 0.6,
            "border-color": palette["line-strong"],
            "border-width": 1.5,
            "border-style": "solid",
            label: "data(label)",
            "text-valign": "top",
            "text-halign": "center",
            "text-margin-y": -6,
            "font-size": 11,
            color: palette["fg-muted"],
            padding: "24px",
          },
        },
        {
          selector: "node.zone-internet",
          style: { "border-color": palette.accent },
        },
        { selector: "node.zone-unplaced", style: { "border-style": "dashed" } },
      ] as unknown as cytoscape.StylesheetJson,
      layout: {
        name: "cose",
        animate: false,
        padding: 40,
        // Small networks are often several unconnected hosts: keep them
        // close together rather than pushed to the corners of the zone.
        nodeRepulsion: () => 4500,
        idealEdgeLength: () => 90,
        componentSpacing: 50,
        gravity: 1.2,
        nestingFactor: 1.2,
      } as cytoscape.LayoutOptions,
      minZoom: 0.1,
      maxZoom: 4,
      wheelSensitivity: 0.3,
      selectionType: "single",
    });
    if (instance.zoom() > 1.1) {
      instance.zoom(1.1);
      instance.center();
    }
    instance.on("tap", "node", (event) => {
      const id = event.target.id() as string;
      if (id.startsWith(ZONE_PREFIX)) handlers.current.onClear();
      else handlers.current.onSelectNode(id);
    });
    instance.on("tap", (event) => {
      if (event.target === instance) handlers.current.onClear();
    });
    cy.current = instance;
    return () => {
      instance.destroy();
      cy.current = null;
    };
  }, [topology]);

  return (
    <div
      ref={container}
      role="img"
      aria-label={label}
      className="h-[60vh] min-h-[420px] w-full rounded-md border border-line bg-canvas"
      data-testid="topology-canvas"
    />
  );
}
