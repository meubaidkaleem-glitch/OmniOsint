/** The relationship graph drawn with Cytoscape.js. */
import cytoscape, { type Core } from "cytoscape";
import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";

import type { GraphOut } from "@/api/types";
import { readPalette, stylesheet, toElements } from "@/lib/graph";

export interface GraphCanvasHandle {
  /** A PNG of the whole graph, as a data URL. */
  png: () => string | null;
  positions: () => Record<string, { x: number; y: number }>;
  fit: () => void;
  relayout: () => void;
  /** Emphasise these nodes and edges and dim the rest; empty lists clear it. */
  highlight: (nodes: string[], edges: string[]) => void;
  select: (id: string) => void;
}

export interface GraphCanvasProps {
  graph: Pick<GraphOut, "nodes" | "edges">;
  positions?: Record<string, { x: number; y: number }>;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
  onClear: () => void;
  label: string;
}

const READABLE_ZOOM = 1.1;
const RINGS_UP_TO = 80;

/** Rings by depth (the investigation's entities in the middle) for small
 * graphs, a force-directed layout for larger ones. */
function layoutFor(nodeCount: number): cytoscape.LayoutOptions {
  if (nodeCount <= RINGS_UP_TO) {
    return {
      name: "concentric",
      animate: false,
      padding: 40,
      minNodeSpacing: 70,
      spacingFactor: 1.2,
      concentric: (node) => 10 - Number(node.data("depth") ?? 0),
      levelWidth: () => 1,
    } as cytoscape.LayoutOptions;
  }
  return { name: "cose", animate: false, nodeRepulsion: () => 20000, idealEdgeLength: () => 140, padding: 40 } as cytoscape.LayoutOptions;
}

function keepReadable(instance: Core): void {
  if (instance.zoom() > READABLE_ZOOM) {
    instance.zoom(READABLE_ZOOM);
    instance.center();
  }
}

export const GraphCanvas = forwardRef<GraphCanvasHandle, GraphCanvasProps>(function GraphCanvas(
  { graph, positions, onSelectNode, onSelectEdge, onClear, label },
  ref,
) {
  const container = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const handlers = useRef({ onSelectNode, onSelectEdge, onClear });
  handlers.current = { onSelectNode, onSelectEdge, onClear };

  useEffect(() => {
    if (!container.current) return;
    const palette = readPalette();
    const placed = Boolean(positions && Object.keys(positions).length);
    const instance = cytoscape({
      container: container.current,
      elements: toElements(graph, positions) as cytoscape.ElementDefinition[],
      style: stylesheet(palette) as unknown as cytoscape.StylesheetJson,
      layout: placed
        ? { name: "preset" }
        : layoutFor(graph.nodes.length),
      minZoom: 0.1,
      maxZoom: 4,
      wheelSensitivity: 0.3,
      selectionType: "single",
    });
    // A few nodes fitted to the whole canvas would be drawn huge: keep labels readable.
    keepReadable(instance);
    instance.on("tap", "node", (event) => handlers.current.onSelectNode(event.target.id()));
    instance.on("tap", "edge", (event) => handlers.current.onSelectEdge(event.target.id()));
    instance.on("tap", (event) => {
      if (event.target === instance) handlers.current.onClear();
    });
    cy.current = instance;
    return () => {
      instance.destroy();
      cy.current = null;
    };
  }, [graph, positions]);

  useImperativeHandle(
    ref,
    () => ({
      png: () =>
        cy.current?.png({ full: true, scale: 2, bg: readPalette().canvas, output: "base64uri" }) ?? null,
      positions: () => {
        const result: Record<string, { x: number; y: number }> = {};
        cy.current?.nodes().forEach((node) => {
          const point = node.position();
          result[node.id()] = { x: Math.round(point.x), y: Math.round(point.y) };
        });
        return result;
      },
      fit: () => {
        if (!cy.current) return;
        cy.current.fit(undefined, 40);
        keepReadable(cy.current);
      },
      relayout: () => {
        const instance = cy.current;
        if (!instance) return;
        instance.layout(layoutFor(instance.nodes().length)).run();
        keepReadable(instance);
      },
      highlight: (nodes, edges) => {
        const instance = cy.current;
        if (!instance) return;
        instance.elements().removeClass("dimmed path");
        if (!nodes.length && !edges.length) return;
        const keep = new Set([...nodes, ...edges]);
        instance.elements().forEach((element) => {
          element.addClass(keep.has(element.id()) ? "path" : "dimmed");
        });
      },
      select: (id) => {
        const instance = cy.current;
        if (!instance) return;
        instance.elements().unselect();
        const element = instance.getElementById(id);
        if (element.nonempty()) {
          element.select();
          instance.animate({ center: { eles: element } }, { duration: 200 });
        }
      },
    }),
    [],
  );

  return (
    <div
      ref={container}
      role="img"
      aria-label={label}
      className="h-[60vh] min-h-[420px] w-full rounded-md border border-line bg-canvas"
      data-testid="graph-canvas"
    />
  );
});
