/**
 * How the relationship graph is drawn: one visual vocabulary for the canvas,
 * the legend, the table view and the SVG export.
 *
 * Status is never shown by colour alone: every status has its own line style
 * (and the table and tooltips spell it out), so a candidate never looks like a
 * confirmed relationship.
 */
import type { GraphEdgeOut, GraphNodeOut, GraphOut } from "@/api/types";
import type { Tone } from "@/lib/collection";

export type LineStyle = "solid" | "dashed" | "dotted" | "double";
export type ColorToken = "fg-subtle" | "fg-muted" | "accent" | "ok" | "warn" | "danger";

export interface StatusStyle {
  label: string;
  line: LineStyle;
  color: ColorToken;
  width: number;
  opacity: number;
  tone: Tone;
  /** Shown in the legend. */
  meaning: string;
}

export const EDGE_STATUS: Record<string, StatusStyle> = {
  verified: {
    label: "Verified",
    line: "solid",
    color: "ok",
    width: 3.5,
    opacity: 1,
    tone: "ok",
    meaning: "An analyst verified it against evidence reviewed as verified.",
  },
  supported: {
    label: "Supported",
    line: "solid",
    color: "accent",
    width: 2.5,
    opacity: 0.95,
    tone: "accent",
    meaning: "Reported by two or more independent sources.",
  },
  observed: {
    label: "Observed",
    line: "solid",
    color: "fg-muted",
    width: 1.5,
    opacity: 0.9,
    tone: "neutral",
    meaning: "Reported by one source (or sources sharing one upstream dataset).",
  },
  candidate: {
    label: "Candidate",
    line: "dashed",
    color: "warn",
    width: 1.5,
    opacity: 0.95,
    tone: "warn",
    meaning: "An inference or an analyst's hypothesis, not an observation.",
  },
  derived: {
    label: "Derived",
    line: "dotted",
    color: "fg-subtle",
    width: 1.2,
    opacity: 0.8,
    tone: "neutral",
    meaning: "Follows from the identifiers themselves (an address and its domain).",
  },
  needs_review: {
    label: "Needs review",
    line: "double",
    color: "warn",
    width: 3,
    opacity: 1,
    tone: "warn",
    meaning: "Evidence behind it was disputed, or an analyst asked for review.",
  },
  conflicting: {
    label: "Conflicting",
    line: "dashed",
    color: "danger",
    width: 2,
    opacity: 1,
    tone: "danger",
    meaning: "An analyst found evidence that contradicts it.",
  },
  rejected: {
    label: "Rejected",
    line: "dotted",
    color: "danger",
    width: 1.5,
    opacity: 0.55,
    tone: "danger",
    meaning: "An analyst rejected it; hidden unless asked for.",
  },
};

export const STATUS_ORDER = [
  "verified",
  "supported",
  "observed",
  "candidate",
  "derived",
  "needs_review",
  "conflicting",
  "rejected",
] as const;

export function statusStyle(status: string): StatusStyle {
  return EDGE_STATUS[status] ?? EDGE_STATUS.observed!;
}

export type NodeShape = "ellipse" | "round-rectangle" | "diamond" | "hexagon" | "rectangle" | "triangle" | "tag";

/** Shapes per entity type, so types differ without colour. */
const NODE_SHAPES: Record<string, NodeShape> = {
  domain: "ellipse",
  subdomain: "ellipse",
  url: "tag",
  email: "round-rectangle",
  phone: "diamond",
  ip: "hexagon",
  ipv4: "hexagon",
  ipv6: "hexagon",
  cidr: "hexagon",
  ip_address: "hexagon",
  network_prefix: "rectangle",
  router: "diamond",
  switch: "round-rectangle",
  firewall: "triangle",
  access_point: "tag",
  server: "rectangle",
  endpoint: "ellipse",
  asn: "triangle",
  organization: "rectangle",
  person: "round-rectangle",
  username: "round-rectangle",
};

export function nodeShape(type: string): NodeShape {
  return NODE_SHAPES[type] ?? "ellipse";
}

/** The colour tokens resolved from the page's theme (Cytoscape cannot read CSS variables). */
export type Palette = Record<ColorToken | "fg" | "surface" | "surface-3" | "line-strong" | "canvas", string>;

const FALLBACK: Palette = {
  fg: "#e3e9ef",
  "fg-muted": "#9aa8b6",
  "fg-subtle": "#6d7c8b",
  accent: "#5aacde",
  ok: "#4cba86",
  warn: "#d9ac3d",
  danger: "#ec6a62",
  surface: "#10161d",
  "surface-3": "#1b2530",
  "line-strong": "#2e3d4d",
  canvas: "#0a0e13",
};

export function readPalette(element: Element = document.documentElement): Palette {
  const style = getComputedStyle(element);
  const palette = { ...FALLBACK };
  for (const key of Object.keys(FALLBACK) as Array<keyof Palette>) {
    const value = style.getPropertyValue(`--c-${key}`).trim();
    if (value) palette[key] = value;
  }
  return palette;
}

const LINE_DASH: Record<LineStyle, string | null> = {
  solid: null,
  dashed: "8 5",
  dotted: "2 4",
  double: null,
};

/** A short label for a node: long values are cut in the middle. */
export function shortLabel(value: string, max = 28): string {
  if (value.length <= max) return value;
  const half = Math.floor((max - 1) / 2);
  return `${value.slice(0, half)}…${value.slice(-half)}`;
}

export interface CytoscapeElement {
  group: "nodes" | "edges";
  data: Record<string, unknown>;
  classes?: string;
  position?: { x: number; y: number };
}

export function toElements(
  graph: Pick<GraphOut, "nodes" | "edges">,
  positions: Record<string, { x: number; y: number }> = {},
): CytoscapeElement[] {
  const nodes: CytoscapeElement[] = graph.nodes.map((node) => ({
    group: "nodes",
    data: {
      id: node.id,
      label: `${node.simulated ? "[SIM] " : ""}${shortLabel(node.label)}`,
      type: node.type,
      shape: nodeShape(node.type),
      depth: node.depth,
    },
    classes: [node.seed ? "seed" : "", node.simulated ? "simulated" : "", node.aliases.length ? "merged" : ""]
      .filter(Boolean)
      .join(" "),
    ...(positions[node.id] ? { position: positions[node.id] } : {}),
  }));
  const edges: CytoscapeElement[] = graph.edges.map((edge) => ({
    group: "edges",
    data: {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label,
      status: edge.status,
    },
    classes: `status-${edge.status}${edge.simulated ? " simulated" : ""}`,
  }));
  return [...nodes, ...edges];
}

/** The Cytoscape stylesheet for a palette. */
export function stylesheet(palette: Palette): Array<{ selector: string; style: Record<string, unknown> }> {
  const sheet: Array<{ selector: string; style: Record<string, unknown> }> = [
    {
      selector: "node",
      style: {
        shape: "data(shape)",
        "background-color": palette["surface-3"],
        "border-color": palette["fg-muted"],
        "border-width": 1.5,
        label: "data(label)",
        color: palette.fg,
        "font-size": 10,
        "text-valign": "bottom",
        "text-margin-y": 4,
        "text-wrap": "none",
        "text-background-color": palette.canvas,
        "text-background-opacity": 0.7,
        "text-background-padding": "2px",
        width: 26,
        height: 26,
      },
    },
    { selector: "node.seed", style: { "border-color": palette.accent, "border-width": 3, width: 32, height: 32 } },
    { selector: "node.simulated", style: { "border-style": "dashed", "border-color": palette.warn } },
    { selector: "node.merged", style: { "border-style": "double", "border-width": 4 } },
    {
      selector: "node:selected",
      style: { "overlay-color": palette.accent, "overlay-opacity": 0.25, "overlay-padding": 6 },
    },
    {
      selector: "edge",
      style: {
        "curve-style": "bezier",
        "target-arrow-shape": "triangle",
        "arrow-scale": 0.8,
        label: "data(label)",
        "font-size": 8,
        color: palette["fg-muted"],
        "text-rotation": "autorotate",
        "text-background-color": palette.canvas,
        "text-background-opacity": 0.7,
        "text-background-padding": "1px",
      },
    },
    {
      selector: "edge:selected",
      style: { "overlay-color": palette.accent, "overlay-opacity": 0.25, "overlay-padding": 4 },
    },
    { selector: ".dimmed", style: { opacity: 0.15 } },
    { selector: "edge.path", style: { width: 5, "z-index": 10 } },
    { selector: "node.path", style: { "border-color": palette.accent, "border-width": 4 } },
  ];
  for (const [status, style] of Object.entries(EDGE_STATUS)) {
    sheet.push({
      selector: `edge.status-${status}`,
      style: {
        width: style.width,
        "line-color": palette[style.color],
        "target-arrow-color": palette[style.color],
        "line-style": style.line === "double" ? "solid" : style.line,
        ...(style.line === "double" ? { "line-outline-width": 1.5, "line-outline-color": palette.canvas } : {}),
        opacity: style.opacity,
      },
    });
  }
  return sheet;
}

function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

/**
 * An SVG drawing of the graph at the given positions, with a legend of the
 * statuses that appear in it. Labels are escaped; nothing is fetched.
 */
export function toSvg(
  graph: Pick<GraphOut, "nodes" | "edges">,
  positions: Record<string, { x: number; y: number }>,
  palette: Palette,
  title: string,
): string {
  const placed = graph.nodes.filter((node) => positions[node.id]);
  const xs = placed.map((node) => positions[node.id]!.x);
  const ys = placed.map((node) => positions[node.id]!.y);
  const pad = 60;
  const minX = (xs.length ? Math.min(...xs) : 0) - pad;
  const minY = (ys.length ? Math.min(...ys) : 0) - pad - 30;
  const width = Math.max(320, (xs.length ? Math.max(...xs) : 0) - minX + pad);
  const statuses = STATUS_ORDER.filter((status) => graph.edges.some((edge) => edge.status === status));
  const legendHeight = 18 * statuses.length + 30;
  const height = Math.max(200, (ys.length ? Math.max(...ys) : 0) - minY + pad) + legendHeight;
  const at = (id: string) => {
    const point = positions[id];
    return point ? { x: point.x - minX, y: point.y - minY } : null;
  };
  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.round(width)}" height="${Math.round(height)}" viewBox="0 0 ${Math.round(width)} ${Math.round(height)}" font-family="sans-serif">`,
    `<title>${escapeXml(title)}</title>`,
    `<rect width="100%" height="100%" fill="${palette.canvas}"/>`,
    `<text x="12" y="20" font-size="13" fill="${palette.fg}">${escapeXml(title)}</text>`,
  ];
  for (const edge of graph.edges) {
    const a = at(edge.source);
    const b = at(edge.target);
    if (!a || !b) continue;
    const style = statusStyle(edge.status);
    const dash = LINE_DASH[style.line];
    parts.push(
      `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${palette[style.color]}" stroke-width="${style.width}" stroke-opacity="${style.opacity}"${dash ? ` stroke-dasharray="${dash}"` : ""}><title>${escapeXml(`${edge.label} (${style.label})`)}</title></line>`,
    );
    parts.push(
      `<text x="${((a.x + b.x) / 2).toFixed(1)}" y="${((a.y + b.y) / 2 - 3).toFixed(1)}" font-size="8" text-anchor="middle" fill="${palette["fg-muted"]}">${escapeXml(edge.label)}</text>`,
    );
  }
  for (const node of placed) {
    const point = at(node.id)!;
    parts.push(
      `<circle cx="${point.x.toFixed(1)}" cy="${point.y.toFixed(1)}" r="${node.seed ? 15 : 12}" fill="${palette["surface-3"]}" stroke="${node.simulated ? palette.warn : node.seed ? palette.accent : palette["fg-muted"]}" stroke-width="${node.seed ? 3 : 1.5}"${node.simulated ? ' stroke-dasharray="4 3"' : ""}/>`,
    );
    parts.push(
      `<text x="${point.x.toFixed(1)}" y="${(point.y + 26).toFixed(1)}" font-size="10" text-anchor="middle" fill="${palette.fg}">${escapeXml(`${node.simulated ? "[SIM] " : ""}${shortLabel(node.label)}`)}</text>`,
    );
  }
  let y = height - legendHeight + 18;
  parts.push(`<text x="12" y="${y}" font-size="10" fill="${palette["fg-muted"]}">Relationship status</text>`);
  for (const status of statuses) {
    y += 18;
    const style = statusStyle(status);
    const dash = LINE_DASH[style.line];
    parts.push(
      `<line x1="12" y1="${y - 4}" x2="52" y2="${y - 4}" stroke="${palette[style.color]}" stroke-width="${style.width}"${dash ? ` stroke-dasharray="${dash}"` : ""}/>`,
      `<text x="60" y="${y}" font-size="10" fill="${palette.fg}">${escapeXml(style.label)}</text>`,
    );
  }
  parts.push("</svg>");
  return parts.join("\n");
}

/** The edges and nodes of one path, from its alternating id list. */
export function pathParts(path: string[]): { nodes: string[]; edges: string[] } {
  return {
    nodes: path.filter((_, index) => index % 2 === 0),
    edges: path.filter((_, index) => index % 2 === 1),
  };
}

export function edgeEnds(
  edge: GraphEdgeOut,
  nodes: Map<string, GraphNodeOut>,
): { source: GraphNodeOut | undefined; target: GraphNodeOut | undefined } {
  return { source: nodes.get(edge.source), target: nodes.get(edge.target) };
}

export function saveText(text: string, name: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function saveDataUrl(dataUrl: string, name: string): void {
  const link = document.createElement("a");
  link.href = dataUrl;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
}
