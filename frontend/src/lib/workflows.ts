/** Labels and helpers for workflows (Phase 12). */
import type { DefinitionOut } from "@/api/types";

type Tone = "neutral" | "accent" | "ok" | "warn" | "danger";

export const RUN_STATUS: Record<string, { label: string; tone: Tone }> = {
  queued: { label: "Queued", tone: "neutral" },
  running: { label: "Running", tone: "accent" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

export const STEP_STATUS: Record<string, { label: string; tone: Tone }> = {
  running: { label: "Running", tone: "accent" },
  waiting: { label: "Waiting", tone: "warn" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

export const STAGE_TYPES = ["collect", "extract", "filter", "watch", "note"] as const;
export type StageType = (typeof STAGE_TYPES)[number];

export const INPUT = "input";

export interface DraftStage {
  key: string;
  type: StageType;
  source: string;
  label: string;
  params: Record<string, unknown>;
}

export const DEFAULT_PARAMS: Record<StageType, Record<string, unknown>> = {
  collect: { max_indicators: 10 },
  extract: { entity_types: ["domain"], limit: 25 },
  filter: {},
  watch: { interval_minutes: 1440, max_watches: 5, notify: [], notify_min_severity: "medium" },
  note: { heading: "Workflow run" },
};

export function toDraft(definition: DefinitionOut | Record<string, unknown>): DraftStage[] {
  const stages = (definition as { stages?: unknown }).stages;
  if (!Array.isArray(stages)) return [];
  return stages.map((raw) => {
    const stage = raw as Partial<DraftStage> & { params?: Record<string, unknown> };
    const type = (STAGE_TYPES as readonly string[]).includes(String(stage.type)) ? (stage.type as StageType) : "collect";
    // Drop the defaults the server filled in as null, so saving again changes nothing.
    const params = Object.fromEntries(
      Object.entries(stage.params ?? {}).filter(([, value]) => value !== null && value !== undefined),
    );
    return { key: String(stage.key ?? ""), type, source: String(stage.source ?? INPUT), label: String(stage.label ?? ""), params };
  });
}

/** The definition to send: empty lists and labels are left out. */
export function toDefinition(stages: DraftStage[]): { stages: Array<Record<string, unknown>> } {
  return {
    stages: stages.map((stage) => {
      const params = Object.fromEntries(
        Object.entries(stage.params).filter(
          ([key, value]) =>
            value !== undefined &&
            value !== null &&
            value !== "" &&
            !(Array.isArray(value) && value.length === 0 && key !== "notify"),
        ),
      );
      return {
        key: stage.key,
        type: stage.type,
        source: stage.source,
        ...(stage.label.trim() ? { label: stage.label.trim() } : {}),
        params,
      };
    }),
  };
}

/** A key not yet used, from the stage type: collect, collect_2, ... */
export function newKey(type: StageType, stages: DraftStage[]): string {
  const used = new Set(stages.map((stage) => stage.key));
  if (!used.has(type)) return type;
  for (let index = 2; ; index += 1) {
    if (!used.has(`${type}_${index}`)) return `${type}_${index}`;
  }
}

/** Point stages that read from a removed or renamed stage at a valid one. */
export function relink(stages: DraftStage[], from: string, to: string): DraftStage[] {
  return stages.map((stage) => (stage.source === from ? { ...stage, source: to } : stage));
}

export function asList(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String) : [];
}

export function splitList(text: string): string[] {
  return text
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** One line on what a stage does, from its parameters. */
export function stageSummary(stage: { type: string; params: Record<string, unknown> }): string {
  const params = stage.params;
  switch (stage.type) {
    case "collect": {
      const providers = asList(params.providers);
      const sources = providers.length ? providers.join(", ") : "the plan's free passive sources";
      return `Up to ${String(params.max_indicators ?? 10)} indicators, with ${sources}`;
    }
    case "extract":
      return `Related ${asList(params.entity_types).join(", ") || "entities"}, up to ${String(params.limit ?? 25)}`;
    case "filter": {
      const parts = [
        asList(params.indicator_types).length ? `types ${asList(params.indicator_types).join(", ")}` : "",
        asList(params.contains).length ? `containing ${asList(params.contains).join(" or ")}` : "",
        asList(params.ends_with).length ? `ending with ${asList(params.ends_with).join(" or ")}` : "",
        asList(params.exclude).length ? `excluding ${asList(params.exclude).length}` : "",
      ].filter(Boolean);
      return parts.length ? `Keeps ${parts.join(", ")}` : "Keeps everything (no conditions set)";
    }
    case "watch":
      return `Up to ${String(params.max_watches ?? 5)} watches, every ${String(params.interval_minutes ?? 1440)} minutes`;
    case "note":
      return `Note “${String(params.heading ?? "Workflow run")}”`;
    default:
      return "";
  }
}

/** "stages.2.params.limit" → "Stage 3 (servers), limit". */
export function fieldLabel(field: string, stages: Array<{ key: string }>): string {
  const match = /^stages\.(\d+)\.?(.*)$/.exec(field);
  if (!match) return field;
  const index = Number(match[1]);
  const key = stages[index]?.key;
  const rest = (match[2] ?? "").replace(/^params\./, "");
  return `Stage ${index + 1}${key ? ` (${key})` : ""}${rest ? `, ${rest}` : ""}`;
}
