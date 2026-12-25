/** Shapes of an AI session's plan and report, and how to label them. */

export interface PlanStep {
  index: number;
  agent: string;
  objective: string;
  rationale: string;
  approved: boolean | null;
}

export interface Plan {
  summary: string;
  steps: PlanStep[];
  truncated?: boolean;
  note?: string | null;
}

export interface Verification {
  status: "supported" | "unsupported";
  problems: string[];
  simulated: boolean;
  not_attached: string[];
}

export interface ReportFinding {
  index: number;
  title: string;
  statement: string;
  confidence: "low" | "medium" | "high";
  evidence_ids: string[];
  cited: string[];
  verification: Verification;
  promoted_finding_id: string | null;
}

export interface Report {
  summary: string;
  findings: ReportFinding[];
  open_questions: string[];
  counts: { findings: number; supported: number; unsupported: number };
  simulated: boolean;
}

export function asPlan(value: unknown): Plan | null {
  return value && typeof value === "object" && Array.isArray((value as Plan).steps) ? (value as Plan) : null;
}

export function asReport(value: unknown): Report | null {
  return value && typeof value === "object" && Array.isArray((value as Report).findings)
    ? (value as Report)
    : null;
}

type Tone = "neutral" | "accent" | "ok" | "warn" | "danger";

export const SESSION_STATUS: Record<string, { label: string; tone: Tone }> = {
  queued: { label: "Queued", tone: "neutral" },
  running: { label: "Running", tone: "accent" },
  awaiting_approval: { label: "Waiting for you", tone: "warn" },
  completed: { label: "Completed", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

export const RUN_STATUS: Record<string, { label: string; tone: Tone }> = {
  pending: { label: "Pending", tone: "neutral" },
  running: { label: "Running", tone: "accent" },
  awaiting_approval: { label: "Waiting for you", tone: "warn" },
  completed: { label: "Done", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  refused: { label: "Declined by the model", tone: "warn" },
  skipped: { label: "Not run", tone: "neutral" },
};

export const CALL_STATUS: Record<string, { label: string; tone: Tone }> = {
  proposed: { label: "Waiting for you", tone: "warn" },
  approved: { label: "Approved", tone: "accent" },
  denied: { label: "Denied", tone: "neutral" },
  executed: { label: "Ran", tone: "ok" },
  failed: { label: "Failed", tone: "danger" },
  refused: { label: "Not allowed", tone: "danger" },
};

export const AGENTS: Record<string, string> = {
  lead: "Lead investigator",
  analysis: "Evidence analyst",
  collection: "Collection specialist",
};

export function statusOf<T extends { label: string; tone: Tone }>(table: Record<string, T>, key: string) {
  return table[key] ?? { label: key, tone: "neutral" as Tone };
}

export function costLabel(cost: number | null | undefined): string {
  if (cost === null || cost === undefined) return "No price set for this model";
  return `about $${cost.toFixed(cost < 0.01 ? 4 : 2)}`;
}
