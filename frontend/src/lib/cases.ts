/** Labels and tones for investigations, findings and reviews. */
import type { Tone } from "@/lib/collection";

export const CASE_STATUS: Record<string, { label: string; tone: Tone }> = {
  draft: { label: "Draft", tone: "neutral" },
  planned: { label: "Planned", tone: "accent" },
  running: { label: "Running", tone: "ok" },
  paused: { label: "Paused", tone: "warn" },
  awaiting_review: { label: "Awaiting review", tone: "warn" },
  completed: { label: "Completed", tone: "accent" },
  archived: { label: "Archived", tone: "neutral" },
};

export const CASE_STATUS_ORDER = [
  "draft",
  "planned",
  "running",
  "paused",
  "awaiting_review",
  "completed",
  "archived",
] as const;

export const CASE_ROLE: Record<string, string> = {
  owner: "Owner",
  editor: "Editor",
  viewer: "Viewer",
};

export const FINDING_STATUS: Record<string, { label: string; tone: Tone }> = {
  candidate: { label: "Candidate", tone: "neutral" },
  needs_review: { label: "Needs review", tone: "warn" },
  supported: { label: "Supported", tone: "ok" },
  rejected: { label: "Rejected", tone: "danger" },
};

/** What a finding states about a vulnerability (Phase 6). */
export const FINDING_KIND: Record<string, { label: string; tone: Tone; hint: string }> = {
  general: { label: "General", tone: "neutral", hint: "Any other conclusion." },
  product_observed: {
    label: "Product observed",
    tone: "warn",
    hint: "A product, version or package that a vulnerability affects was seen. The vulnerability itself is not confirmed. Cite the observation.",
  },
  vulnerability_verified: {
    label: "Vulnerability verified",
    tone: "danger",
    hint: "The vulnerability was confirmed. Cite evidence an analyst has reviewed as verified; a version match alone is not enough.",
  },
};

export const SEVERITY: Record<string, { label: string; tone: Tone }> = {
  info: { label: "Info", tone: "neutral" },
  low: { label: "Low", tone: "accent" },
  medium: { label: "Medium", tone: "warn" },
  high: { label: "High", tone: "danger" },
  critical: { label: "Critical", tone: "danger" },
};

export const REVIEW_STATUS: Record<string, { label: string; tone: Tone; description: string }> = {
  unverified: { label: "Unverified", tone: "neutral", description: "Not yet checked by an analyst." },
  corroborated: {
    label: "Corroborated",
    tone: "accent",
    description: "Agrees with an independent source.",
  },
  verified: { label: "Verified", tone: "ok", description: "Checked against the original source." },
  disputed: { label: "Disputed", tone: "danger", description: "Contradicted by another source or check." },
};

export const ATTACHMENT: Record<string, string> = {
  collected: "Collected for this case",
  reused: "Reused from an earlier identical call",
  attached: "Attached by an analyst",
};
