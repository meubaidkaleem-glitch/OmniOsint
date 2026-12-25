/** Labels and tones for monitoring (Phase 11). */
type Tone = "neutral" | "accent" | "ok" | "warn" | "danger";

export const SEVERITY: Record<string, { label: string; tone: Tone }> = {
  high: { label: "High", tone: "danger" },
  medium: { label: "Medium", tone: "warn" },
  low: { label: "Low", tone: "neutral" },
};

export const ALERT_STATUS: Record<string, { label: string; tone: Tone }> = {
  open: { label: "Open", tone: "accent" },
  acknowledged: { label: "Acknowledged", tone: "ok" },
  suppressed: { label: "Suppressed", tone: "neutral" },
};

export const RUN_STATUS: Record<string, { label: string; tone: Tone }> = {
  collecting: { label: "Collecting", tone: "accent" },
  evaluated: { label: "Compared", tone: "ok" },
  skipped: { label: "Skipped", tone: "neutral" },
  failed: { label: "Failed", tone: "danger" },
};

export const WATCH_KINDS = [
  { id: "indicator", label: "An indicator", hint: "A domain, address, network, hash or other indicator: its sources are asked again on each run." },
  { id: "lookalikes", label: "Lookalike domains", hint: "Names that look like a domain, checked in DNS: you are told when one appears." },
  { id: "feed", label: "A feed", hint: "An RSS or Atom feed address: you are told about new items, optionally only those with a keyword." },
] as const;

export const INTERVALS = [
  { minutes: 60, label: "Every hour" },
  { minutes: 360, label: "Every 6 hours" },
  { minutes: 1440, label: "Every day" },
  { minutes: 10080, label: "Every week" },
] as const;

export function intervalLabel(minutes: number): string {
  const known = INTERVALS.find((item) => item.minutes === minutes);
  if (known) return known.label;
  if (minutes % 1440 === 0) return `Every ${minutes / 1440} days`;
  if (minutes % 60 === 0) return `Every ${minutes / 60} hours`;
  return `Every ${minutes} minutes`;
}

/** A change value, as compact text. */
export function valueText(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}
