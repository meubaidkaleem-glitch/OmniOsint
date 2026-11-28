/** Which interface section shows an entity's profile, by entity type. */
export const PROFILE_SECTION: Record<string, "infrastructure" | "identity"> = {
  domain: "infrastructure",
  subdomain: "infrastructure",
  ip_address: "infrastructure",
  asn: "infrastructure",
  email: "identity",
  phone: "identity",
  username: "identity",
};

/** The profile page of an entity, or `null` when no module covers its type. */
export function profilePath(entity: { id: string; type: string }): string | null {
  const section = PROFILE_SECTION[entity.type];
  return section ? `/${section}/${entity.id}` : null;
}

/** `value` when it is an http(s) URL; anything else (javascript:, data:, ...) is never linked. */
export function safeUrl(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

export const COVERAGE_STATUS: Record<string, { label: string; tone: "ok" | "neutral" | "warn" }> = {
  collected: { label: "Collected", tone: "ok" },
  not_collected: { label: "Not collected yet", tone: "neutral" },
  unavailable: { label: "Unavailable", tone: "warn" },
};

export const PROVIDER_STATUS: Record<string, { label: string; tone: "ok" | "neutral" | "warn" }> = {
  available: { label: "Available", tone: "ok" },
  not_configured: { label: "Not configured", tone: "warn" },
  disabled: { label: "Disabled", tone: "neutral" },
};
