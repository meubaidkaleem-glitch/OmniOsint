export type IntelligenceSection =
  | "identity"
  | "infrastructure"
  | "internet_assets"
  | "threat"
  | "vulnerability"
  | "software_supply_chain"
  | "image_document"
  | "geospatial"
  | "social_media";

/** Where each intelligence section lives in the interface. */
export const SECTION_PATH: Record<IntelligenceSection, string> = {
  identity: "/identity",
  infrastructure: "/infrastructure",
  internet_assets: "/internet-assets",
  threat: "/threat",
  vulnerability: "/vulnerability",
  software_supply_chain: "/software-supply-chain",
  image_document: "/image-document",
  geospatial: "/geospatial",
  social_media: "/social-media",
};

/** The profile page of an entity in a section other than its main one. */
export function sectionProfilePath(section: IntelligenceSection, entityId: string): string {
  return `${SECTION_PATH[section]}/${entityId}`;
}

/** What a capability costs per call, in words. */
export function costLabel(cost: Record<string, unknown> | undefined): string | null {
  if (!cost || cost.kind === "free") return null;
  if (cost.kind === "credits" && typeof cost.credits_per_call === "number") {
    return `${cost.credits_per_call} credit${cost.credits_per_call === 1 ? "" : "s"} per call`;
  }
  return cost.kind === "paid" ? "paid" : "cost not stated by the provider";
}

/** Which interface section shows an entity's profile, by entity type. */
export const PROFILE_SECTION: Record<string, IntelligenceSection> = {
  domain: "infrastructure",
  subdomain: "infrastructure",
  ip_address: "infrastructure",
  asn: "infrastructure",
  email: "identity",
  phone: "identity",
  username: "identity",
  url: "threat",
  file_hash: "threat",
  vulnerability: "vulnerability",
  package: "software_supply_chain",
  document: "software_supply_chain",
  image: "image_document",
  geographic_location: "geospatial",
  organization: "social_media",
  person_reference: "social_media",
};

/** The profile page of an entity, or `null` when no module covers its type. */
export function profilePath(entity: { id: string; type: string }): string | null {
  const section = PROFILE_SECTION[entity.type];
  return section ? `${SECTION_PATH[section]}/${entity.id}` : null;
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
  not_installed: { label: "Not installed", tone: "warn" },
  disabled: { label: "Disabled", tone: "neutral" },
};
