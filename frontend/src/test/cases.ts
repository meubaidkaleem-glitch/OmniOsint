/** Investigation builders shared by tests. */
import type { CaseDetailOut, CaseOut } from "@/api/types";

export const NOW = "2026-11-27T10:00:00Z";
export const CASE_ID = "00000000-0000-7000-8000-0000000000c1";

export function caseOut(overrides: Partial<CaseOut> = {}): CaseOut {
  return {
    id: CASE_ID,
    case_ref: "CASE-2026-0001",
    title: "Phishing kit infrastructure",
    description: "Background",
    objective: "Map the hosting.",
    status: "running",
    status_changed_at: NOW,
    tags: ["phishing"],
    assignee: null,
    created_by: null,
    duplicated_from_id: null,
    created_at: NOW,
    updated_at: NOW,
    archived_at: null,
    deleted_at: null,
    purge_after: null,
    role: "owner",
    ...overrides,
  };
}

export function detail(overrides: Partial<CaseDetailOut> = {}, investigation: Partial<CaseOut> = {}): CaseDetailOut {
  return {
    investigation: caseOut(investigation),
    counts: {
      indicators: 1,
      members: 1,
      scopes: 0,
      requests: 1,
      failed_jobs: 0,
      running_jobs: 0,
      evidence: 3,
      simulated_evidence: 3,
      findings: 0,
      notes: 0,
    },
    members: [
      { user_id: "u1", username: "admin", display_name: "Morgan Admin", role: "owner", added_at: NOW, is_assignee: false },
    ],
    scopes: [],
    indicators: [
      {
        id: "i1",
        input_text: "example.org",
        type: "domain",
        label: "Domain",
        value: "example.org",
        display: "example.org",
        entity_id: null,
        readings: [],
        note: null,
        created_by: null,
        created_at: NOW,
      },
    ],
    can_edit: true,
    can_manage: true,
    writable: true,
    collectable: true,
    next_statuses: ["awaiting_review", "completed", "paused"],
    ...overrides,
  };
}

