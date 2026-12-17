/** Friendly names for the generated API schema (src/api/schema.d.ts). */
import type { components } from "./schema";

type Schemas = components["schemas"];

export type AuthState = Schemas["AuthState"];
export type LoginResponse = Schemas["LoginResponse"];
export type UserOut = Schemas["UserOut"];
export type UserList = Schemas["UserList"];
export type UserCreate = Schemas["UserCreate"];
export type UserUpdate = Schemas["UserUpdate"];
export type PasswordReset = Schemas["PasswordReset"];
export type RoleOut = Schemas["RoleOut"];
export type RoleList = Schemas["RoleList"];
export type AuditEventOut = Schemas["AuditEventOut"];
export type AuditEventList = Schemas["AuditEventList"];
export type SessionOut = Schemas["SessionOut"];
export type SessionList = Schemas["SessionList"];
export type SetupStatus = Schemas["SetupStatus"];
export type SetupRequest = Schemas["SetupRequest"];
export type SystemInfo = Schemas["SystemInfo"];
export type SystemStatus = Schemas["SystemStatus"];
export type ComponentDetail = Schemas["ComponentDetail"];
export type ReadyResponse = Schemas["ReadyResponse"];
export type FeatureList = Schemas["FeatureList"];
export type FeatureOut = Schemas["FeatureOut"];
export type DashboardResponse = Schemas["DashboardResponse"];
export type Metric = Schemas["Metric"];
export type ActivityItem = Schemas["ActivityItem"];
export type ProviderList = Schemas["ProviderList"];
export type ProviderOut = Schemas["ProviderOut"];
export type ChangePasswordResponse = Schemas["ChangePasswordResponse"];

export type HealthStatus = Schemas["ComponentSummary"]["status"];
export type FeatureStatus = FeatureOut["status"];

// Phase 2: universal search, collection, evidence, scopes, adapters.
export type ClassificationOut = Schemas["ClassificationOut"];
export type CandidateOut = Schemas["CandidateOut"];
export type InputTypeList = Schemas["InputTypeList"];
export type HistoryList = Schemas["HistoryList"];
export type HistoryEntryOut = Schemas["HistoryEntryOut"];
export type SavedSearchList = Schemas["SavedSearchList"];
export type SavedSearchOut = Schemas["SavedSearchOut"];
export type SavedSearchIn = Schemas["SavedSearchIn"];
export type PlanRequest = Schemas["PlanRequest"];
export type PlanOut = Schemas["PlanOut"];
export type PlanStepOut = Schemas["PlanStepOut"];
export type RequestOut = Schemas["RequestOut"];
export type RequestList = Schemas["RequestList"];
export type RequestDetailOut = Schemas["RequestDetailOut"];
export type JobOut = Schemas["JobOut"];
export type JobList = Schemas["JobList"];
export type JobDetailOut = Schemas["JobDetailOut"];
export type JobEventOut = Schemas["JobEventOut"];
export type EvidenceOut = Schemas["EvidenceOut"];
export type EvidenceList = Schemas["EvidenceList"];
export type EvidenceDetailOut = Schemas["EvidenceDetailOut"];
export type RawOut = Schemas["RawOut"];
export type EntityOut = Schemas["EntityOut"];
export type SourceOut = Schemas["SourceOut"];
export type ScopeOut = Schemas["ScopeOut"];
export type ScopeList = Schemas["ScopeList"];
export type ScopeDetailOut = Schemas["ScopeDetailOut"];
export type ScopeIn = Schemas["ScopeIn"];
export type ScopeRuleIn = Schemas["ScopeRuleIn"];
export type ScopeDecisionOut = Schemas["ScopeDecisionOut"];
export type AdapterList = Schemas["AdapterList"];
export type AdapterOut = Schemas["AdapterOut"];
export type HealthOut = Schemas["HealthOut"];
export type CredentialOut = Schemas["CredentialOut"];
export type IndicatorType = CandidateOut["type"];
export type ReviewOut = Schemas["ReviewOut"];
export type ReviewIn = Schemas["ReviewIn"];
export type VerificationOut = Schemas["VerificationOut"];
export type CaseRefOut = Schemas["CaseRefOut"];

// Phase 3: investigations.
export type CaseIn = Schemas["CaseIn"];
export type CaseUpdateIn = Schemas["CaseUpdateIn"];
export type CaseOut = Schemas["CaseOut"];
export type CaseListOut = Schemas["CaseListOut"];
export type CaseDetailOut = Schemas["CaseDetailOut"];
export type CaseStatus = CaseOut["status"];
export type CaseRole = NonNullable<CaseOut["role"]>;
export type CountsOut = Schemas["CountsOut"];
export type MemberOut = Schemas["MemberOut"];
export type IndicatorOut = Schemas["IndicatorOut"];
export type ResultRowOut = Schemas["ResultRowOut"];
export type ResultListOut = Schemas["ResultListOut"];
export type CaseEvidenceDetailOut = Schemas["CaseEvidenceDetailOut"];
export type FindingIn = Schemas["FindingIn"];
export type FindingUpdateIn = Schemas["FindingUpdateIn"];
export type FindingOut = Schemas["FindingOut"];
export type FindingList = Schemas["FindingList"];
export type NoteOut = Schemas["NoteOut"];
export type NoteIn = Schemas["NoteIn"];
export type NoteList = Schemas["NoteList"];
export type ActivityList = Schemas["ActivityList"];
export type ActivityItemOut = Schemas["ActivityItemOut"];
export type TimelineOut = Schemas["TimelineOut"];
export type TimelineItemOut = Schemas["TimelineItemOut"];
export type CaseEntityList = Schemas["CaseEntityList"];
export type CaseEntityOut = Schemas["CaseEntityOut"];
export type CaseRequestList = Schemas["CaseRequestList"];
export type CompareOut = Schemas["CompareOut"];
export type CaseShortcut = Schemas["CaseShortcut"];

// Phase 4: intelligence modules and entity profiles
export type EntityList = Schemas["EntityList"];
export type ModuleList = Schemas["ModuleList"];
export type ModuleOut = Schemas["ModuleOut"];
export type ModuleProviderOut = Schemas["ModuleProviderOut"];
export type ProfileOut = Schemas["ProfileOut"];
export type SectionOut = Schemas["SectionOut"];
export type FactOut = Schemas["FactOut"];
export type TableOut = Schemas["TableOut"];
export type CoverageOut = Schemas["CoverageOut"];

// Phase 6: software (SBOM import) and finding kinds
export type SbomImportOut = Schemas["SbomImportOut"];
export type SbomOut = Schemas["SbomOut"];
export type SbomList = Schemas["SbomList"];
export type FindingKind = Schemas["FindingOut"]["kind"];

// Phase 7: relationship graph.
export type GraphOut = Schemas["GraphOut"];
export type GraphNodeOut = Schemas["GraphNodeOut"];
export type GraphEdgeOut = Schemas["GraphEdgeOut"];
export type PathOut = Schemas["PathOut"];
export type RelationTypeList = Schemas["RelationTypeList"];
export type RelationTypeOut = Schemas["RelationTypeOut"];
export type RelationshipDetailOut = Schemas["RelationshipDetailOut"];
export type RelationshipReviewIn = Schemas["RelationshipReviewIn"];
export type AssertIn = Schemas["AssertIn"];
export type AssertOut = Schemas["AssertOut"];
export type AssessIn = Schemas["AssessIn"];
export type AssessmentOut = Schemas["AssessmentOut"];
export type MergeCandidateOut = Schemas["MergeCandidateOut"];
export type MergeCandidateList = Schemas["MergeCandidateList"];
export type DecideIn = Schemas["DecideIn"];
export type ProposeIn = Schemas["ProposeIn"];
export type SnapshotIn = Schemas["SnapshotIn"];
export type SnapshotOut = Schemas["SnapshotOut"];
export type SnapshotList = Schemas["SnapshotList"];
export type SnapshotDetailOut = Schemas["SnapshotDetailOut"];
