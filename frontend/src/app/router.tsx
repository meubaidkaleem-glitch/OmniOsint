import { Suspense, lazy, type ReactNode } from "react";
import { Navigate, createBrowserRouter, type RouteObject } from "react-router";

import { useShell } from "@/app/context";
import { NAV_SECTIONS } from "@/lib/navigation";
import { DashboardPage } from "@/pages/DashboardPage";
import { IntegrationsPage } from "@/pages/IntegrationsPage";
import { NotFoundPage } from "@/pages/MiscPages";
import { IntelligencePage } from "@/pages/intelligence/IntelligencePage";
import { ProfilePage } from "@/pages/intelligence/ProfilePage";
import { PlannedPage } from "@/pages/PlannedPage";
import { AccountPage } from "@/pages/admin/AccountPage";
import { AdminLayout } from "@/pages/admin/AdminLayout";
import { AuditPage } from "@/pages/admin/AuditPage";
import { RolesPage } from "@/pages/admin/RolesPage";
import { ScopesPage } from "@/pages/admin/ScopesPage";
import { SystemPage } from "@/pages/admin/SystemPage";
import { UsersPage } from "@/pages/admin/UsersPage";
import { CaseLayout } from "@/pages/cases/CaseLayout";
import { CasesPage } from "@/pages/cases/CasesPage";
import { ComparePage } from "@/pages/cases/ComparePage";
import { CaseEvidencePage, EvidenceListTab } from "@/pages/cases/tabs/EvidenceTab";
import { NotesTab } from "@/pages/cases/tabs/NotesTab";
import { OverviewTab } from "@/pages/cases/tabs/OverviewTab";
import { ResultsTab } from "@/pages/cases/tabs/ResultsTab";
import { ActivityTab, EntitiesTab, PlannedTab, TasksTab, TimelineTab } from "@/pages/cases/tabs/ViewTabs";
import { ChangePasswordPage } from "@/pages/auth/ChangePasswordPage";
import { LoginPage } from "@/pages/auth/LoginPage";
import { SetupPage } from "@/pages/auth/SetupPage";
import { EvidencePage } from "@/pages/search/EvidencePage";
import { RequestPage } from "@/pages/search/RequestPage";
import { RequestsPage } from "@/pages/search/RequestsPage";
import { SearchLayout } from "@/pages/search/SearchLayout";
import { SearchRoute } from "@/pages/search/SearchPage";

import { Skeleton } from "@/components/ui/surface";

import { RequireAuth } from "./RequireAuth";

// The graph pages carry Cytoscape.js; they load when first opened.
const GraphPage = lazy(() => import("@/pages/graph/GraphPage").then((module) => ({ default: module.GraphPage })));
const CaseGraphTab = lazy(() =>
  import("@/pages/graph/GraphPage").then((module) => ({ default: module.CaseGraphTab })),
);

const AiPage = lazy(() => import("@/pages/ai/AiPage").then((module) => ({ default: module.AiPage })));
const AiSessionPage = lazy(() =>
  import("@/pages/ai/AiSessionPage").then((module) => ({ default: module.AiSessionPage })),
);

const MonitoringPage = lazy(() =>
  import("@/pages/monitoring/MonitoringPage").then((module) => ({ default: module.MonitoringPage })),
);
const WatchPage = lazy(() => import("@/pages/monitoring/WatchPage").then((module) => ({ default: module.WatchPage })));
const AlertPage = lazy(() => import("@/pages/monitoring/AlertPage").then((module) => ({ default: module.AlertPage })));
const HistoryIndexPage = lazy(() =>
  import("@/pages/history/HistoryPage").then((module) => ({ default: module.HistoryIndexPage })),
);
const HistoryPage = lazy(() => import("@/pages/history/HistoryPage").then((module) => ({ default: module.HistoryPage })));

const WorkflowsPage = lazy(() =>
  import("@/pages/workflows/WorkflowsPage").then((module) => ({ default: module.WorkflowsPage })),
);
const WorkflowPage = lazy(() =>
  import("@/pages/workflows/WorkflowPage").then((module) => ({ default: module.WorkflowPage })),
);
const WorkflowRunPage = lazy(() => import("@/pages/workflows/RunPage").then((module) => ({ default: module.RunPage })));
const AnalyticsPage = lazy(() =>
  import("@/pages/analytics/AnalyticsPage").then((module) => ({ default: module.AnalyticsPage })),
);

const TopologyPage = lazy(() =>
  import("@/pages/topology/TopologyPage").then((module) => ({ default: module.TopologyPage })),
);

function Lazy({ children }: { children: ReactNode }) {
  return <Suspense fallback={<Skeleton className="h-64" />}>{children}</Suspense>;
}

/** Sections with their own page; every other section shows the planned page. */
const BUILT_SECTIONS = new Set([
  "dashboard",
  "universal_search",
  "investigations",
  "identity",
  "infrastructure",
  "internet_assets",
  "network_topology",
  "threat",
  "vulnerability",
  "software_supply_chain",
  "image_document",
  "geospatial",
  "social_media",
  "relationship_graph",
  "analytics",
  "historical",
  "ai_investigation",
  "monitoring",
  "workflows",
  "integrations",
  "administration",
]);

function AdminIndex() {
  const { me } = useShell();
  return <Navigate to={me.permissions.includes("users:read") ? "/admin/users" : "/admin/account"} replace />;
}

export const routes: RouteObject[] = [
  { path: "/setup", element: <SetupPage /> },
  { path: "/login", element: <LoginPage /> },
  { path: "/change-password", element: <ChangePasswordPage /> },
  {
    element: <RequireAuth />,
    children: [
      { index: true, element: <DashboardPage /> },
      { path: "integrations", element: <IntegrationsPage /> },
      {
        path: "graph",
        element: (
          <Lazy>
            <GraphPage />
          </Lazy>
        ),
      },
      {
        path: "network-topology",
        element: (
          <Lazy>
            <TopologyPage />
          </Lazy>
        ),
      },
      {
        path: "monitoring",
        element: (
          <Lazy>
            <MonitoringPage />
          </Lazy>
        ),
      },
      {
        path: "monitoring/watches/:watchId",
        element: (
          <Lazy>
            <WatchPage />
          </Lazy>
        ),
      },
      {
        path: "monitoring/alerts/:alertId",
        element: (
          <Lazy>
            <AlertPage />
          </Lazy>
        ),
      },
      {
        path: "workflows",
        element: (
          <Lazy>
            <WorkflowsPage />
          </Lazy>
        ),
      },
      {
        path: "workflows/runs/:runId",
        element: (
          <Lazy>
            <WorkflowRunPage />
          </Lazy>
        ),
      },
      {
        path: "workflows/:workflowId",
        element: (
          <Lazy>
            <WorkflowPage />
          </Lazy>
        ),
      },
      {
        path: "analytics",
        element: (
          <Lazy>
            <AnalyticsPage />
          </Lazy>
        ),
      },
      {
        path: "historical",
        element: (
          <Lazy>
            <HistoryIndexPage />
          </Lazy>
        ),
      },
      {
        path: "historical/:entityId",
        element: (
          <Lazy>
            <HistoryPage />
          </Lazy>
        ),
      },
      { path: "investigations", element: <CasesPage /> },
      { path: "investigations/compare", element: <ComparePage /> },
      {
        path: "investigations/:caseId",
        element: <CaseLayout />,
        children: [
          { index: true, element: <OverviewTab /> },
          { path: "entities", element: <EntitiesTab /> },
          { path: "results", element: <ResultsTab /> },
          {
            path: "graph",
            element: (
              <Lazy>
                <CaseGraphTab />
              </Lazy>
            ),
          },
          { path: "timeline", element: <TimelineTab /> },
          { path: "evidence", element: <EvidenceListTab /> },
          { path: "evidence/:evidenceId", element: <CaseEvidencePage /> },
          { path: "notes", element: <NotesTab /> },
          { path: "tasks", element: <TasksTab /> },
          {
            path: "reports",
            element: (
              <PlannedTab
                title="Reports"
                phase={13}
                text="Reports are generated by the reporting engine. Until then the investigation can be exported as JSON (Export)."
              />
            ),
          },
          { path: "activity", element: <ActivityTab /> },
        ],
      },
      { path: "identity", element: <IntelligencePage section="identity" key="identity" /> },
      { path: "identity/:entityId", element: <ProfilePage section="identity" /> },
      { path: "infrastructure", element: <IntelligencePage section="infrastructure" key="infrastructure" /> },
      { path: "infrastructure/:entityId", element: <ProfilePage section="infrastructure" /> },
      { path: "internet-assets", element: <IntelligencePage section="internet_assets" key="internet_assets" /> },
      { path: "internet-assets/:entityId", element: <ProfilePage section="internet_assets" module="exposure" /> },
      { path: "threat", element: <IntelligencePage section="threat" key="threat" /> },
      { path: "threat/:entityId", element: <ProfilePage section="threat" module="threat" /> },
      { path: "vulnerability", element: <IntelligencePage section="vulnerability" key="vulnerability" /> },
      { path: "vulnerability/:entityId", element: <ProfilePage section="vulnerability" module="vulnerability" /> },
      {
        path: "software-supply-chain",
        element: <IntelligencePage section="software_supply_chain" key="software_supply_chain" />,
      },
      {
        path: "software-supply-chain/:entityId",
        // Documents are SBOMs, submitted files or DOIs: the profile picks the module by its evidence.
        element: <ProfilePage section="software_supply_chain" />,
      },
      { path: "image-document", element: <IntelligencePage section="image_document" key="image_document" /> },
      { path: "image-document/:entityId", element: <ProfilePage section="image_document" /> },
      { path: "geospatial", element: <IntelligencePage section="geospatial" key="geospatial" /> },
      { path: "geospatial/:entityId", element: <ProfilePage section="geospatial" module="geospatial" /> },
      {
        path: "ai",
        element: (
          <Lazy>
            <AiPage />
          </Lazy>
        ),
      },
      {
        path: "ai/:sessionId",
        element: (
          <Lazy>
            <AiSessionPage />
          </Lazy>
        ),
      },
      { path: "social-media", element: <IntelligencePage section="social_media" key="social_media" /> },
      { path: "social-media/:entityId", element: <ProfilePage section="social_media" /> },
      {
        path: "search",
        element: <SearchLayout />,
        children: [
          { index: true, element: <SearchRoute /> },
          { path: "history", element: <RequestsPage /> },
          { path: "requests/:requestId", element: <RequestPage /> },
          { path: "evidence/:evidenceId", element: <EvidencePage /> },
        ],
      },
      {
        path: "admin",
        element: <AdminLayout />,
        children: [
          { index: true, element: <AdminIndex /> },
          { path: "account", element: <AccountPage /> },
          { path: "users", element: <UsersPage /> },
          { path: "roles", element: <RolesPage /> },
          { path: "scopes", element: <ScopesPage /> },
          { path: "audit", element: <AuditPage /> },
          { path: "system", element: <SystemPage /> },
        ],
      },
      ...NAV_SECTIONS.filter((section) => !BUILT_SECTIONS.has(section.key)).map((section) => ({
        path: `${section.path.slice(1)}/*`,
        element: <PlannedPage section={section} />,
      })),
      { path: "*", element: <NotFoundPage /> },
    ],
  },
];

export function createRouter() {
  return createBrowserRouter(routes);
}
