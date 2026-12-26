/** An investigation's Reports tab. */
import { useCaseContext } from "@/pages/cases/CaseLayout";

import { CaseReports } from "./ReportsPage";

export function CaseReportsTab() {
  const { caseId } = useCaseContext();
  return <CaseReports caseId={caseId} />;
}
