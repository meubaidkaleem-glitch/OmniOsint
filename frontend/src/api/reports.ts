/** Reports (Phase 13): generated from a case, stored, downloaded and deleted. */
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, downloadFile } from "./client";
import type { ReportIn, ReportList, ReportOut, ReportTypeList } from "./types";

const reportKeys = {
  all: ["reports"] as const,
  types: ["reports", "types"] as const,
  list: (caseId: string | undefined) => ["reports", "list", caseId ?? "all"] as const,
};

export function useReportTypes() {
  return useQuery({
    queryKey: reportKeys.types,
    queryFn: ({ signal }) => api.get<ReportTypeList>("/reports/types", undefined, signal),
    staleTime: Infinity,
  });
}

export function useReports(caseId?: string) {
  return useInfiniteQuery({
    queryKey: reportKeys.list(caseId),
    queryFn: ({ pageParam, signal }) =>
      api.get<ReportList>("/reports", { investigation: caseId, cursor: pageParam, limit: 50 }, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
  });
}

export function useGenerateReport() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (payload: ReportIn) => api.post<ReportOut>("/reports", payload),
    onSuccess: () => client.invalidateQueries({ queryKey: reportKeys.all }),
  });
}

export function useDeleteReport() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.delete<void>(`/reports/${id}`),
    onSuccess: () => client.invalidateQueries({ queryKey: reportKeys.all }),
  });
}

export function downloadReport(report: ReportOut): Promise<void> {
  return downloadFile(`/reports/${report.id}/download`, undefined, report.file_name);
}
