/** Image and document analysis (Phase 9). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "@/api/client";
import type { FileList, FileOut, FileStatusOut } from "@/api/types";

export const fileKeys = {
  all: ["files"] as const,
  status: ["files", "status"] as const,
  list: (kind: string, caseId: string) => ["files", "list", kind, caseId] as const,
};

export function useFileStatus(enabled = true) {
  return useQuery({
    queryKey: fileKeys.status,
    queryFn: ({ signal }) => api.get<FileStatusOut>("/files/status", undefined, signal),
    enabled,
  });
}

export function useFiles(kind: "" | "image" | "document", caseId: string, enabled = true) {
  return useQuery({
    queryKey: fileKeys.list(kind, caseId),
    queryFn: ({ signal }) =>
      api.get<FileList>("/files", { kind: kind || undefined, investigation_id: caseId || undefined }, signal),
    enabled,
  });
}

export interface FileSubmission {
  file: File;
  ocr: boolean;
  investigationId?: string;
}

/** Send a file to be analysed on this computer. Nothing in it is run or fetched. */
export function useSubmitFile() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ file, ocr, investigationId }: FileSubmission) =>
      api.upload<FileOut>(
        "/files",
        file,
        { file_name: file.name, ocr, investigation_id: investigationId || undefined },
        "application/octet-stream",
      ),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: fileKeys.all });
      void client.invalidateQueries({ queryKey: ["intelligence", "recent"] });
      void client.invalidateQueries({ queryKey: ["geo"] });
    },
  });
}
