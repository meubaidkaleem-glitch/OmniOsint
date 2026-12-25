import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { authState, shellHandlers } from "@/test/fixtures";
import { mockApi, renderApp } from "@/test/utils";

const NOW = "2026-12-20T10:00:00Z";
const IMAGE_ID = "00000000-0000-7000-8000-0000000000a1";

const status = {
  formats: ["JPEG", "PNG", "PDF", "DOCX", "EML"],
  max_upload_bytes: 1024,
  max_image_pixels: 60_000_000,
  max_pdf_pages: 500,
  parse_timeout_seconds: 60,
  similarity_max_distance: 8,
  ocr_available: false,
  ocr_message: "Not installed — Tesseract OCR was not found.",
};

const handlers = {
  ...shellHandlers(),
  "GET /intelligence/modules": { body: { offline_mode: false, items: [] } },
  "GET /entities": { body: { items: [], next_cursor: null } },
  "GET /files/status": { body: status },
  "GET /files": {
    body: {
      items: [
        {
          evidence_id: "ev-1",
          entity_id: IMAGE_ID,
          entity_type: "image",
          sha256: "a".repeat(64),
          file_name: "holiday.jpg",
          format: "JPEG",
          size: 2048,
          has_location: true,
          mentions: 2,
          similar: 1,
          investigation_id: null,
          analysed_at: NOW,
        },
      ],
    },
  },
};

describe("image and document intelligence", () => {
  it("lists analysed files with what was found and submits a file as raw bytes", async () => {
    const { calls } = mockApi({
      ...handlers,
      "POST /files": { status: 201, body: { entity_id: IMAGE_ID } },
      [`GET /intelligence/profiles/${IMAGE_ID}`]: { status: 404, body: { error: { code: "not_found", message: "x", details: [] } } },
    });
    const { router } = renderApp("/image-document");
    expect(await screen.findByRole("link", { name: "holiday.jpg" })).toBeInTheDocument();
    expect(screen.getByText("Location")).toBeInTheDocument();
    expect(screen.getByText("1 similar")).toBeInTheDocument();
    expect(screen.getByText(/Tesseract OCR was not found/)).toBeInTheDocument();
    expect(screen.getByText(/nothing in it is run, opened or fetched/)).toBeInTheDocument();

    const analyse = screen.getByRole("button", { name: "Analyse" });
    expect(analyse).toBeDisabled();
    await userEvent.upload(screen.getByLabelText("Image or document"), new File(["x".repeat(10)], "scan.png"));
    await userEvent.click(screen.getByLabelText(/Read text in images/));
    await userEvent.click(analyse);
    await waitFor(() => expect(router.state.location.pathname).toBe(`/image-document/${IMAGE_ID}`));
    const sent = calls.find((call) => call.method === "POST" && call.path === "/files");
    expect(sent?.url.searchParams.get("file_name")).toBe("scan.png");
    expect(sent?.url.searchParams.get("ocr")).toBe("false");
    expect(sent?.headers["Content-Type"] ?? sent?.headers["content-type"]).toBe("application/octet-stream");
    expect(sent?.body).toBeInstanceOf(Blob);
  });

  it("refuses a file over the size limit before sending it", async () => {
    const { calls } = mockApi(handlers);
    renderApp("/image-document");
    await userEvent.upload(await screen.findByLabelText("Image or document"), new File(["x".repeat(2000)], "big.pdf"));
    expect(screen.getByText(/larger than the/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyse" })).toBeDisabled();
    expect(calls.some((call) => call.method === "POST")).toBe(false);
  });

  it("needs collection:run to submit", async () => {
    mockApi({
      ...handlers,
      ...shellHandlers(authState({ permissions: ["evidence:read", "cases:read"], user: { roles: ["viewer"] } })),
    });
    renderApp("/image-document");
    expect(await screen.findByText("Submitting a file needs the collection:run permission.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Image or document")).toBeNull();
  });
});
