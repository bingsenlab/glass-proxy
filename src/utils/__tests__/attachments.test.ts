import { describe, expect, it, vi } from "vitest";
import type { BodyMeta } from "@/types/flow";
import {
  copyImageBlobToClipboard,
  hasDeclaredMimeMismatch,
  normalizeMimeType,
  shouldInspectAttachments,
} from "../attachments";

function makeMeta(overrides: Partial<BodyMeta> = {}): BodyMeta {
  return {
    encoding: null,
    content_type: "application/json",
    size_bytes: 256,
    decoded_size_bytes: 256,
    is_binary: false,
    is_truncated: false,
    is_blob: false,
    sha256: "abc",
    ...overrides,
  };
}

describe("attachments helpers", () => {
  it("normalizes common mobile image MIME aliases", () => {
    expect(normalizeMimeType("image/jpg")).toBe("image/jpeg");
    expect(normalizeMimeType("IMAGE/X-PNG; charset=binary")).toBe("image/png");
    expect(normalizeMimeType("application/json; charset=utf-8")).toBe("application/json");
  });

  it("inspects multipart, media, downloads, and binary bodies while skipping plain JSON and gRPC", () => {
    expect(shouldInspectAttachments(makeMeta({ content_type: "application/json" }))).toBe(false);
    expect(shouldInspectAttachments(makeMeta({ content_type: "text/html; charset=utf-8" }))).toBe(false);
    expect(
      shouldInspectAttachments(
        makeMeta({ content_type: "application/grpc+proto", is_binary: true }),
      ),
    ).toBe(false);
    expect(shouldInspectAttachments(makeMeta({ is_truncated: true, is_binary: true }))).toBe(false);
    expect(
      shouldInspectAttachments(makeMeta({ size_bytes: 0, decoded_size_bytes: 0, is_binary: true })),
    ).toBe(false);

    expect(
      shouldInspectAttachments(
        makeMeta({
          content_type: "multipart/form-data; boundary=--dio-boundary-3663736846",
          is_binary: true,
        }),
      ),
    ).toBe(true);
    expect(
      shouldInspectAttachments(makeMeta({ content_type: "image/svg+xml", is_binary: false })),
    ).toBe(true);
    expect(
      shouldInspectAttachments(makeMeta({ content_type: "application/pdf", is_binary: true })),
    ).toBe(true);
    expect(
      shouldInspectAttachments(
        makeMeta({ content_type: "text/plain", is_binary: false }),
        [["Content-Disposition", 'attachment; filename="report.csv"']],
      ),
    ).toBe(true);
  });

  it("detects meaningful declared vs detected MIME mismatches without flagging aliases", () => {
    expect(hasDeclaredMimeMismatch("image/jpg", "image/jpeg")).toBe(false);
    expect(hasDeclaredMimeMismatch("image/png; charset=binary", "image/png")).toBe(false);
    expect(hasDeclaredMimeMismatch("application/octet-stream", "image/jpeg")).toBe(true);
    expect(hasDeclaredMimeMismatch("image/png", "image/jpeg")).toBe(true);
  });

  it("invokes navigator.clipboard.write synchronously with a ClipboardItem PNG promise", async () => {
    const pngBlob = new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" });
    let resolveFetch!: (b: Blob) => void;
    const delayedFetch = () =>
      new Promise<Blob>((resolve) => {
        resolveFetch = resolve;
      });

    const writtenItems: unknown[] = [];
    const writeMock = vi.fn(async (items: unknown[]) => {
      writtenItems.push(...items);
    });
    class FakeClipboardItem {
      data: Record<string, Blob | Promise<Blob>>;
      constructor(data: Record<string, Blob | Promise<Blob>>) {
        this.data = data;
      }
    }

    const origClipboard = navigator.clipboard;
    const origClipboardItem = (globalThis as Record<string, unknown>).ClipboardItem;
    Object.defineProperty(navigator, "clipboard", { value: { write: writeMock }, configurable: true });
    (globalThis as Record<string, unknown>).ClipboardItem = FakeClipboardItem;

    try {
      const pendingCopy = copyImageBlobToClipboard(delayedFetch);
      // Must be invoked synchronously before the async image fetch resolves
      expect(writeMock).toHaveBeenCalledTimes(1);
      const item = writtenItems[0] as FakeClipboardItem;
      expect(item.data["image/png"]).toBeInstanceOf(Promise);

      resolveFetch(pngBlob);
      const resolvedBlob = await item.data["image/png"];
      expect(resolvedBlob).toBe(pngBlob);
      await pendingCopy;
    } finally {
      Object.defineProperty(navigator, "clipboard", { value: origClipboard, configurable: true });
      (globalThis as Record<string, unknown>).ClipboardItem = origClipboardItem;
    }
  });
});
