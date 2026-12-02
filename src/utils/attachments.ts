import type { BodyMeta } from "@/types/flow";

const ATTACHMENT_CONTENT_TYPE_PREFIXES = [
  "multipart/",
  "image/",
  "video/",
  "audio/",
  "font/",
  "application/pdf",
  "application/octet-stream",
  "binary/octet-stream",
  "application/zip",
  "application/x-zip-compressed",
  "application/gzip",
  "application/x-gzip",
  "application/x-tar",
  "application/x-7z-compressed",
  "application/vnd.rar",
  "application/wasm",
  "application/msword",
  "application/vnd.",
];

const MIME_ALIASES: Record<string, string> = {
  "image/jpg": "image/jpeg",
  "image/pjpeg": "image/jpeg",
  "image/x-png": "image/png",
  "image/x-ms-bmp": "image/bmp",
  "image/vnd.microsoft.icon": "image/x-icon",
  "image/ico": "image/x-icon",
  "audio/x-wav": "audio/wav",
  "audio/mp3": "audio/mpeg",
};

export function normalizeMimeType(ct: string | null | undefined): string {
  if (!ct) return "";
  const base = ct.split(";")[0]?.trim().toLowerCase() ?? "";
  return MIME_ALIASES[base] ?? base;
}

export function isProtobufContentType(ct: string | null | undefined): boolean {
  const base = normalizeMimeType(ct);
  return base.startsWith("application/grpc") || base.includes("protobuf");
}

/**
 * Lightweight pre-filter so regular JSON / HTML / CSS / JS bodies do not issue an extra
 * `/attachments` call, while multipart forms, images, media, downloads, and binary uploads do.
 */
export function shouldInspectAttachments(
  meta: BodyMeta | null,
  headers?: [string, string][],
): boolean {
  if (!meta || meta.is_truncated) return false;
  if (meta.size_bytes === 0 && meta.decoded_size_bytes === 0) return false;
  if (isProtobufContentType(meta.content_type)) return false;

  if (meta.is_binary) return true;

  const mime = normalizeMimeType(meta.content_type);
  if (ATTACHMENT_CONTENT_TYPE_PREFIXES.some((p) => mime === p || mime.startsWith(p))) {
    return true;
  }

  if (headers) {
    for (const [k, v] of headers) {
      if (k.toLowerCase() === "content-disposition") {
        const low = v.toLowerCase();
        if (low.includes("attachment") || low.includes("filename")) {
          return true;
        }
      }
    }
  }

  return false;
}

export function hasDeclaredMimeMismatch(
  declaredCt: string | null | undefined,
  detectedMime: string,
): boolean {
  if (!declaredCt) return false;
  const declared = normalizeMimeType(declaredCt);
  const detected = normalizeMimeType(detectedMime);
  if (!declared || !detected) return false;
  return declared !== detected;
}

export function triggerBrowserBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename || "attachment.bin";
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function convertImageBlobToPng(blob: Blob): Promise<Blob> {
  if (blob.type === "image/png") {
    return blob;
  }
  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Failed to decode image for clipboard copy"));
      el.src = url;
    });
    const width = img.naturalWidth || img.width;
    const height = img.naturalHeight || img.height;
    if (width <= 0 || height <= 0) {
      throw new Error("Image has empty dimensions");
    }
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("Canvas 2D context unavailable");
    }
    ctx.drawImage(img, 0, 0);
    return await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob((out) => {
        if (out) resolve(out);
        else reject(new Error("Failed to encode PNG for clipboard"));
      }, "image/png");
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function copyImageBlobToClipboard(
  source: Blob | (() => Promise<Blob>),
): Promise<void> {
  if (typeof ClipboardItem === "undefined" || !navigator.clipboard?.write) {
    throw new Error("Image clipboard API is not supported in this environment");
  }
  // Call navigator.clipboard.write synchronously inside the user click handler and hand the async
  // fetch/PNG conversion Promise to ClipboardItem so WKWebView/Safari retains user activation.
  let blobPromise: Promise<Blob>;
  if (typeof source === "function") {
    try {
      blobPromise = source();
    } catch (err) {
      blobPromise = Promise.reject(err);
    }
  } else {
    blobPromise = Promise.resolve(source);
  }
  const pngPromise = blobPromise.then((blob) => convertImageBlobToPng(blob));
  await navigator.clipboard.write([new ClipboardItem({ "image/png": pngPromise })]);
}
