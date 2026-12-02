import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  File,
  FileArchive,
  FileCode2,
  FileText,
  Film,
  FolderOpen,
  Image as ImageIcon,
  Maximize2,
  Music,
  Paperclip,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { type RefObject, useCallback, useEffect, useRef, useState } from "react";
import { Badge, Button, ModalDialog } from "@/components/ui";
import { useT } from "@/i18n";
import type { EngineApiClient } from "@/services/engineApi";
import { isTauriRuntime, revealExportedFile, saveFlowAttachment } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { usePreferencesStore } from "@/store/usePreferencesStore";
import type {
  AttachmentKind,
  FlowAttachmentItem,
  FlowAttachmentsAnalysis,
  FlowMultipartField,
} from "@/types/flow";
import {
  copyImageBlobToClipboard,
  hasDeclaredMimeMismatch,
  triggerBrowserBlobDownload,
} from "@/utils/attachments";
import { formatBytes } from "@/utils/format";
import { CodeEditorView, type CodeLanguage } from "./CodeEditorView";

interface AttachmentViewerProps {
  flowId: string;
  side: "request" | "response";
  analysis: FlowAttachmentsAnalysis;
}

type LightboxBg = "checker" | "dark" | "light";

function pickAttachmentIcon(kind: AttachmentKind, mime: string) {
  if (kind === "image") return ImageIcon;
  if (kind === "video") return Film;
  if (kind === "audio") return Music;
  if (kind === "pdf" || kind === "text") return FileText;
  if (
    mime.includes("zip") ||
    mime.includes("gzip") ||
    mime.includes("tar") ||
    mime.includes("rar") ||
    mime.includes("7z") ||
    mime.includes("android.package")
  ) {
    return FileArchive;
  }
  if (mime.includes("wasm") || mime.includes("javascript")) return FileCode2;
  return File;
}

function guessCodeLanguage(mime: string, filename: string): CodeLanguage {
  const lowMime = mime.toLowerCase();
  const lowName = filename.toLowerCase();
  if (lowMime.includes("json") || lowName.endsWith(".json")) return "json";
  if (lowMime.includes("html") || lowName.endsWith(".html") || lowName.endsWith(".htm")) return "html";
  if (lowMime.includes("xml") || lowName.endsWith(".xml") || lowName.endsWith(".plist")) return "xml";
  if (lowMime.includes("javascript") || lowName.endsWith(".js") || lowName.endsWith(".ts")) return "javascript";
  if (lowMime.includes("css") || lowName.endsWith(".css")) return "css";
  return "plain";
}

function formatMimeShort(mime: string): string {
  const low = mime.toLowerCase();
  if (low === "image/jpeg") return "JPEG";
  if (low === "image/svg+xml") return "SVG";
  if (low === "image/x-icon") return "ICO";
  if (low.startsWith("image/")) return low.slice("image/".length).toUpperCase();
  if (low === "application/pdf") return "PDF";
  if (low === "application/octet-stream") return "BIN";
  if (low === "application/zip") return "ZIP";
  if (low === "application/vnd.android.package-archive") return "APK";
  return mime;
}

interface ImageLightboxProps {
  open: boolean;
  onClose: () => void;
  attachment: FlowAttachmentItem | null;
  blobUrl: string | null;
  dimensions: { width: number; height: number } | null;
  saving: boolean;
  savedPath: string | null;
  copyingImage: boolean;
  onSave: () => void;
  onReveal: () => void;
  onCopyImage: () => void;
  revealLabel: string;
}

function ImageLightbox({
  open,
  onClose,
  attachment,
  blobUrl,
  dimensions,
  saving,
  savedPath,
  copyingImage,
  onSave,
  onReveal,
  onCopyImage,
  revealLabel,
}: ImageLightboxProps) {
  const { t } = useT();
  const [zoom, setZoom] = useState<"fit" | number>("fit");
  const [bg, setBg] = useState<LightboxBg>("checker");

  useEffect(() => {
    if (open) {
      setZoom("fit");
    }
  }, [open, attachment?.id]);

  if (!attachment) return null;

  const zoomPercent = zoom === "fit" ? null : Math.round(zoom * 100);
  const stepZoom = (delta: number) => {
    setZoom((prev) => {
      const current = prev === "fit" ? 1 : prev;
      return Math.min(4, Math.max(0.25, Number((current + delta).toFixed(2))));
    });
  };

  const bgClass =
    bg === "checker"
      ? "gp-checkerboard"
      : bg === "dark"
        ? "bg-[#111210]"
        : "bg-[#ffffff]";

  const subtitleParts = [
    attachment.detected_mime,
    dimensions ? `${dimensions.width} × ${dimensions.height} px` : null,
    formatBytes(attachment.size_bytes),
  ].filter(Boolean);

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={attachment.filename}
      subtitle={subtitleParts.join(" · ")}
      icon={<ImageIcon className="h-4 w-4 text-cyan" aria-hidden="true" />}
      size="2xl"
      bodyClassName="p-0 flex flex-col overflow-hidden"
      headerExtra={
        <div className="flex items-center gap-1.5">
          <Button variant="secondary" size="xs" loading={copyingImage} onClick={onCopyImage}>
            <Copy className="h-3 w-3" aria-hidden="true" />
            <span>{t("attach.copyImage")}</span>
          </Button>
          <Button variant="primary" size="xs" loading={saving} onClick={onSave}>
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>{saving ? t("attach.saving") : t("attach.saveImage")}</span>
          </Button>
          {savedPath && (
            <Button variant="secondary" size="xs" onClick={onReveal} title={revealLabel}>
              <FolderOpen className="h-3 w-3" aria-hidden="true" />
              <span>{revealLabel}</span>
            </Button>
          )}
        </div>
      }
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-1">
            <Button
              variant="secondary"
              size="xs"
              onClick={() => stepZoom(-0.25)}
              disabled={typeof zoom === "number" && zoom <= 0.25}
              title={t("attach.zoomOut")}
              aria-label={t("attach.zoomOut")}
            >
              <ZoomOut className="h-3 w-3" aria-hidden="true" />
            </Button>
            <Button
              variant={zoom === "fit" ? "primary" : "secondary"}
              size="xs"
              onClick={() => setZoom("fit")}
            >
              {t("attach.zoomFit")}
            </Button>
            <Button
              variant={zoom === 1 ? "primary" : "secondary"}
              size="xs"
              onClick={() => setZoom(1)}
            >
              {t("attach.zoomActual")}
            </Button>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => stepZoom(0.25)}
              disabled={typeof zoom === "number" && zoom >= 4}
              title={t("attach.zoomIn")}
              aria-label={t("attach.zoomIn")}
            >
              <ZoomIn className="h-3 w-3" aria-hidden="true" />
            </Button>
            {zoomPercent != null && (
              <span className="ms-1.5 font-mono-code text-fg-secondary">{zoomPercent}%</span>
            )}
          </div>

          <div className="inline-flex items-center gap-0.5 rounded-[7px] border border-border bg-field p-0.5">
            {(
              [
                { id: "checker", label: t("attach.bgChecker") },
                { id: "dark", label: t("attach.bgDark") },
                { id: "light", label: t("attach.bgLight") },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={bg === opt.id}
                onClick={() => setBg(opt.id)}
                className="cursor-pointer rounded-[5px] px-2 py-0.5 text-[11px] text-fg-muted transition-colors hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      }
    >
      <div className={`flex h-[min(68vh,640px)] w-full overflow-auto p-6 ${bgClass}`}>
        {blobUrl && (
          <img
            src={blobUrl}
            alt={attachment.filename}
            style={
              zoom === "fit"
                ? undefined
                : dimensions
                  ? {
                      width: `${Math.round(dimensions.width * zoom)}px`,
                      height: `${Math.round(dimensions.height * zoom)}px`,
                      maxWidth: "none",
                      maxHeight: "none",
                    }
                  : {
                      transform: `scale(${zoom})`,
                      transformOrigin: "top left",
                    }
            }
            className={
              zoom === "fit"
                ? "m-auto max-h-full max-w-full rounded-[4px] object-contain shadow-[var(--gp-shadow-chrome)]"
                : "m-auto shrink-0 rounded-[4px] shadow-[var(--gp-shadow-chrome)]"
            }
          />
        )}
      </div>
    </ModalDialog>
  );
}

interface AttachmentCardProps {
  flowId: string;
  side: "request" | "response";
  attachment: FlowAttachmentItem;
  api: EngineApiClient | null;
  singleMode: boolean;
  eagerLoad: boolean;
  scrollRootRef: RefObject<HTMLDivElement | null>;
  savedPath: string | null;
  saving: boolean;
  revealLabel: string;
  onSave: (attachment: FlowAttachmentItem, cachedBlob: Blob | null) => Promise<void>;
  onReveal: (path: string) => Promise<void>;
}

function AttachmentCard({
  flowId,
  side,
  attachment,
  api,
  singleMode,
  eagerLoad,
  scrollRootRef,
  savedPath,
  saving,
  revealLabel,
  onSave,
  onReveal,
}: AttachmentCardProps) {
  const { t } = useT();
  const showToast = useAppStore((s) => s.showToast);

  const shouldLoadMediaBlob =
    attachment.previewable &&
    (attachment.kind === "image" || attachment.kind === "audio" || attachment.kind === "video");

  const [inView, setInView] = useState(eagerLoad);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [mediaLoading, setMediaLoading] = useState(shouldLoadMediaBlob && eagerLoad);
  const [mediaError, setMediaError] = useState(false);
  const [naturalDims, setNaturalDims] = useState<{ width: number; height: number } | null>(
    attachment.width && attachment.height
      ? { width: attachment.width, height: attachment.height }
      : null,
  );
  const [lightboxOpen, setLightboxOpen] = useState(false);
  const [copyingImage, setCopyingImage] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [showHeaders, setShowHeaders] = useState(false);
  const [showTextPreview, setShowTextPreview] = useState(singleMode && attachment.kind === "text");

  const cardRef = useRef<HTMLDivElement | null>(null);
  const blobRef = useRef<Blob | null>(null);

  useEffect(() => {
    setNaturalDims(
      attachment.width && attachment.height
        ? { width: attachment.width, height: attachment.height }
        : null,
    );
  }, [attachment.width, attachment.height, attachment.id]);

  useEffect(() => {
    if (!shouldLoadMediaBlob) {
      setInView(false);
      return;
    }
    if (eagerLoad || typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const el = cardRef.current;
    if (!el) return;
    setInView(false);
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setInView(true);
          observer.disconnect();
        }
      },
      { root: scrollRootRef.current, rootMargin: "200px 0px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [eagerLoad, shouldLoadMediaBlob, scrollRootRef, flowId, side, attachment.id]);

  useEffect(() => {
    blobRef.current = null;
    if (!api || !shouldLoadMediaBlob || !inView) {
      setBlobUrl(null);
      setMediaLoading(false);
      setMediaError(false);
      return;
    }

    const controller = new AbortController();
    let activeUrl: string | null = null;
    setMediaLoading(true);
    setMediaError(false);

    api
      .fetchFlowAttachmentBlob(flowId, side, attachment.id, controller.signal)
      .then(({ blob }) => {
        if (controller.signal.aborted) return;
        blobRef.current = blob;
        activeUrl = URL.createObjectURL(blob);
        setBlobUrl(activeUrl);
        setMediaLoading(false);
      })
      .catch((err) => {
        if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        setMediaError(true);
        setMediaLoading(false);
      });

    return () => {
      controller.abort();
      if (activeUrl) {
        URL.revokeObjectURL(activeUrl);
      }
    };
  }, [api, flowId, side, attachment.id, shouldLoadMediaBlob, inView]);

  const handleCopyImage = () => {
    if (!api) return;
    setCopyingImage(true);
    const getBlob = async (): Promise<Blob> => {
      if (blobRef.current) return blobRef.current;
      const res = await api.fetchFlowAttachmentBlob(flowId, side, attachment.id);
      blobRef.current = res.blob;
      return res.blob;
    };
    // Start clipboard.write synchronously inside the click handler so WKWebView preserves user activation
    void copyImageBlobToClipboard(getBlob)
      .then(() => {
        showToast("success", t("attach.copiedImageToast"));
      })
      .catch((err) => {
        showToast(
          "error",
          err instanceof Error
            ? `${t("attach.copyImageFailed")}: ${err.message}`
            : t("attach.copyImageFailed"),
        );
      })
      .finally(() => {
        setCopyingImage(false);
      });
  };

  const handleCopySha = async () => {
    if (!attachment.sha256) return;
    try {
      await navigator.clipboard.writeText(attachment.sha256);
      setCopiedSha(true);
      showToast("success", t("attach.copiedSha256Toast"));
      window.setTimeout(() => setCopiedSha(false), 1500);
    } catch {
      showToast("error", t("toast.clipboardDenied"));
    }
  };

  const Icon = pickAttachmentIcon(attachment.kind, attachment.detected_mime);
  const mimeMismatch = hasDeclaredMimeMismatch(attachment.content_type, attachment.detected_mime);
  const saveLabel = attachment.kind === "image" ? t("attach.saveImage") : t("attach.saveFile");

  return (
    <div ref={cardRef} className="flex shrink-0 flex-col overflow-hidden rounded-[10px] border border-border bg-surface">
      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle bg-surface-subtle/60 px-3.5 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[7px] border border-border bg-field text-fg-secondary">
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className="truncate font-mono-code text-xs font-medium text-fg select-text"
                title={attachment.filename}
              >
                {attachment.filename}
              </span>
              {attachment.field_name && (
                <Badge tone="neutral" className="font-mono-code">
                  {attachment.field_name}
                </Badge>
              )}
              <Badge tone={attachment.kind === "image" ? "cyan" : "neutral"}>
                {formatMimeShort(attachment.detected_mime)}
              </Badge>
              {mimeMismatch && attachment.content_type && (
                <span title={attachment.content_type}>
                  <Badge tone="warning">
                    {t("attach.declaredMime", {
                      mime: attachment.content_type.split(";")[0]?.trim() ?? attachment.content_type,
                    })}
                  </Badge>
                </span>
              )}
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono-code text-[10px] text-fg-muted">
              <span>{formatBytes(attachment.size_bytes)}</span>
              {naturalDims && (
                <>
                  <span>·</span>
                  <span>
                    {naturalDims.width} × {naturalDims.height} px
                  </span>
                </>
              )}
              {attachment.sha256 && (
                <>
                  <span>·</span>
                  <button
                    type="button"
                    onClick={() => void handleCopySha()}
                    title={t("attach.copySha256")}
                    className="inline-flex cursor-pointer items-center gap-1 hover:text-fg transition-colors"
                  >
                    <span>sha256:{attachment.sha256.slice(0, 12)}</span>
                    {copiedSha ? (
                      <Check className="h-2.5 w-2.5 text-success" aria-hidden="true" />
                    ) : (
                      <Copy className="h-2.5 w-2.5 opacity-70" aria-hidden="true" />
                    )}
                  </button>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {attachment.kind === "image" && blobUrl && !mediaError && (
            <>
              <Button
                variant="subtle"
                size="xs"
                onClick={() => setLightboxOpen(true)}
                title={t("attach.zoomPreview")}
              >
                <Maximize2 className="h-3 w-3" aria-hidden="true" />
                <span>{t("attach.zoomPreview")}</span>
              </Button>
              <Button
                variant="subtle"
                size="xs"
                loading={copyingImage}
                onClick={handleCopyImage}
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                <span>{t("attach.copyImage")}</span>
              </Button>
            </>
          )}

          <Button
            variant="primary"
            size="xs"
            loading={saving}
            onClick={() => void onSave(attachment, blobRef.current)}
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>{saving ? t("attach.saving") : saveLabel}</span>
          </Button>

          {savedPath && (
            <Button
              variant="secondary"
              size="xs"
              onClick={() => void onReveal(savedPath)}
              title={revealLabel}
            >
              <FolderOpen className="h-3 w-3 text-cyan" aria-hidden="true" />
              <span>{revealLabel}</span>
            </Button>
          )}
        </div>
      </div>

      {/* Preview body */}
      {attachment.kind === "image" ? (
        <div className="gp-checkerboard relative flex min-h-[160px] items-center justify-center p-4">
          {!inView || mediaLoading ? (
            <span className="text-xs text-fg-muted">{t("attach.previewLoading")}</span>
          ) : mediaError || !blobUrl ? (
            <div className="flex flex-col items-center justify-center gap-2 py-6 text-center text-xs text-fg-secondary">
              <ImageIcon className="h-7 w-7 text-fg-muted" aria-hidden="true" />
              <p className="max-w-sm text-[11px] text-fg-muted">{t("attach.previewUnavailable")}</p>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setLightboxOpen(true)}
              title={t("attach.zoomPreview")}
              className="group relative flex cursor-zoom-in items-center justify-center rounded-[6px] focus-visible:outline-accent"
            >
              <img
                src={blobUrl}
                alt={attachment.filename}
                onLoad={(e) => {
                  const el = e.currentTarget;
                  if (el.naturalWidth > 0 && el.naturalHeight > 0) {
                    setNaturalDims({ width: el.naturalWidth, height: el.naturalHeight });
                  }
                }}
                onError={() => setMediaError(true)}
                className={`rounded-[4px] object-contain shadow-[var(--gp-shadow-chrome)] transition-transform ${
                  singleMode ? "max-h-[420px] max-w-full" : "max-h-[260px] max-w-full"
                }`}
              />
            </button>
          )}
        </div>
      ) : attachment.kind === "audio" && attachment.previewable ? (
        <div className="flex items-center justify-center bg-canvas/70 px-4 py-5">
          {!inView || mediaLoading ? (
            <span className="text-xs text-fg-muted">{t("attach.previewLoading")}</span>
          ) : mediaError || !blobUrl ? (
            <span className="text-[11px] text-fg-muted">{t("attach.previewUnavailable")}</span>
          ) : (
            <audio controls src={blobUrl} className="w-full max-w-md" />
          )}
        </div>
      ) : attachment.kind === "video" && attachment.previewable ? (
        <div className="flex items-center justify-center bg-[#111210] p-3">
          {!inView || mediaLoading ? (
            <span className="py-6 text-xs text-fg-muted">{t("attach.previewLoading")}</span>
          ) : mediaError || !blobUrl ? (
            <span className="py-6 text-[11px] text-fg-muted">{t("attach.previewUnavailable")}</span>
          ) : (
            <video
              controls
              src={blobUrl}
              className={`rounded-[4px] ${singleMode ? "max-h-[420px]" : "max-h-[260px]"} max-w-full`}
            />
          )}
        </div>
      ) : attachment.kind === "text" && attachment.text_preview !== null ? (
        <div className="flex flex-col bg-canvas">
          <div className="flex items-center justify-between border-b border-border-subtle px-3.5 py-1.5 text-[11px]">
            <button
              type="button"
              onClick={() => setShowTextPreview((v) => !v)}
              className="inline-flex cursor-pointer items-center gap-1 text-fg-secondary hover:text-fg"
            >
              {showTextPreview ? (
                <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>
                {showTextPreview ? t("attach.textPreviewHide") : t("attach.textPreviewShow")}
              </span>
            </button>
          </div>
          {showTextPreview && (
            <div className="h-[220px] overflow-hidden">
              <CodeEditorView
                value={attachment.text_preview}
                language={guessCodeLanguage(attachment.detected_mime, attachment.filename)}
                wrapLines
              />
            </div>
          )}
        </div>
      ) : (
        <div className="flex items-center justify-between gap-3 bg-canvas/50 px-4 py-4 text-xs text-fg-secondary">
          <div className="flex items-center gap-2.5 min-w-0">
            <Icon className="h-5 w-5 shrink-0 text-fg-muted" aria-hidden="true" />
            <div className="min-w-0">
              <p className="truncate font-mono-code text-[11px] text-fg">
                {attachment.detected_mime}
              </p>
              <p className="text-[11px] text-fg-muted">{t("attach.previewUnavailable")}</p>
            </div>
          </div>
        </div>
      )}

      {/* Optional collapsible multipart part headers */}
      {attachment.headers.length > 0 && (
        <div className="border-t border-border-subtle bg-surface-subtle/35">
          <button
            type="button"
            onClick={() => setShowHeaders((v) => !v)}
            className="flex w-full cursor-pointer items-center gap-1 px-3.5 py-1.5 text-[10px] font-medium text-fg-muted hover:text-fg"
          >
            {showHeaders ? (
              <ChevronDown className="h-3 w-3" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-3 w-3" aria-hidden="true" />
            )}
            <span>{t("attach.partHeaders", { count: attachment.headers.length })}</span>
          </button>
          {showHeaders && (
            <div className="divide-y divide-border-subtle border-t border-border-subtle bg-canvas px-3.5 py-1 font-mono-code text-[11px]">
              {attachment.headers.map(([k, v], idx) => (
                <div key={`${k}-${idx}`} className="flex gap-3 py-1">
                  <span className="w-40 shrink-0 truncate text-fg-muted">{k}</span>
                  <span className="min-w-0 flex-1 break-all text-fg select-text">{v}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {attachment.kind === "image" && (
        <ImageLightbox
          open={lightboxOpen}
          onClose={() => setLightboxOpen(false)}
          attachment={attachment}
          blobUrl={blobUrl}
          dimensions={naturalDims}
          saving={saving}
          savedPath={savedPath}
          copyingImage={copyingImage}
          onSave={() => void onSave(attachment, blobRef.current)}
          onReveal={() => {
            if (savedPath) void onReveal(savedPath);
          }}
          onCopyImage={handleCopyImage}
          revealLabel={revealLabel}
        />
      )}
    </div>
  );
}

function MultipartFieldsSection({ fields }: { fields: FlowMultipartField[] }) {
  const { t } = useT();
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const handleCopyField = async (idx: number, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedIdx(idx);
      window.setTimeout(() => setCopiedIdx((cur) => (cur === idx ? null : cur)), 1400);
    } catch {
      // Ignore
    }
  };

  return (
    <div className="shrink-0 overflow-hidden rounded-[10px] border border-border bg-surface">
      <div className="flex items-center justify-between border-b border-border-subtle bg-surface-subtle/60 px-3.5 py-2 text-[11px] font-medium text-fg">
        <span>{t("attach.formFieldsTitle", { count: fields.length })}</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left font-mono-code text-[11px]">
          <thead>
            <tr className="border-b border-border-subtle bg-surface-subtle/30 text-[10px] text-fg-muted">
              <th className="w-44 px-3.5 py-1.5 font-medium">{t("attach.fieldName")}</th>
              <th className="px-3.5 py-1.5 font-medium">{t("attach.fieldValue")}</th>
              <th className="w-20 px-3 py-1.5 text-right font-medium">{t("attach.fieldSize")}</th>
              <th className="w-10 px-2 py-1.5" />
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {fields.map((field) => (
              <tr key={`${field.name}-${field.index}`} className="hover:bg-surface-hover align-top">
                <td className="px-3.5 py-2 font-medium text-fg select-text break-all">
                  <div>{field.name}</div>
                  {field.content_type && (
                    <div className="mt-0.5 text-[10px] font-normal text-fg-muted">
                      {field.content_type}
                    </div>
                  )}
                </td>
                <td className="px-3.5 py-2 text-fg-secondary select-text whitespace-pre-wrap break-all">
                  {field.value}
                  {field.truncated && (
                    <Badge tone="warning" className="ms-1.5">
                      {t("attach.truncatedBadge")}
                    </Badge>
                  )}
                </td>
                <td className="px-3 py-2 text-right text-[10px] text-fg-muted whitespace-nowrap">
                  {formatBytes(field.size_bytes)}
                </td>
                <td className="px-2 py-1.5 text-right">
                  <button
                    type="button"
                    onClick={() => void handleCopyField(field.index, field.value)}
                    title={t("common.copy")}
                    aria-label={t("common.copy")}
                    className="inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-[5px] text-fg-muted hover:bg-surface-active hover:text-fg"
                  >
                    {copiedIdx === field.index ? (
                      <Check className="h-3 w-3 text-success" aria-hidden="true" />
                    ) : (
                      <Copy className="h-3 w-3" aria-hidden="true" />
                    )}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AttachmentViewer({ flowId, side, analysis }: AttachmentViewerProps) {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const platformOs = usePreferencesStore((s) => s.platformInfo.os);

  const [savingIds, setSavingIds] = useState<Record<string, boolean>>({});
  const [savedPaths, setSavedPaths] = useState<Record<string, string>>({});
  const [exportingAll, setExportingAll] = useState(false);
  const scrollRootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setSavingIds({});
    setSavedPaths({});
    setExportingAll(false);
  }, [flowId, side]);

  const revealLabel =
    platformOs === "macos" ? t("attach.revealInFinder") : t("attach.revealInFolder");

  const saveSingleAttachment = useCallback(
    async (
      attachment: FlowAttachmentItem,
      cachedBlob: Blob | null,
      opts?: { silentSuccess?: boolean; silentError?: boolean },
    ): Promise<boolean> => {
      if (!api) return false;
      setSavingIds((prev) => ({ ...prev, [attachment.id]: true }));
      try {
        if (isTauriRuntime()) {
          const res = await saveFlowAttachment({
            flowId,
            side,
            attachmentId: attachment.id,
            filename: attachment.filename,
          });
          setSavedPaths((prev) => ({ ...prev, [attachment.id]: res.savedPath }));
          if (!opts?.silentSuccess) {
            showToast("success", t("attach.savedToast", { filename: res.filename }));
          }
          return true;
        }
        let blob = cachedBlob;
        if (!blob) {
          const res = await api.fetchFlowAttachmentBlob(flowId, side, attachment.id);
          blob = res.blob;
        }
        triggerBrowserBlobDownload(blob, attachment.filename);
        if (!opts?.silentSuccess) {
          showToast("success", t("attach.savedToast", { filename: attachment.filename }));
        }
        return true;
      } catch (err) {
        if (!opts?.silentError) {
          showToast(
            "error",
            err instanceof Error
              ? `${t("attach.saveFailed")}: ${err.message}`
              : t("attach.saveFailed"),
          );
        }
        return false;
      } finally {
        setSavingIds((prev) => ({ ...prev, [attachment.id]: false }));
      }
    },
    [api, flowId, side, showToast, t],
  );

  const handleReveal = useCallback(
    async (path: string) => {
      try {
        await revealExportedFile(path);
      } catch (err) {
        showToast(
          "error",
          err instanceof Error ? `${t("attach.revealFailed")}: ${err.message}` : t("attach.revealFailed"),
        );
      }
    },
    [showToast, t],
  );

  const handleExportAll = async () => {
    if (analysis.attachments.length === 0 || exportingAll) return;
    setExportingAll(true);
    let savedCount = 0;
    const failedNames: string[] = [];
    try {
      for (const att of analysis.attachments) {
        const ok = await saveSingleAttachment(att, null, {
          silentSuccess: true,
          silentError: true,
        });
        if (ok) {
          savedCount += 1;
        } else {
          failedNames.push(att.filename);
        }
      }
      if (failedNames.length === 0 && savedCount > 0) {
        showToast("success", t("attach.exportedAllToast", { count: savedCount }));
      } else if (failedNames.length > 0) {
        const preview =
          failedNames.length > 3
            ? `${failedNames.slice(0, 3).join(", ")} +${failedNames.length - 3}`
            : failedNames.join(", ");
        if (savedCount > 0) {
          showToast(
            "warn",
            t("attach.exportAllPartialToast", {
              saved: savedCount,
              failed: failedNames.length,
              names: preview,
            }),
          );
        } else {
          showToast(
            "error",
            t("attach.exportAllFailedToast", {
              count: failedNames.length,
              names: preview,
            }),
          );
        }
      }
    } finally {
      setExportingAll(false);
    }
  };

  const isMultipart = analysis.kind === "multipart";
  const singleAttachmentMode = analysis.attachments.length === 1 && analysis.fields.length === 0;

  if (analysis.attachments.length === 0 && analysis.fields.length === 0) {
    return (
      <div className="flex h-full items-center justify-center p-4 text-xs text-fg-muted">
        {t("attach.noAttachments")}
      </div>
    );
  }

  return (
    <div ref={scrollRootRef} className="h-full overflow-auto p-3.5 space-y-3">
      {/* Summary bar for multipart payloads or multi-attachment requests */}
      {(isMultipart || analysis.attachments.length > 1) && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-border bg-surface-subtle/70 px-3.5 py-2 text-[11px]">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Paperclip className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
            <span className="font-medium text-fg">
              {t("attach.multipartSummary", {
                files: analysis.attachments.length,
                fields: analysis.fields.length,
              })}
            </span>
            {analysis.boundary && (
              <span
                className="max-w-[280px] truncate rounded-[5px] border border-border-subtle bg-field px-1.5 py-0.5 font-mono-code text-[10px] text-fg-muted"
                title={`boundary=${analysis.boundary}`}
              >
                boundary={analysis.boundary}
              </span>
            )}
          </div>

          {analysis.attachments.length > 1 && (
            <Button
              variant="secondary"
              size="xs"
              loading={exportingAll}
              onClick={() => void handleExportAll()}
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              <span>{t("attach.exportAll", { count: analysis.attachments.length })}</span>
            </Button>
          )}
        </div>
      )}

      {/* Attachments */}
      {analysis.attachments.length > 0 && (
        <div className="space-y-3">
          {analysis.attachments.map((att, idx) => (
            <AttachmentCard
              key={att.id}
              flowId={flowId}
              side={side}
              attachment={att}
              api={api}
              singleMode={singleAttachmentMode}
              eagerLoad={idx < 2}
              scrollRootRef={scrollRootRef}
              savedPath={savedPaths[att.id] ?? null}
              saving={Boolean(savingIds[att.id])}
              revealLabel={revealLabel}
              onSave={(target, blob) => saveSingleAttachment(target, blob).then(() => {})}
              onReveal={handleReveal}
            />
          ))}
        </div>
      )}

      {/* Multipart text form fields */}
      {analysis.fields.length > 0 && <MultipartFieldsSection fields={analysis.fields} />}
    </div>
  );
}
