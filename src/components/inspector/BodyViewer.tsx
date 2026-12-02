import {
  AlertTriangle,
  Binary,
  Check,
  Copy,
  Download,
  Hexagon,
  Image as ImageIcon,
  KeyRound,
  Paperclip,
  RefreshCw,
  Settings2,
  WrapText,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui";
import { useT } from "@/i18n";
import { isTauriRuntime, saveFlowAttachment } from "@/services/tauriBridge";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { BodyMeta, FlowAttachmentsAnalysis, FlowBodyPayload } from "@/types/flow";
import type { DecryptHookRunResult, ProtobufDecodeResult } from "@/types/ipc";
import {
  isProtobufContentType,
  shouldInspectAttachments,
  triggerBrowserBlobDownload,
} from "@/utils/attachments";
import { prettyFormatJsonLossless } from "@/utils/diff";
import { formatBytes } from "@/utils/format";
import { AttachmentViewer } from "./AttachmentViewer";
import { CodeEditorView, type CodeLanguage } from "./CodeEditorView";
import { detectGraphQLPayload, GraphQLViewer } from "./GraphQLViewer";

interface BodyViewerProps {
  flowId: string;
  side: "request" | "response";
  meta: BodyMeta | null;
  headers?: [string, string][];
  isStreamed: boolean;
}

type ViewMode = "preview" | "pretty" | "raw" | "hex" | "graphql" | "protobuf" | "decrypted";
const PAGE_BYTES = 262_144;

function detectLanguage(contentType: string | null, content: string): CodeLanguage {
  const ct = (contentType ?? "").toLowerCase();
  if (ct.includes("json")) return "json";
  if (ct.includes("html")) return "html";
  if (ct.includes("xml") || ct.includes("svg")) return "xml";
  if (ct.includes("javascript") || ct.includes("ecmascript")) return "javascript";
  if (ct.includes("css")) return "css";
  const trimmed = content.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "json";
  if (trimmed.startsWith("<")) return "xml";
  return "plain";
}

export function BodyViewer({ flowId, side, meta, headers, isStreamed }: BodyViewerProps) {
  const { t } = useT();
  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const protoSchemas = useAppStore((s) => s.protoSchemas);
  const decryptHooks = useAppStore((s) => s.decryptHooks);
  const setProtoModalOpen = useLayoutStore((s) => s.setProtoModalOpen);
  const setHooksModalOpen = useLayoutStore((s) => s.setHooksModalOpen);

  const [mode, setMode] = useState<ViewMode>("pretty");
  const [wrapLines, setWrapLines] = useState(true);
  const [payload, setPayload] = useState<FlowBodyPayload | null>(null);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [quickExporting, setQuickExporting] = useState(false);

  const [attachAnalysis, setAttachAnalysis] = useState<FlowAttachmentsAnalysis | null>(null);
  const [attachLoading, setAttachLoading] = useState(false);
  const [attachError, setAttachError] = useState<string | null>(null);
  const userPickedModeRef = useRef(false);

  const [protoSelection, setProtoSelection] = useState<string>("__auto__");
  const [protoResult, setProtoResult] = useState<ProtobufDecodeResult | null>(null);
  const [protoLoading, setProtoLoading] = useState(false);
  const protoReqSeq = useRef(0);

  const [hookSelection, setHookSelection] = useState<string>("__auto__");
  const [hookResult, setHookResult] = useState<DecryptHookRunResult | null>(null);
  const [hookLoading, setHookLoading] = useState(false);
  const hookReqSeq = useRef(0);

  const mayHaveAttachments = useMemo(
    () => !isStreamed && shouldInspectAttachments(meta, headers),
    [isStreamed, meta, headers],
  );

  const selectMode = useCallback((next: ViewMode) => {
    userPickedModeRef.current = true;
    setMode(next);
  }, []);

  useEffect(() => {
    userPickedModeRef.current = false;
    setOffset(0);
    setPayload(null);
    setProtoResult(null);
    setHookResult(null);
    setAttachAnalysis(null);
    setAttachError(null);
    if (isProtobufContentType(meta?.content_type)) {
      setMode("protobuf");
    } else if (mayHaveAttachments) {
      setMode("preview");
    } else if (meta?.is_binary) {
      setMode("hex");
    } else {
      setMode((prev) =>
        prev === "protobuf" || prev === "hex" || prev === "graphql" || prev === "preview"
          ? "pretty"
          : prev,
      );
    }
  }, [flowId, side, meta?.content_type, meta?.is_binary, mayHaveAttachments]);

  useEffect(() => {
    if (!api || !meta || isStreamed || !mayHaveAttachments) {
      setAttachAnalysis(null);
      setAttachLoading(false);
      setAttachError(null);
      return;
    }

    const controller = new AbortController();
    setAttachLoading(true);
    setAttachError(null);

    api
      .getFlowAttachments(flowId, side, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setAttachAnalysis(res);
        setAttachLoading(false);
        if (res.kind === "none" && !userPickedModeRef.current) {
          setMode(meta.is_binary ? "hex" : "pretty");
        }
      })
      .catch((err) => {
        if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        setAttachError(err instanceof Error ? err.message : t("attach.loadFailed"));
        setAttachLoading(false);
      });

    return () => {
      controller.abort();
    };
  }, [api, flowId, side, meta, isStreamed, mayHaveAttachments, t]);

  useEffect(() => {
    setOffset(0);
  }, [mode]);

  useEffect(() => {
    if (
      !api ||
      !meta ||
      isStreamed ||
      mode === "preview" ||
      mode === "protobuf" ||
      mode === "decrypted"
    ) {
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);

    const effectiveHex = mode === "hex" || (mode === "pretty" && Boolean(meta.is_binary));
    const apiView = effectiveHex ? "hex" : mode === "raw" ? "raw" : "text";
    const limit = effectiveHex ? 32_768 : PAGE_BYTES;

    api
      .getFlowBody(flowId, side, { view: apiView, offset, limit })
      .then((res) => {
        if (!cancelled) {
          setPayload(res);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : t("body.loadFailed"));
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [api, flowId, side, meta, isStreamed, mode, offset, t]);

  const runProtobufDecode = useCallback(() => {
    if (!api || !meta || isStreamed) return;
    const seq = ++protoReqSeq.current;
    setProtoLoading(true);
    const forceBlind = protoSelection === "__blind__";
    const messageType =
      protoSelection !== "__auto__" && protoSelection !== "__blind__" ? protoSelection : null;
    api
      .decodeProtobuf(flowId, side, { messageType, forceBlind })
      .then((res) => {
        if (seq !== protoReqSeq.current) return;
        setProtoResult(res);
        setProtoLoading(false);
      })
      .catch((err) => {
        if (seq !== protoReqSeq.current) return;
        setProtoResult({
          ok: false,
          is_grpc: false,
          frame_count: 0,
          schema_applied: false,
          message_type: null,
          trailers: {},
          warnings: [],
          decoded: null,
          formatted_json: "",
          error: err instanceof Error ? err.message : t("body.protoDecodeError"),
        });
        setProtoLoading(false);
      });
  }, [api, flowId, side, meta, isStreamed, protoSelection, t]);

  useEffect(() => {
    if (mode === "protobuf") {
      runProtobufDecode();
    }
  }, [mode, runProtobufDecode, protoSchemas]);

  const runDecryptHook = useCallback(() => {
    if (!api || !meta || isStreamed) return;
    const seq = ++hookReqSeq.current;
    setHookLoading(true);
    const hookId = hookSelection === "__auto__" ? null : hookSelection;
    api
      .runDecryptHook(flowId, side, hookId)
      .then((res) => {
        if (seq !== hookReqSeq.current) return;
        setHookResult(res);
        setHookLoading(false);
      })
      .catch((err) => {
        if (seq !== hookReqSeq.current) return;
        setHookResult({
          ok: false,
          matched: false,
          format: "text",
          output: "",
          logs: "",
          error: err instanceof Error ? err.message : t("body.hookRunError"),
          duration_ms: 0,
        });
        setHookLoading(false);
      });
  }, [api, flowId, side, meta, isStreamed, hookSelection, t]);

  useEffect(() => {
    if (mode === "decrypted") {
      runDecryptHook();
    }
  }, [mode, runDecryptHook, decryptHooks]);

  const graphqlParsed = useMemo(() => {
    if (!payload || payload.is_binary || payload.has_more) return null;
    return detectGraphQLPayload(payload.content, side);
  }, [payload, side]);

  const { displayContent, language } = useMemo(() => {
    if (mode === "protobuf") {
      return {
        displayContent: protoResult?.ok ? protoResult.formatted_json : "",
        language: "json" as CodeLanguage,
      };
    }
    if (mode === "decrypted") {
      return {
        displayContent: hookResult?.ok && hookResult.matched ? hookResult.output : "",
        language: (hookResult?.format === "json" ? "json" : "plain") as CodeLanguage,
      };
    }
    if (!payload) return { displayContent: "", language: "plain" as CodeLanguage };
    if (mode === "hex") {
      return { displayContent: payload.content, language: "plain" as CodeLanguage };
    }
    const lang = detectLanguage(payload.content_type, payload.content);
    if (mode === "pretty" && lang === "json" && !payload.has_more && !payload.is_binary) {
      const pretty = prettyFormatJsonLossless(payload.content);
      if (pretty !== null) {
        return { displayContent: pretty, language: "json" as CodeLanguage };
      }
    }
    return {
      displayContent: payload.content,
      language: mode === "raw" ? ("plain" as CodeLanguage) : lang,
    };
  }, [payload, mode, protoResult, hookResult]);

  const handleCopy = async () => {
    if (!displayContent) return;
    try {
      await navigator.clipboard.writeText(displayContent);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore
    }
  };

  const handleQuickExport = async () => {
    if (!api || !attachAnalysis || attachAnalysis.kind === "none") return;
    if (attachAnalysis.attachments.length !== 1) {
      selectMode("preview");
      return;
    }
    const target = attachAnalysis.attachments[0];
    setQuickExporting(true);
    try {
      if (isTauriRuntime()) {
        const res = await saveFlowAttachment({
          flowId,
          side,
          attachmentId: target.id,
          filename: target.filename,
        });
        showToast("success", t("attach.savedToast", { filename: res.filename }));
      } else {
        const { blob } = await api.fetchFlowAttachmentBlob(flowId, side, target.id);
        triggerBrowserBlobDownload(blob, target.filename);
        showToast("success", t("attach.savedToast", { filename: target.filename }));
      }
    } catch (err) {
      showToast(
        "error",
        err instanceof Error ? `${t("attach.saveFailed")}: ${err.message}` : t("attach.saveFailed"),
      );
    } finally {
      setQuickExporting(false);
    }
  };

  if (isStreamed || meta?.is_truncated) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center text-xs text-fg-secondary">
        <AlertTriangle className="h-6 w-6 text-warning" aria-hidden="true" />
        <p className="font-medium text-warning">{t("body.streamedTitle")}</p>
        <p className="max-w-md text-[11px] text-fg-muted">
          {t("inspector.streamedBodyNotice")} ({formatBytes(meta?.size_bytes)})
        </p>
      </div>
    );
  }

  if (!meta || (meta.size_bytes === 0 && meta.decoded_size_bytes === 0)) {
    return (
      <div className="flex h-full items-center justify-center text-xs text-fg-muted">
        {t("inspector.noBody")}
      </div>
    );
  }

  const pageSize = mode === "hex" || (mode === "pretty" && Boolean(meta.is_binary)) ? 32_768 : PAGE_BYTES;
  const allMessages = protoSchemas?.all_messages ?? [];
  const allHooks = decryptHooks?.hooks ?? [];
  const activeHookCount = decryptHooks?.enabled
    ? allHooks.filter((h) => h.enabled).length
    : 0;
  const hasPreviewableView =
    (attachAnalysis !== null && attachAnalysis.kind !== "none") ||
    (attachLoading && mode === "preview");
  const isMultipartPreview = attachAnalysis?.kind === "multipart";
  const previewTabLabel =
    isMultipartPreview && (attachAnalysis?.attachments.length ?? 0) > 0
      ? `${t("inspector.bodyAttachments")} (${attachAnalysis.attachments.length})`
      : t("inspector.bodyPreview");
  const PreviewIcon = isMultipartPreview ? Paperclip : ImageIcon;

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      {/* Sub-toolbar */}
      <div className="flex min-h-[32px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/60 px-3 py-1 text-[11px]">
        <div className="flex items-center gap-1 min-w-0 flex-wrap">
          {hasPreviewableView && (
            <button
              type="button"
              aria-pressed={mode === "preview"}
              onClick={() => selectMode("preview")}
              className={`flex cursor-pointer items-center gap-1 rounded-[6px] px-2 py-0.5 transition-colors ${
                mode === "preview"
                  ? "bg-cyan-soft text-cyan font-medium"
                  : "text-cyan hover:bg-surface-hover"
              }`}
            >
              <PreviewIcon className="h-3 w-3" aria-hidden="true" />
              <span>{previewTabLabel}</span>
            </button>
          )}

          {(
            [
              { id: "pretty", label: t("inspector.bodyPretty") },
              { id: "raw", label: t("inspector.bodyRaw") },
              { id: "hex", label: t("inspector.bodyHex") },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              aria-pressed={mode === item.id}
              onClick={() => selectMode(item.id)}
              className="cursor-pointer rounded-[6px] px-2 py-0.5 text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg aria-pressed:font-medium"
            >
              {item.label}
            </button>
          ))}

          {graphqlParsed && (
            <button
              type="button"
              aria-pressed={mode === "graphql"}
              onClick={() => selectMode("graphql")}
              className={`flex cursor-pointer items-center gap-1 rounded-[6px] px-2 py-0.5 transition-colors ${
                mode === "graphql"
                  ? "bg-violet-soft text-violet font-medium"
                  : "text-violet hover:bg-surface-hover"
              }`}
            >
              <Hexagon className="h-3 w-3" aria-hidden="true" />
              <span>{t("inspector.bodyGraphql")}</span>
            </button>
          )}

          <button
            type="button"
            aria-pressed={mode === "protobuf"}
            onClick={() => selectMode("protobuf")}
            className={`flex cursor-pointer items-center gap-1 rounded-[6px] px-2 py-0.5 transition-colors ${
              mode === "protobuf"
                ? "bg-cyan-soft text-cyan font-medium"
                : isProtobufContentType(meta.content_type)
                  ? "text-cyan hover:bg-surface-hover"
                  : "text-fg-muted hover:bg-surface-hover hover:text-fg"
            }`}
          >
            <Binary className="h-3 w-3" aria-hidden="true" />
            <span>{t("inspector.bodyProtobuf")}</span>
          </button>

          <button
            type="button"
            aria-pressed={mode === "decrypted"}
            onClick={() => selectMode("decrypted")}
            className={`flex cursor-pointer items-center gap-1 rounded-[6px] px-2 py-0.5 transition-colors ${
              mode === "decrypted"
                ? "bg-success-soft text-success font-medium"
                : activeHookCount > 0
                  ? "text-success hover:bg-surface-hover"
                  : "text-fg-muted hover:bg-surface-hover hover:text-fg"
            }`}
          >
            <KeyRound className="h-3 w-3" aria-hidden="true" />
            <span>{t("inspector.bodyDecrypted")}</span>
          </button>

          <span className="ms-2 truncate font-mono-code text-fg-muted">
            {formatBytes(meta.decoded_size_bytes)}
            {meta.encoding ? ` (${meta.encoding})` : ""}
            {meta.is_blob ? " · Blob" : ""}
            {meta.is_binary ? ` · ${t("body.binaryBadge")}` : ""}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {mode !== "preview" && attachAnalysis && attachAnalysis.attachments.length > 0 && (
            <Button
              variant="subtle"
              size="xs"
              loading={quickExporting}
              onClick={() => void handleQuickExport()}
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              <span>{t("body.exportBody")}</span>
            </Button>
          )}
          {mode !== "preview" && mode !== "hex" && (
            <button
              type="button"
              aria-pressed={wrapLines}
              onClick={() => setWrapLines(!wrapLines)}
              title={t("inspector.wrapLines")}
              className="cursor-pointer rounded-[6px] p-1 text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg"
            >
              <WrapText className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
          {mode !== "preview" && (
            <Button variant="subtle" size="xs" onClick={() => void handleCopy()}>
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-success" aria-hidden="true" />
                  <span>{t("common.copied")}</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>{t("common.copy")}</span>
                </>
              )}
            </Button>
          )}
        </div>
      </div>

      {mode === "protobuf" && (
        <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-cyan-soft/45 px-3 text-[11px]">
          <div className="flex items-center gap-2 min-w-0">
            {protoResult?.is_grpc && (
              <span className="rounded-[5px] bg-cyan-soft px-1.5 py-0.5 font-mono-code text-[10px] font-medium text-cyan">
                {t("body.grpcFrames", { count: protoResult.frame_count })}
              </span>
            )}
            <span className="truncate font-mono-code text-[10px] text-fg-secondary">
              {protoResult?.schema_applied
                ? t("body.protoSchemaLabel", { name: protoResult.message_type ?? "" })
                : t("body.protoBlindLabel")}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <select
              value={protoSelection}
              onChange={(e) => setProtoSelection(e.target.value)}
              className="h-6 max-w-52 rounded-[6px] border border-field-border bg-field px-1.5 font-mono-code text-[10px] text-fg focus:border-accent focus:outline-none"
            >
              <option value="__auto__">{t("body.protoAutoMatch")}</option>
              <option value="__blind__">{t("body.protoBlindOption")}</option>
              {allMessages.map((msg) => (
                <option key={msg} value={msg}>
                  {msg}
                </option>
              ))}
            </select>
            <Button variant="secondary" size="xs" onClick={() => setProtoModalOpen(true)}>
              <Settings2 className="h-3 w-3 text-cyan" aria-hidden="true" />
              <span>{t("body.protoSchemasBtn", { count: protoSchemas?.schemas.length ?? 0 })}</span>
            </Button>
          </div>
        </div>
      )}

      {mode === "decrypted" && (
        <div className="flex h-8 shrink-0 items-center justify-between gap-2 border-b border-border bg-success-soft/45 px-3 text-[11px]">
          <div className="flex items-center gap-2 min-w-0">
            {hookResult?.hook_name ? (
              <span className="truncate font-mono-code text-[10px] text-success">
                {t("body.hookLabel", { name: hookResult.hook_name, ms: hookResult.duration_ms })}
              </span>
            ) : (
              <span className="text-[10px] text-fg-muted">{t("body.hookViewDesc")}</span>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <select
              value={hookSelection}
              onChange={(e) => setHookSelection(e.target.value)}
              className="h-6 max-w-52 rounded-[6px] border border-field-border bg-field px-1.5 text-[10px] text-fg focus:border-accent focus:outline-none"
            >
              <option value="__auto__">{t("body.hookAutoMatch")}</option>
              {allHooks.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name}
                </option>
              ))}
            </select>
            <Button variant="secondary" size="xs" onClick={runDecryptHook} title={t("body.hookRerun")}>
              <RefreshCw className={`h-3 w-3 ${hookLoading ? "animate-spin" : ""}`} aria-hidden="true" />
            </Button>
            <Button variant="secondary" size="xs" onClick={() => setHooksModalOpen(true)}>
              <Settings2 className="h-3 w-3 text-success" aria-hidden="true" />
              <span>{t("body.hookManageBtn")}</span>
            </Button>
          </div>
        </div>
      )}

      {/* Body content */}
      <div className="flex-1 min-h-0 overflow-hidden bg-canvas">
        {mode === "preview" ? (
          attachLoading ? (
            <div className="flex h-full items-center justify-center text-xs text-fg-muted">
              {t("attach.loading")}
            </div>
          ) : attachError ? (
            <div className="p-4 text-xs text-danger">{attachError}</div>
          ) : attachAnalysis && attachAnalysis.kind !== "none" ? (
            <AttachmentViewer flowId={flowId} side={side} analysis={attachAnalysis} />
          ) : (
            <div className="flex h-full items-center justify-center text-xs text-fg-muted">
              {t("attach.noAttachments")}
            </div>
          )
        ) : mode === "protobuf" ? (
          protoLoading ? (
            <div className="flex h-full items-center justify-center text-xs text-fg-muted">
              {t("body.protoDecoding")}
            </div>
          ) : !protoResult?.ok ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center text-xs text-fg-secondary">
              <Binary className="h-6 w-6 text-fg-muted" aria-hidden="true" />
              <p className="font-medium text-fg">{t("body.protoDecodeFailedTitle")}</p>
              <p className="max-w-md font-mono-code text-[11px] text-danger">
                {protoResult?.error ?? t("body.protoDecodeFailedDesc")}
              </p>
            </div>
          ) : (
            <CodeEditorView value={displayContent} language="json" wrapLines={wrapLines} />
          )
        ) : mode === "decrypted" ? (
          hookLoading ? (
            <div className="flex h-full items-center justify-center text-xs text-fg-muted">
              {t("body.hookRunning")}
            </div>
          ) : !hookResult?.ok ? (
            <div className="h-full overflow-auto p-4 font-mono-code text-xs text-danger whitespace-pre-wrap">
              {hookResult?.error}
            </div>
          ) : !hookResult.matched ? (
            <div className="flex h-full flex-col items-center justify-center gap-2.5 p-6 text-center text-xs text-fg-secondary">
              <KeyRound className="h-6 w-6 text-fg-muted" aria-hidden="true" />
              <p className="font-medium text-fg">
                {hookResult.hook_name
                  ? t("body.hookReturnedNone", { name: hookResult.hook_name })
                  : t("body.hookNoneMatched")}
              </p>
              <p className="max-w-md text-[11px] text-fg-muted">
                {t("body.hookNoneMatchedDesc")}
              </p>
              <Button variant="secondary" size="sm" onClick={() => setHooksModalOpen(true)}>
                {t("body.hookConfigureBtn")}
              </Button>
            </div>
          ) : (
            <div className="flex h-full flex-col overflow-hidden">
              <div className="flex-1 min-h-0 overflow-hidden">
                <CodeEditorView
                  value={displayContent}
                  language={language}
                  wrapLines={wrapLines}
                />
              </div>
              {hookResult.logs && (
                <div className="max-h-24 shrink-0 overflow-auto border-t border-border bg-surface-subtle px-3 py-1.5 font-mono-code text-[10px] text-fg-secondary">
                  <span className="font-semibold text-fg-muted">stdout: </span>
                  {hookResult.logs}
                </div>
              )}
            </div>
          )
        ) : loading ? (
          <div className="flex h-full items-center justify-center text-xs text-fg-muted">
            {t("common.loading")}
          </div>
        ) : error ? (
          <div className="p-4 text-xs text-danger">{error}</div>
        ) : mode === "graphql" && graphqlParsed ? (
          <GraphQLViewer parsed={graphqlParsed} />
        ) : (
          <CodeEditorView
            value={displayContent}
            language={language}
            wrapLines={mode !== "hex" && wrapLines}
          />
        )}
      </div>

      {mode !== "preview" &&
        mode !== "protobuf" &&
        mode !== "decrypted" &&
        payload &&
        (payload.has_more || offset > 0) && (
        <div className="flex h-7 shrink-0 items-center justify-between border-t border-border bg-surface-subtle px-3 text-[11px] text-fg-secondary font-mono-code">
          <span>
            {offset.toLocaleString()} – {(offset + payload.returned_bytes).toLocaleString()} /{" "}
            {payload.decoded_size_bytes.toLocaleString()} B
          </span>
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="xs"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - pageSize))}
            >
              {t("body.prevPage")}
            </Button>
            <Button
              variant="secondary"
              size="xs"
              disabled={!payload.has_more}
              onClick={() => setOffset(offset + pageSize)}
            >
              {t("body.nextPage")}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
