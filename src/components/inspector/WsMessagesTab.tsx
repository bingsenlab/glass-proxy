import { useVirtualizer } from "@tanstack/react-virtual";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowDownToLine,
  ArrowUpRight,
  Binary,
  Check,
  Copy,
  Download,
  Send,
  Settings2,
  Wifi,
  WrapText,
} from "lucide-react";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Input, Select, Tabs, type TabOption, Textarea } from "@/components/ui";
import { useT } from "@/i18n";
import { useAppStore } from "@/store/useAppStore";
import { useLayoutStore } from "@/store/useLayoutStore";
import type { EventDecodeMode, EventPayloadView, FlowEvent } from "@/types/flow";
import type { ProtobufDecodeResult } from "@/types/ipc";
import { prettyFormatJsonLossless } from "@/utils/diff";
import {
  fetchCompleteEventText,
  MAX_FULL_EVENT_TEXT_BYTES,
  PayloadBudgetError,
} from "@/utils/eventPayload";
import { formatBytes, formatClockTime } from "@/utils/format";
import { CodeEditorView, type CodeLanguage } from "./CodeEditorView";

interface WsMessagesTabProps {
  flowId?: string;
  events: FlowEvent[];
  isStreaming: boolean;
}

type DirectionFilter = "all" | "out" | "in";
type OpcodeFilter = "all" | "text" | "binary";
type WsViewMode = "auto" | "json" | "text" | "hex" | "protobuf";

interface LoadedEventPayload {
  content: string;
  hasMore: boolean;
  returnedBytes: number;
  totalBytes: number;
  rawSizeBytes: number;
  appliedDecode: EventDecodeMode;
  detectedEncoding: "gzip" | "zlib" | null;
  decodeOk: boolean;
  decodeError: string | null;
  view: "text" | "hex" | "protobuf";
  protobuf: ProtobufDecodeResult | null;
}

const WS_ROW_HEIGHT = 30;
const MAX_PAYLOAD_CACHE_ENTRIES = 64;
const MAX_PAYLOAD_CACHE_CHARS = 8 * 1024 * 1024;
const AUTO_FOLLOW_PAUSE_THRESHOLD = 48;
const AUTO_FOLLOW_RESUME_THRESHOLD = 12;

function isBinaryFrame(evt: FlowEvent): boolean {
  return evt.ws_opcode === "binary" || (evt.ws_opcode == null && evt.is_binary);
}

function formatFramePreview(evt: FlowEvent): string {
  const text = evt.payload_text;
  if (!text) {
    return isBinaryFrame(evt) ? `<${evt.size_bytes} bytes binary>` : "<empty>";
  }
  const compact = text.slice(0, 240).replace(/\s+/g, " ").trim();
  return compact || "<empty>";
}

function formatDecodeLabel(mode: EventDecodeMode | string): string {
  switch (mode) {
    case "gzip":
      return "GZIP";
    case "zlib":
      return "ZLIB";
    case "raw_deflate":
      return "DEFLATE";
    case "brotli":
      return "BROTLI";
    case "none":
      return "RAW";
    default:
      return mode.toUpperCase();
  }
}

function detectCodeLanguage(content: string): CodeLanguage {
  const trimmed = content.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "json";
  if (trimmed.startsWith("<")) return "xml";
  return "plain";
}

function toApiView(viewMode: WsViewMode, preferTextForJson: boolean): EventPayloadView {
  switch (viewMode) {
    case "hex":
      return "hex";
    case "protobuf":
      return "protobuf";
    case "text":
      return "text";
    case "json":
      return preferTextForJson ? "text" : "auto";
    default:
      return "auto";
  }
}

function buildCacheKey(
  eventId: number,
  decode: EventDecodeMode,
  apiView: EventPayloadView,
  protoSelection: string,
): string {
  return `${eventId}:${decode}:${apiView}:${apiView === "protobuf" ? protoSelection : ""}`;
}

export function WsMessagesTab({ flowId: explicitFlowId, events, isStreaming }: WsMessagesTabProps) {
  const { t } = useT();
  const viewTabsId = useId();
  const api = useAppStore((s) => s.api);
  const showToast = useAppStore((s) => s.showToast);
  const protoSchemas = useAppStore((s) => s.protoSchemas);
  const setProtoModalOpen = useLayoutStore((s) => s.setProtoModalOpen);

  const [searchQuery, setSearchQuery] = useState("");
  const [dirFilter, setDirFilter] = useState<DirectionFilter>("all");
  const [opcodeFilter, setOpcodeFilter] = useState<OpcodeFilter>("all");
  const [autoFollow, setAutoFollow] = useState(true);
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);

  const [viewMode, setViewMode] = useState<WsViewMode>("auto");
  const [decodeMode, setDecodeMode] = useState<EventDecodeMode>("auto");
  const [wrapLines, setWrapLines] = useState(true);
  const [protoSelection, setProtoSelection] = useState<string>("__auto__");
  const [copied, setCopied] = useState(false);

  const [payloadCache, setPayloadCache] = useState<Record<string, LoadedEventPayload>>({});
  const [loadingKey, setLoadingKey] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Active WS Frame Injection composer state
  const [sendDir, setSendDir] = useState<"to_server" | "to_client">("to_server");
  const [sendOpcode, setSendOpcode] = useState<"text" | "binary">("text");
  const [sendText, setSendText] = useState("");
  const [sending, setSending] = useState(false);

  const listParentRef = useRef<HTMLDivElement>(null);
  const pausedByScrollRef = useRef(false);
  const prevLastSeqRef = useRef<number | null>(null);

  const flowId = explicitFlowId ?? events[0]?.flow_id ?? null;

  useEffect(() => {
    setSelectedSeq(null);
    setPayloadCache({});
    setLoadingKey(null);
    setLoadError(null);
    setSendText("");
    setSearchQuery("");
    setDirFilter("all");
    setOpcodeFilter("all");
    setViewMode("auto");
    setDecodeMode("auto");
    setProtoSelection("__auto__");
    setAutoFollow(true);
    pausedByScrollRef.current = false;
    prevLastSeqRef.current = null;
  }, [flowId]);

  // Invalidate cached protobuf entries whenever loaded .proto schemas change
  useEffect(() => {
    setPayloadCache((prev) => {
      let changed = false;
      const next: Record<string, LoadedEventPayload> = {};
      for (const [k, v] of Object.entries(prev)) {
        if (v.view === "protobuf") {
          changed = true;
        } else {
          next[k] = v;
        }
      }
      return changed ? next : prev;
    });
  }, [protoSchemas]);

  const putCache = useCallback((key: string, entry: LoadedEventPayload) => {
    setPayloadCache((prev) => {
      const next: Record<string, LoadedEventPayload> = {};
      for (const [k, v] of Object.entries(prev)) {
        if (k !== key) next[k] = v;
      }
      next[key] = entry;

      let totalChars = 0;
      const keys = Object.keys(next);
      for (const k of keys) {
        totalChars += next[k].content.length;
      }
      let idx = 0;
      while (
        keys.length - idx > 1 &&
        (keys.length - idx > MAX_PAYLOAD_CACHE_ENTRIES || totalChars > MAX_PAYLOAD_CACHE_CHARS)
      ) {
        const oldest = keys[idx++];
        totalChars -= next[oldest].content.length;
        delete next[oldest];
      }
      return next;
    });
  }, []);

  const allWsEvents = useMemo(() => events.filter((e) => e.kind === "ws"), [events]);

  const wsEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (dirFilter === "all" && opcodeFilter === "all" && !q) {
      return allWsEvents;
    }
    return allWsEvents.filter((evt) => {
      if (dirFilter !== "all" && evt.direction !== dirFilter) return false;
      const bin = isBinaryFrame(evt);
      if (opcodeFilter === "binary" && !bin) return false;
      if (opcodeFilter === "text" && bin) return false;
      if (!q) return true;
      if (evt.payload_text.toLowerCase().includes(q)) return true;
      if (evt.id != null) {
        const autoEntry = payloadCache[buildCacheKey(evt.id, "auto", "auto", "")];
        if (autoEntry && autoEntry.view === "text" && autoEntry.content.toLowerCase().includes(q)) {
          return true;
        }
      }
      return false;
    });
  }, [allWsEvents, dirFilter, opcodeFilter, searchQuery, payloadCache]);

  const isFiltered =
    dirFilter !== "all" || opcodeFilter !== "all" || searchQuery.trim().length > 0;

  const rowVirtualizer = useVirtualizer({
    count: wsEvents.length,
    getScrollElement: () => listParentRef.current,
    estimateSize: () => WS_ROW_HEIGHT,
    overscan: 16,
    getItemKey: (index) => wsEvents[index]?.seq ?? index,
    initialRect: { width: 320, height: 400 },
  });

  const lastFilteredSeq = wsEvents.length > 0 ? wsEvents[wsEvents.length - 1].seq : null;

  useLayoutEffect(() => {
    if (!autoFollow || wsEvents.length === 0) {
      prevLastSeqRef.current = lastFilteredSeq;
      return;
    }
    if (prevLastSeqRef.current !== lastFilteredSeq) {
      prevLastSeqRef.current = lastFilteredSeq;
      rowVirtualizer.scrollToIndex(wsEvents.length - 1, { align: "end" });
    }
  }, [autoFollow, lastFilteredSeq, wsEvents.length, rowVirtualizer]);

  const handleListScroll = useCallback(() => {
    const el = listParentRef.current;
    if (!el) return;
    if (el.scrollHeight <= el.clientHeight) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    if (autoFollow && distance > AUTO_FOLLOW_PAUSE_THRESHOLD) {
      pausedByScrollRef.current = true;
      setAutoFollow(false);
    } else if (!autoFollow && pausedByScrollRef.current && distance <= AUTO_FOLLOW_RESUME_THRESHOLD) {
      pausedByScrollRef.current = false;
      setAutoFollow(true);
    }
  }, [autoFollow]);

  const toggleAutoFollow = useCallback(() => {
    setAutoFollow((prev) => {
      const next = !prev;
      pausedByScrollRef.current = false;
      if (next && wsEvents.length > 0) {
        setSelectedSeq(null);
        rowVirtualizer.scrollToIndex(wsEvents.length - 1, { align: "end" });
      }
      return next;
    });
  }, [wsEvents.length, rowVirtualizer]);

  const activeEvent = useMemo(() => {
    if (wsEvents.length === 0) return null;
    if (selectedSeq !== null) {
      const exact = wsEvents.find((e) => e.seq === selectedSeq);
      if (exact) return exact;
    }
    return wsEvents[wsEvents.length - 1] ?? null;
  }, [wsEvents, selectedSeq]);

  const activeIsBinary = activeEvent ? isBinaryFrame(activeEvent) : false;
  const apiView =
    (viewMode === "text" || viewMode === "json") && decodeMode === "auto" && activeEvent && !activeIsBinary
      ? "auto"
      : toApiView(viewMode, activeIsBinary || decodeMode !== "auto");
  const activeCacheKey =
    activeEvent?.id != null
      ? buildCacheKey(activeEvent.id, decodeMode, apiView, protoSelection)
      : null;
  const activeLoaded = activeCacheKey ? payloadCache[activeCacheKey] : undefined;

  const needsBackendFetch = Boolean(
    activeEvent &&
      (decodeMode !== "auto" ||
        viewMode === "hex" ||
        viewMode === "protobuf" ||
        activeIsBinary),
  );

  const fetchEventPayload = useCallback(
    async (
      eventId: number,
      decode: EventDecodeMode,
      targetApiView: EventPayloadView,
      protoSel: string,
      signal?: AbortSignal,
    ) => {
      if (!api) return;
      const cacheKey = buildCacheKey(eventId, decode, targetApiView, protoSel);
      setLoadingKey(cacheKey);
      setLoadError(null);
      try {
        const forceBlind = targetApiView === "protobuf" && protoSel === "__blind__";
        const messageType =
          targetApiView === "protobuf" && protoSel !== "__auto__" && protoSel !== "__blind__"
            ? protoSel
            : null;
        const limit = targetApiView === "hex" ? 65_536 : 2 * 1024 * 1024;
        const res = await api.getEventPayload(eventId, {
          offset: 0,
          limit,
          decode,
          view: targetApiView,
          messageType,
          forceBlind,
          signal,
        });
        if (signal?.aborted) return;
        putCache(cacheKey, {
          content: res.content,
          hasMore: res.has_more,
          returnedBytes: res.returned_bytes,
          totalBytes: res.total_bytes,
          rawSizeBytes: res.raw_size_bytes ?? res.total_bytes,
          appliedDecode: res.applied_decode ?? "none",
          detectedEncoding: res.detected_encoding ?? null,
          decodeOk: res.decode_ok ?? true,
          decodeError: res.decode_error ?? null,
          view: res.view ?? (res.is_binary ? "hex" : "text"),
          protobuf: res.protobuf ?? null,
        });
      } catch (err) {
        if (signal?.aborted || (err instanceof DOMException && err.name === "AbortError")) {
          return;
        }
        setLoadError(err instanceof Error ? err.message : t("ws.loadFullFailed"));
      } finally {
        if (!signal?.aborted) {
          setLoadingKey((cur) => (cur === cacheKey ? null : cur));
        }
      }
    },
    [api, putCache, t],
  );

  useEffect(() => {
    setLoadError(null);
  }, [activeEvent?.id, activeEvent?.seq, viewMode, decodeMode, protoSelection]);

  useEffect(() => {
    if (!api || !activeEvent?.id || !activeCacheKey || !needsBackendFetch || activeLoaded) {
      return;
    }
    const controller = new AbortController();
    void fetchEventPayload(activeEvent.id, decodeMode, apiView, protoSelection, controller.signal);
    return () => {
      controller.abort();
    };
  }, [
    api,
    activeEvent?.id,
    activeCacheKey,
    needsBackendFetch,
    activeLoaded,
    decodeMode,
    apiView,
    protoSelection,
    fetchEventPayload,
  ]);

  const canLoadFull = Boolean(
    api &&
      activeEvent?.id != null &&
      !needsBackendFetch &&
      !activeLoaded &&
      (activeEvent.is_preview || activeEvent.is_blob),
  );

  const handleLoadFull = useCallback(() => {
    if (!activeEvent?.id || !activeCacheKey || loadingKey === activeCacheKey) return;
    void fetchEventPayload(activeEvent.id, decodeMode, apiView, protoSelection);
  }, [activeEvent?.id, activeCacheKey, loadingKey, fetchEventPayload, decodeMode, apiView, protoSelection]);

  const { displayContent, editorLanguage, invalidJsonHint } = useMemo(() => {
    if (!activeEvent) {
      return { displayContent: "", editorLanguage: "plain" as CodeLanguage, invalidJsonHint: false };
    }
    if (viewMode === "protobuf") {
      return {
        displayContent: activeLoaded?.protobuf?.ok ? activeLoaded.protobuf.formatted_json : "",
        editorLanguage: "json" as CodeLanguage,
        invalidJsonHint: false,
      };
    }
    if (viewMode === "hex" || (viewMode === "auto" && activeLoaded?.view === "hex")) {
      return {
        displayContent: activeLoaded?.content ?? "",
        editorLanguage: "plain" as CodeLanguage,
        invalidJsonHint: false,
      };
    }
    const rawText = activeLoaded ? activeLoaded.content : activeEvent.payload_text;
    if (viewMode === "text") {
      return {
        displayContent: rawText,
        editorLanguage: "plain" as CodeLanguage,
        invalidJsonHint: false,
      };
    }
    if (viewMode === "json") {
      const pretty = prettyFormatJsonLossless(rawText);
      if (pretty !== null) {
        return {
          displayContent: pretty,
          editorLanguage: "json" as CodeLanguage,
          invalidJsonHint: false,
        };
      }
      return {
        displayContent: rawText,
        editorLanguage: "plain" as CodeLanguage,
        invalidJsonHint: rawText.trim().length > 0,
      };
    }
    // viewMode === "auto"
    const lang = detectCodeLanguage(rawText);
    if (lang === "json") {
      const pretty = prettyFormatJsonLossless(rawText);
      if (pretty !== null) {
        return {
          displayContent: pretty,
          editorLanguage: "json" as CodeLanguage,
          invalidJsonHint: false,
        };
      }
    }
    return {
      displayContent: rawText,
      editorLanguage: lang,
      invalidJsonHint: false,
    };
  }, [activeEvent, activeLoaded, viewMode]);

  const effectiveWrap = viewMode === "hex" || activeLoaded?.view === "hex" ? false : wrapLines;

  const handleCopyPayload = async () => {
    if (!displayContent) return;
    try {
      await navigator.clipboard.writeText(displayContent);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard rejection
    }
  };

  const handleCloneSelected = async () => {
    if (!activeEvent || isBinaryFrame(activeEvent)) return;
    let cachedFullText: string | undefined;
    if (activeEvent.id != null) {
      const rawCached =
        payloadCache[buildCacheKey(activeEvent.id, "none", "text", "")] ??
        payloadCache[buildCacheKey(activeEvent.id, "auto", "auto", "")];
      if (
        rawCached &&
        rawCached.view === "text" &&
        rawCached.appliedDecode === "none" &&
        !rawCached.hasMore
      ) {
        cachedFullText = rawCached.content;
      }
    }
    try {
      const fullText = await fetchCompleteEventText(
        api,
        activeEvent,
        MAX_FULL_EVENT_TEXT_BYTES,
        cachedFullText,
      );
      setSendOpcode("text");
      setSendText(fullText);
    } catch (err) {
      if (err instanceof PayloadBudgetError) {
        showToast("error", t("ws.cloneTooLargeError", { limit: formatBytes(MAX_FULL_EVENT_TEXT_BYTES) }));
      } else {
        showToast("error", t("ws.cloneIncompleteError"));
      }
    }
  };

  const handleSendFrame = async () => {
    if (!api || !flowId || !isStreaming || sending) return;
    setSending(true);
    try {
      await api.sendWsMessage(flowId, {
        direction: sendDir,
        opcode: sendOpcode,
        ...(sendOpcode === "binary" ? { base64: sendText } : { text: sendText }),
      });
      setSendText("");
      showToast(
        "success",
        t("ws.injectedToast", {
          opcode: sendOpcode === "binary" ? t("ws.opcodeBinary") : t("ws.opcodeText"),
          dir: sendDir === "to_server" ? t("ws.dirToServer") : t("ws.dirToClient"),
        }),
      );
    } catch (err) {
      showToast("error", err instanceof Error ? err.message : t("ws.sendFailed"));
    } finally {
      setSending(false);
    }
  };

  const handleListKeyDown = useCallback(
    (e: React.KeyboardEvent) => {
      if (wsEvents.length === 0) return;
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      e.preventDefault();
      const curIdx = activeEvent ? wsEvents.findIndex((item) => item.seq === activeEvent.seq) : -1;
      const nextIdx =
        e.key === "ArrowDown"
          ? Math.min(wsEvents.length - 1, curIdx + 1)
          : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
      const target = wsEvents[nextIdx];
      if (!target) return;
      setSelectedSeq(target.seq);
      setLoadError(null);
      if (nextIdx < wsEvents.length - 1) {
        setAutoFollow(false);
      }
      rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" });
    },
    [wsEvents, activeEvent, rowVirtualizer],
  );

  const viewTabs: TabOption<WsViewMode>[] = [
    { id: "auto", label: t("ws.viewAuto") },
    { id: "json", label: t("ws.viewJson") },
    { id: "text", label: t("ws.viewText") },
    { id: "hex", label: t("ws.viewHex") },
    {
      id: "protobuf",
      label: t("ws.viewProtobuf"),
      icon: <Binary className="h-3 w-3" aria-hidden="true" />,
      tone: "cyan",
    },
  ];

  const isCurrentLoading = activeCacheKey !== null && loadingKey === activeCacheKey;
  const activeEncodingBadge =
    activeLoaded?.appliedDecode && activeLoaded.appliedDecode !== "none"
      ? formatDecodeLabel(activeLoaded.appliedDecode)
      : activeEvent?.detected_encoding
        ? formatDecodeLabel(activeEvent.detected_encoding)
        : null;
  const allProtoMessages = protoSchemas?.all_messages ?? [];
  const waitingForEventId = Boolean(
    activeEvent && activeEvent.id == null && needsBackendFetch && (viewMode === "hex" || viewMode === "protobuf" || decodeMode !== "auto"),
  );

  return (
    <div className="flex h-full flex-col overflow-hidden bg-canvas">
      {/* Top toolbar: title, search, opcode filter, direction filter, auto-follow */}
      <div className="flex min-h-[34px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/60 px-3 py-1 text-[11px]">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="flex shrink-0 items-center gap-1.5 font-medium text-cyan">
            <Wifi className={`h-3.5 w-3.5 ${isStreaming ? "animate-pulse" : ""}`} aria-hidden="true" />
            {t("ws.title")}
          </span>
          <span className="shrink-0 font-mono-code text-fg-muted">
            {isFiltered
              ? t("ws.framesCountFiltered", { filtered: wsEvents.length, total: allWsEvents.length })
              : t("ws.framesCount", { count: allWsEvents.length })}
          </span>
          <Input
            type="search"
            technical
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={t("ws.searchPlaceholder")}
            aria-label={t("ws.searchPlaceholder")}
            className="h-6 w-48 font-sans text-[11px]"
          />
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {/* Opcode filter */}
          <div className="flex items-center gap-0.5 rounded-[var(--gp-radius-control)] border border-border-subtle bg-surface/60 p-0.5">
            {(["all", "text", "binary"] as const).map((op) => (
              <Button
                key={op}
                variant="ghost"
                size="xs"
                pressed={opcodeFilter === op}
                onClick={() => setOpcodeFilter(op)}
                className="min-h-0 px-1.5 py-0.5 text-[10px]"
              >
                {op === "all"
                  ? t("ws.opcodeFilterAll")
                  : op === "text"
                    ? t("ws.opcodeFilterText")
                    : t("ws.opcodeFilterBinary")}
              </Button>
            ))}
          </div>

          {/* Direction filter */}
          <div className="flex items-center gap-0.5 rounded-[var(--gp-radius-control)] border border-border-subtle bg-surface/60 p-0.5">
            {(["all", "out", "in"] as const).map((d) => (
              <Button
                key={d}
                variant="ghost"
                size="xs"
                pressed={dirFilter === d}
                onClick={() => setDirFilter(d)}
                className="min-h-0 px-1.5 py-0.5 text-[10px]"
              >
                {d === "all"
                  ? t("ws.filterAll")
                  : d === "out"
                    ? t("ws.filterOut")
                    : t("ws.filterIn")}
              </Button>
            ))}
          </div>

          {/* Auto-follow toggle */}
          <Button
            variant="ghost"
            size="xs"
            pressed={autoFollow}
            onClick={toggleAutoFollow}
            title={t("ws.autoFollowTip")}
            className="min-h-0 px-2 py-0.5 text-[10px]"
          >
            <ArrowDownToLine className="h-3 w-3" aria-hidden="true" />
            <span>{t("ws.autoFollow")}</span>
          </Button>
        </div>
      </div>

      {/* Main split: virtualized frame list + CodeEditorView detail */}
      {wsEvents.length === 0 ? (
        <div className="flex flex-1 items-center justify-center px-4 text-center text-xs text-fg-muted">
          {allWsEvents.length > 0 && isFiltered
            ? t("ws.noMatches")
            : isStreaming
              ? t("ws.waiting")
              : t("ws.empty")}
        </div>
      ) : (
        <div className="flex flex-1 min-h-0 divide-x divide-border">
          {/* Left virtualized list */}
          <div
            ref={listParentRef}
            tabIndex={0}
            onKeyDown={handleListKeyDown}
            onScroll={handleListScroll}
            className="w-1/2 overflow-auto outline-none [overflow-anchor:none]"
            data-testid="ws-frame-list"
          >
            <div
              role="listbox"
              aria-label={t("ws.title")}
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: "100%",
                position: "relative",
              }}
            >
              {rowVirtualizer.getVirtualItems().map((vRow) => {
                const evt = wsEvents[vRow.index];
                if (!evt) return null;
                const isOut = evt.direction === "out";
                const isBin = isBinaryFrame(evt);
                const selected = activeEvent?.seq === evt.seq;
                const opcodeTag = isBin
                  ? evt.detected_encoding
                    ? `BIN · ${evt.detected_encoding.toUpperCase()}`
                    : "BIN"
                  : "TXT";
                return (
                  <div
                    key={vRow.key}
                    role="option"
                    aria-selected={selected}
                    data-ws-row={evt.seq}
                    onClick={() => {
                      setSelectedSeq(evt.seq);
                      setLoadError(null);
                      if (vRow.index < wsEvents.length - 1) {
                        setAutoFollow(false);
                      }
                    }}
                    style={{
                      position: "absolute",
                      top: 0,
                      left: 0,
                      width: "100%",
                      height: `${WS_ROW_HEIGHT}px`,
                      transform: `translateY(${vRow.start}px)`,
                    }}
                    className={`flex cursor-pointer items-center gap-1.5 border-b border-border-subtle px-2.5 text-[11px] font-mono-code ${
                      selected
                        ? "bg-surface-active text-fg shadow-[inset_2px_0_0_var(--gp-accent)]"
                        : "text-fg-secondary hover:bg-surface-hover"
                    }`}
                  >
                    {isOut ? (
                      <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-success" aria-hidden="true" />
                    ) : (
                      <ArrowDownLeft className="h-3.5 w-3.5 shrink-0 text-cyan" aria-hidden="true" />
                    )}
                    <span
                      className={`shrink-0 rounded-[4px] border px-1 py-0 text-[9px] font-semibold leading-4 ${
                        isBin && evt.detected_encoding
                          ? "border-cyan/35 bg-cyan-soft/60 text-cyan"
                          : isBin
                            ? "border-warning/35 bg-warning-soft/60 text-warning"
                            : "border-border bg-surface-subtle text-fg-muted"
                      }`}
                    >
                      {opcodeTag}
                    </span>
                    <span className="flex-1 truncate">{formatFramePreview(evt)}</span>
                    <span className="shrink-0 text-[10px] text-fg-muted">
                      {formatBytes(evt.size_bytes)}
                    </span>
                    <span className="shrink-0 text-[10px] text-fg-muted">
                      {formatClockTime(evt.timestamp_ms)}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right detail pane */}
          <div className="flex w-1/2 min-w-0 flex-col overflow-hidden bg-surface">
            {activeEvent && (
              <>
                {/* Frame metadata strip */}
                <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border-subtle px-3 py-1 text-[10px] font-mono-code text-fg-muted">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="truncate">
                      {t("ws.frameMeta", {
                        seq: activeEvent.seq,
                        dir:
                          activeEvent.direction === "out"
                            ? t("ws.dirToServer")
                            : t("ws.dirToClient"),
                        opcode: activeEvent.ws_opcode ?? (activeEvent.is_binary ? "binary" : "text"),
                      })}
                    </span>
                    {activeEncodingBadge && <Badge tone="cyan">{activeEncodingBadge}</Badge>}
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {activeEvent.is_truncated && (
                      <Badge tone="warning">{t("sse.truncated")}</Badge>
                    )}
                    {canLoadFull && (
                      <Button
                        variant="secondary"
                        size="xs"
                        loading={isCurrentLoading}
                        onClick={handleLoadFull}
                        className="min-h-0 px-2 py-0.5 text-[10px]"
                      >
                        {!isCurrentLoading && <Download className="h-2.5 w-2.5" aria-hidden="true" />}
                        <span>{t("sse.loadFull")}</span>
                      </Button>
                    )}
                    <span>
                      {activeLoaded &&
                      activeLoaded.appliedDecode !== "none" &&
                      activeLoaded.rawSizeBytes !== activeLoaded.totalBytes
                        ? t("ws.decompressedSize", {
                            raw: formatBytes(activeLoaded.rawSizeBytes),
                            decoded: formatBytes(activeLoaded.totalBytes),
                          })
                        : formatBytes(activeEvent.size_bytes)}
                    </span>
                  </div>
                </div>

                {/* View & decode mode toolbar */}
                <div className="flex min-h-[30px] shrink-0 flex-wrap items-center justify-between gap-1.5 border-b border-border-subtle bg-surface-subtle/40 px-2.5 py-1 text-[11px]">
                  <Tabs<WsViewMode>
                    variant="ghost"
                    size="xs"
                    idPrefix={viewTabsId}
                    ariaLabel={t("ws.title")}
                    activeId={viewMode}
                    onChange={setViewMode}
                    items={viewTabs}
                  />

                  <div className="flex shrink-0 items-center gap-1.5">
                    <Select
                      aria-label={t("ws.decodeLabel")}
                      value={decodeMode}
                      onChange={(e) => setDecodeMode(e.target.value as EventDecodeMode)}
                      className="h-6 w-auto min-w-[84px] font-mono-code text-[10px]"
                    >
                      <option value="auto">{t("ws.decodeAuto")}</option>
                      <option value="none">{t("ws.decodeRaw")}</option>
                      <option value="gzip">{t("ws.decodeGzip")}</option>
                      <option value="zlib">{t("ws.decodeZlib")}</option>
                      <option value="raw_deflate">{t("ws.decodeRawDeflate")}</option>
                      <option value="brotli">{t("ws.decodeBrotli")}</option>
                    </Select>

                    {viewMode !== "hex" && activeLoaded?.view !== "hex" && (
                      <button
                        type="button"
                        aria-pressed={wrapLines}
                        onClick={() => setWrapLines(!wrapLines)}
                        title={t("inspector.wrapLines")}
                        className="cursor-pointer rounded-[var(--gp-radius-control)] p-1 text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg aria-pressed:bg-accent-soft aria-pressed:text-fg"
                      >
                        <WrapText className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}

                    <Button
                      variant="subtle"
                      size="xs"
                      disabled={!displayContent}
                      onClick={() => void handleCopyPayload()}
                      className="min-h-0 px-2 py-0.5 text-[10px]"
                    >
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
                  </div>
                </div>

                {/* Protobuf schema bar */}
                {viewMode === "protobuf" && (
                  <div className="flex min-h-[30px] shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-cyan-soft/40 px-2.5 py-1 text-[10px]">
                    <span className="truncate font-mono-code text-fg-secondary">
                      {activeLoaded?.protobuf?.schema_applied
                        ? t("body.protoSchemaLabel", {
                            name: activeLoaded.protobuf.message_type ?? "",
                          })
                        : t("body.protoBlindLabel")}
                    </span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <Select
                        value={protoSelection}
                        onChange={(e) => setProtoSelection(e.target.value)}
                        className="h-6 w-auto max-w-44 font-mono-code text-[10px]"
                      >
                        <option value="__auto__">{t("body.protoAutoMatch")}</option>
                        <option value="__blind__">{t("body.protoBlindOption")}</option>
                        {allProtoMessages.map((msg) => (
                          <option key={msg} value={msg}>
                            {msg}
                          </option>
                        ))}
                      </Select>
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => setProtoModalOpen(true)}
                        className="min-h-0 px-2 py-0.5 text-[10px]"
                      >
                        <Settings2 className="h-3 w-3 text-cyan" aria-hidden="true" />
                        <span>
                          {t("body.protoSchemasBtn", { count: protoSchemas?.schemas.length ?? 0 })}
                        </span>
                      </Button>
                    </div>
                  </div>
                )}

                {/* Notice banners */}
                {loadError && (
                  <div className="shrink-0 border-b border-danger/30 bg-danger-soft px-3 py-1 text-[10px] text-danger">
                    {loadError}
                  </div>
                )}
                {activeLoaded && !activeLoaded.decodeOk && activeLoaded.decodeError && (
                  <div className="shrink-0 border-b border-warning/30 bg-warning-soft px-3 py-1 text-[10px] text-warning">
                    {t("ws.decodeFailedNotice", {
                      mode: formatDecodeLabel(decodeMode),
                      error: activeLoaded.decodeError,
                    })}
                  </div>
                )}
                {invalidJsonHint && (
                  <div className="shrink-0 border-b border-warning/30 bg-warning-soft/70 px-3 py-1 text-[10px] text-warning">
                    {t("ws.invalidJsonNotice")}
                  </div>
                )}
                {activeLoaded?.hasMore && (
                  <div className="shrink-0 border-b border-warning/30 bg-warning-soft px-3 py-1 text-[10px] text-warning">
                    {t("ws.showingPartial", {
                      shown: formatBytes(activeLoaded.returnedBytes),
                      total: formatBytes(activeLoaded.totalBytes),
                    })}
                  </div>
                )}

                {/* Detail content viewport */}
                <div className="flex-1 min-h-0 overflow-hidden bg-surface">
                  {waitingForEventId ? (
                    <div className="flex h-full items-center justify-center px-4 text-center text-xs text-fg-muted">
                      {t("ws.syncingFrame")}
                    </div>
                  ) : isCurrentLoading && !activeLoaded ? (
                    <div className="flex h-full items-center justify-center text-xs text-fg-muted">
                      {viewMode === "protobuf" ? t("body.protoDecoding") : t("ws.loadingPayload")}
                    </div>
                  ) : viewMode === "protobuf" && activeLoaded?.protobuf && !activeLoaded.protobuf.ok ? (
                    <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center text-xs text-fg-secondary">
                      <AlertTriangle className="h-5 w-5 text-warning" aria-hidden="true" />
                      <p className="font-medium text-warning">{t("body.protoDecodeFailedTitle")}</p>
                      <p className="max-w-sm font-mono-code text-[11px] text-fg-muted">
                        {activeLoaded.protobuf.error ?? t("body.protoDecodeFailedDesc")}
                      </p>
                    </div>
                  ) : (
                    <CodeEditorView
                      value={displayContent}
                      language={editorLanguage}
                      wrapLines={effectiveWrap}
                      readOnly
                    />
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Active WebSocket Frame Injection Composer */}
      {isStreaming && flowId && (
        <div className="shrink-0 border-t border-border bg-surface-subtle p-2 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <div className="flex items-center gap-1.5">
              <Select
                value={sendDir}
                onChange={(e) => setSendDir(e.target.value as "to_server" | "to_client")}
                className="h-6.5 w-36 text-[11px]"
              >
                <option value="to_server">{t("ws.dirToServer")}</option>
                <option value="to_client">{t("ws.dirToClient")}</option>
              </Select>
              <Select
                value={sendOpcode}
                onChange={(e) => setSendOpcode(e.target.value as "text" | "binary")}
                className="h-6.5 w-32 text-[11px]"
              >
                <option value="text">{t("ws.opcodeText")}</option>
                <option value="binary">{t("ws.opcodeBinary")}</option>
              </Select>
              {activeEvent && !isBinaryFrame(activeEvent) && (
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => void handleCloneSelected()}
                >
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>{t("ws.cloneSelected")}</span>
                </Button>
              )}
            </div>
            <Button
              variant="primary"
              size="xs"
              loading={sending}
              disabled={!sendText}
              onClick={() => void handleSendFrame()}
            >
              <Send className="h-3 w-3" aria-hidden="true" />
              <span>{t("ws.sendFrame")}</span>
            </Button>
          </div>
          <Textarea
            technical
            rows={2}
            value={sendText}
            onChange={(e) => setSendText(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && sendText) {
                e.preventDefault();
                void handleSendFrame();
              }
            }}
            placeholder={
              sendOpcode === "binary" ? t("ws.placeholderBinary") : t("ws.placeholderText")
            }
            className="resize-none py-1.5"
          />
        </div>
      )}
    </div>
  );
}
